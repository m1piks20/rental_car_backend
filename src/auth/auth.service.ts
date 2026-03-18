import { ConflictException, Injectable, NotFoundException, UnauthorizedException } from '@nestjs/common';
import { PrismaService } from 'src/prisma.service';
import { RegisterDto } from './dto/register.dto';
import { hash, verify } from 'argon2';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { IJwtPayload } from './interfaces/jwt.interface';
import { Response, Request } from 'express';
import { isDev } from 'src/utils/is-dev.utils';
import { LoginDto } from './dto/login.dto';

@Injectable()
export class AuthService {

    private readonly COOKIE_DOMAIN: string;
    private readonly JWT_ACCESS_TOKEN_TTL: number | string;
    private readonly JWT_REFRESH_TOKEN_TTL: number | string;

    constructor(
        private readonly prismaService: PrismaService,
        private readonly configService: ConfigService,
        private readonly jwtService: JwtService,
    ) {
        const accessRaw = this.configService.getOrThrow<string>('JWT_ACCESS_TOKEN_TTL');
        this.JWT_ACCESS_TOKEN_TTL = /^\d+$/.test(accessRaw) ? Number(accessRaw) : accessRaw;

        const refreshRaw = this.configService.getOrThrow<string>('JWT_REFRESH_TOKEN_TTL');
        this.JWT_REFRESH_TOKEN_TTL = /^\d+$/.test(refreshRaw) ? Number(refreshRaw) : refreshRaw;

        this.COOKIE_DOMAIN = this.configService.getOrThrow<string>('COOKIE_DOMAIN');
    }


    async register(res: Response, dto: RegisterDto) {
        const { email, password } = dto;

        const existingUser = await this.prismaService.user.findUnique({
            where: { email },
        });

        if (existingUser) {
            throw new ConflictException('User with this email already exists');
        }

        const user = await this.prismaService.user.create({
            data: {
                email,
                password: await hash(password),
            },
        });

        return this.auth(res, user.id);

    }

    async login(res: Response, dto: LoginDto) {
        const { email, password } = dto;

        const user = await this.prismaService.user.findUnique({
            where: { email },
            select: { id: true, password: true },
        });

        if (!user) {
            throw new NotFoundException('User with this email does not exist');
        }

        const isPasswordValid = await verify(user.password, password);

        if (!isPasswordValid) {
            throw new NotFoundException('User with this email does not exist');
        }

        return this.auth(res, user.id);
    }

    async logout(res: Response) {
        this.setCookie(res, '', 0);
        return { success: true };
    }

    async refresh(res: Response, req: Request) {
        const refreshToken = req.cookies['refreshToken'];

        if (!refreshToken) {
            throw new UnauthorizedException('Refresh token is missing');
        }

        const payload: IJwtPayload = await this.jwtService.verifyAsync(refreshToken);

        if (payload) {
            const user = await this.prismaService.user.findUnique({
                where: { id: payload.id },
                select: { id: true },
            });

            if (!user) {
                throw new NotFoundException('User not found');
            }

            return this.auth(res, user.id);
        }
    }

    private parseTtlToSeconds(ttl: number | string): number | null {
        if (typeof ttl === 'number') return ttl;
        if (/^\d+$/.test(ttl)) return Number(ttl);
        const m = /^(\d+)(s|m|h|d)$/i.exec(ttl);
        if (!m) return null;
        const value = Number(m[1]);
        const unit = m[2].toLowerCase();
        switch (unit) {
            case 's': return value;
            case 'm': return value * 60;
            case 'h': return value * 3600;
            case 'd': return value * 86400;
            default: return null;
        }
    }

    private auth(res: Response, id: string) {
        const { accessToken, refreshToken } = this.generateTokens(id);

        const refreshSeconds = this.parseTtlToSeconds(this.JWT_REFRESH_TOKEN_TTL);
        const refreshMs = refreshSeconds != null ? refreshSeconds * 1000 : undefined;

        this.setCookie(res, refreshToken, refreshMs);

        return { accessToken };
    }

    private setCookie(res: Response, value: string, maxAgeMs?: number) {
        const opts: any = {
            httpOnly: true,
            domain: this.COOKIE_DOMAIN,
            secure: !isDev(this.configService),
            sameSite: isDev(this.configService) ? 'lax' : 'none',
        };

        if (typeof maxAgeMs === 'number') {
            opts.maxAge = maxAgeMs;
            opts.expires = new Date(Date.now() + maxAgeMs);
        }

        res.cookie('refreshToken', value, opts);
    }

    private generateTokens(id: string) {
        const payload = { id };

        const accessToken = this.jwtService.sign(payload as any, {
            expiresIn: this.JWT_ACCESS_TOKEN_TTL as any,
        });

        const refreshToken = this.jwtService.sign(payload as any, {
            expiresIn: this.JWT_REFRESH_TOKEN_TTL as any,
        });

        return { accessToken, refreshToken };
    }



}
