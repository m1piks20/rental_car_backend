import { Test, TestingModule } from '@nestjs/testing';
import { AuthService } from './auth.service';
import { PrismaService } from 'src/prisma.service';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { hash, verify } from 'argon2';
import { ConflictException, NotFoundException, UnauthorizedException } from '@nestjs/common';

jest.mock('argon2', () => ({
  hash: jest.fn().mockResolvedValue('hashed'),
  verify: jest.fn().mockResolvedValue(true),
}));

describe('AuthService', () => {
  let service: AuthService;
  const mockPrisma = {
    user: {
      findUnique: jest.fn(),
      create: jest.fn(),
    },
  } as any;

  const mockConfig = {
    getOrThrow: jest.fn(),
  } as any;

  const mockJwt = {
    sign: jest.fn(),
    verifyAsync: jest.fn(),
  } as any;

  beforeEach(async () => {
    mockPrisma.user.findUnique.mockReset();
    mockPrisma.user.create.mockReset();
    mockConfig.getOrThrow.mockReset();
    mockJwt.sign.mockReset();
    mockJwt.verifyAsync.mockReset();

    mockConfig.getOrThrow
      .mockImplementation((key: string) => {
        if (key === 'JWT_ACCESS_TOKEN_TTL') return '3600';
        if (key === 'JWT_REFRESH_TOKEN_TTL') return '7d';
        if (key === 'COOKIE_DOMAIN') return 'example.com';
        return '';
      });

    mockJwt.sign.mockImplementation((payload: any, opts: any) => {
      const exp = opts && opts.expiresIn;
      if (exp === '3600' || exp === 3600) return 'access-token';
      return 'refresh-token';
    });

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        AuthService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: ConfigService, useValue: mockConfig },
        { provide: JwtService, useValue: mockJwt },
      ],
    }).compile();

    service = module.get<AuthService>(AuthService);
  });

  it('should be defined', () => {
    expect(service).toBeDefined();
  });

  it('register throws ConflictException if user exists', async () => {
    mockPrisma.user.findUnique.mockResolvedValue({ id: '1', email: 'a@b.com' });
    const res: any = { cookie: jest.fn() };

    await expect(service.register(res, { email: 'a@b.com', password: 'pass123' } as any))
      .rejects.toThrow(ConflictException);
  });

  it('register creates user and returns access token', async () => {
    mockPrisma.user.findUnique.mockResolvedValue(null);
    mockPrisma.user.create.mockResolvedValue({ id: '1', email: 'a@b.com' });
    const res: any = { cookie: jest.fn() };

    const result = await service.register(res, { email: 'a@b.com', password: 'pass123' } as any);

    expect(result).toEqual({ accessToken: 'access-token' });
    expect(res.cookie).toHaveBeenCalledWith('refreshToken', 'refresh-token', expect.any(Object));
  });

  it('login throws NotFoundException when user not found', async () => {
    mockPrisma.user.findUnique.mockResolvedValue(null);
    const res: any = { cookie: jest.fn() };

    await expect(service.login(res, { email: 'no@user.com', password: 'x' } as any))
      .rejects.toThrow(NotFoundException);
  });

  it('login throws NotFoundException when password invalid', async () => {
    (verify as jest.Mock).mockResolvedValue(false);
    mockPrisma.user.findUnique.mockResolvedValue({ id: '1', password: 'hashed' });
    const res: any = { cookie: jest.fn() };

    await expect(service.login(res, { email: 'a@b.com', password: 'wrong' } as any))
      .rejects.toThrow(NotFoundException);
  });

  it('login returns access token on success', async () => {
    (verify as jest.Mock).mockResolvedValue(true);
    mockPrisma.user.findUnique.mockResolvedValue({ id: '1', password: 'hashed' });
    const res: any = { cookie: jest.fn() };

    const result = await service.login(res, { email: 'a@b.com', password: 'pass123' } as any);

    expect(result).toEqual({ accessToken: 'access-token' });
    expect(res.cookie).toHaveBeenCalledWith('refreshToken', 'refresh-token', expect.any(Object));
  });

  it('logout clears cookie and returns success', async () => {
    const res: any = { cookie: jest.fn() };
    const result = await service.logout(res);
    expect(res.cookie).toHaveBeenCalledWith('refreshToken', '', expect.any(Object));
    expect(result).toEqual({ success: true });
  });

  it('refresh throws UnauthorizedException if no cookie', async () => {
    const req: any = { cookies: {} };
    const res: any = { cookie: jest.fn() };

    await expect(service.refresh(res, req)).rejects.toThrow(UnauthorizedException);
  });

  it('refresh throws NotFoundException if user not exists', async () => {
    const req: any = { cookies: { refreshToken: 'token' } };
    mockJwt.verifyAsync.mockResolvedValue({ id: '1' });
    mockPrisma.user.findUnique.mockResolvedValue(null);
    const res: any = { cookie: jest.fn() };

    await expect(service.refresh(res, req)).rejects.toThrow(NotFoundException);
  });

  it('refresh returns access token and sets cookie on success', async () => {
    const req: any = { cookies: { refreshToken: 'token' } };
    mockJwt.verifyAsync.mockResolvedValue({ id: '1' });
    mockPrisma.user.findUnique.mockResolvedValue({ id: '1' });
    const res: any = { cookie: jest.fn() };

    const result = await service.refresh(res, req);

    expect(result).toEqual({ accessToken: 'access-token' });
    expect(res.cookie).toHaveBeenCalledWith('refreshToken', 'refresh-token', expect.any(Object));
  });

  it('parseTtlToSeconds handles various formats', () => {
    const fn = (service as any).parseTtlToSeconds.bind(service);
    expect(fn(10)).toBe(10);
    expect(fn('30')).toBe(30);
    expect(fn('1s')).toBe(1);
    expect(fn('2m')).toBe(120);
    expect(fn('1h')).toBe(3600);
    expect(fn('1d')).toBe(86400);
    expect(fn('invalid')).toBeNull();
  });
});
