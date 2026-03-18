import { Test, TestingModule } from '@nestjs/testing';
import { AuthController } from './auth.controller';
import { AuthService } from './auth.service';

describe('AuthController', () => {
  let controller: AuthController;
  const mockAuthService = {
    register: jest.fn(),
    login: jest.fn(),
    refresh: jest.fn(),
    logout: jest.fn(),
  } as any;
  

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      controllers: [AuthController],
      providers: [{ provide: AuthService, useValue: mockAuthService }],
    }).compile();

    controller = module.get<AuthController>(AuthController);
  });

  it('should be defined', () => {
    expect(controller).toBeDefined();
  });

  it('register calls service.register and returns value', async () => {
    const res: any = { cookie: jest.fn() };
    const dto = { email: 'a@b.com', password: 'pass' };
    mockAuthService.register.mockResolvedValue({ accessToken: 't' });

    const result = await controller.register(res, dto as any as any);

    expect(mockAuthService.register).toHaveBeenCalledWith(res, dto);
    expect(result).toEqual({ accessToken: 't' });
  });

  it('login calls service.login and returns value', async () => {
    const res: any = { cookie: jest.fn() };
    const dto = { email: 'a@b.com', password: 'pass' };
    mockAuthService.login.mockResolvedValue({ accessToken: 't' });

    const result = await controller.login(res, dto as any as any);

    expect(mockAuthService.login).toHaveBeenCalledWith(res, dto);
    expect(result).toEqual({ accessToken: 't' });
  });

  it('refresh calls service.refresh and returns value', async () => {
    const req: any = { cookies: {} };
    const res: any = { cookie: jest.fn() };
    mockAuthService.refresh.mockResolvedValue({ accessToken: 't' });

    const result = await controller.refresh(req as any, res as any);

    expect(mockAuthService.refresh).toHaveBeenCalledWith(res, req);
    expect(result).toEqual({ accessToken: 't' });
  });

  it('logout calls service.logout and returns value', async () => {
    const res: any = { cookie: jest.fn() };
    mockAuthService.logout.mockResolvedValue({ success: true });

    const result = await controller.logout(res as any);

    expect(mockAuthService.logout).toHaveBeenCalledWith(res);
    expect(result).toEqual({ success: true });
  });
});
