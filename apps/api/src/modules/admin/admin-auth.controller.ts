import { Body, Controller, Get, Post, Req, Res, UseGuards } from '@nestjs/common';
import { IsEmail, IsString, MinLength } from 'class-validator';
import { AdminAuthGuard, type AdminRequest } from './admin-auth.guard';
import { AdminAuthService } from './admin-auth.service';

type CookieResponse = {
  cookie(name: string, value: string, options: Record<string, unknown>): void;
  clearCookie(name: string, options: Record<string, unknown>): void;
};

class LoginDto {
  @IsEmail()
  email!: string;

  @IsString()
  @MinLength(10)
  password!: string;
}

@Controller('admin/auth')
export class AdminAuthController {
  constructor(private readonly auth: AdminAuthService) {}

  @Post('login')
  async login(@Body() body: LoginDto, @Res({ passthrough: true }) response: CookieResponse) {
    const result = await this.auth.login(body.email, body.password);
    response.cookie('pangest_admin', result.token, {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'lax',
      path: '/api/v1/admin',
      expires: result.expiresAt,
    });
    return { user: result.user };
  }

  @Get('me')
  @UseGuards(AdminAuthGuard)
  me(@Req() request: AdminRequest) {
    return { user: request.admin };
  }

  @Post('logout')
  async logout(@Req() request: { headers: { cookie?: string } }, @Res({ passthrough: true }) response: CookieResponse) {
    const token = request.headers.cookie
      ?.split(';')
      .map(cookie => cookie.trim())
      .find(cookie => cookie.startsWith('pangest_admin='))
      ?.slice('pangest_admin='.length);
    await this.auth.logout(token);
    response.clearCookie('pangest_admin', { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'lax', path: '/api/v1/admin' });
    return { ok: true };
  }
}
