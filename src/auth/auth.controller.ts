import {
  BadRequestException,
  Body,
  Controller,
  Get,
  HttpCode,
  Post,
  Req,
} from '@nestjs/common';
import type { Request } from 'express';
import type { AuthUser } from './auth.guard.js';
import { AuthService } from './auth.service.js';
import { Public } from './public.decorator.js';

@Controller('auth')
export class AuthController {
  constructor(private readonly authService: AuthService) {}

  @Public()
  @Post('login')
  @HttpCode(200)
  login(@Body() body: { username?: string; password?: string }) {
    if (!body?.username || !body?.password) {
      throw new BadRequestException(
        'Envie o corpo no formato { "username": "...", "password": "..." }',
      );
    }
    return this.authService.login(body.username, body.password);
  }

  @Get('me')
  me(@Req() request: Request & { user?: AuthUser }) {
    return request.user;
  }
}
