import {
  ForbiddenException,
  Injectable,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { JwtService } from '@nestjs/jwt';
import { timingSafeEqual } from 'node:crypto';

// Compara textos em tempo constante (evita descobrir a senha pelo tempo de resposta).
function safeEqual(a: string, b: string): boolean {
  const bufferA = Buffer.from(a);
  const bufferB = Buffer.from(b);
  return bufferA.length === bufferB.length && timingSafeEqual(bufferA, bufferB);
}

// PROTÓTIPO: o usuário de teste vem do .env (não existe tabela de usuários, RN02).
// Quando o SSO da Inovação entrar, o método login() é substituído pelo fluxo OAuth
// com o GitLab; o guard e o restante continuam iguais.
@Injectable()
export class AuthService {
  constructor(
    private readonly jwtService: JwtService,
    private readonly config: ConfigService,
  ) {}

  async login(
    username: string,
    password: string,
  ): Promise<{ accessToken: string }> {
    // Trava de segurança: este login temporário nunca funciona em produção.
    if (this.config.get<string>('NODE_ENV') === 'production') {
      throw new ForbiddenException(
        'Login de desenvolvimento desativado em produção',
      );
    }

    const expectedUser = this.config.getOrThrow<string>('DEV_AUTH_USER');
    const expectedPassword = this.config.getOrThrow<string>('DEV_AUTH_PASSWORD');

    const userOk = safeEqual(username, expectedUser);
    const passwordOk = safeEqual(password, expectedPassword);
    if (!userOk || !passwordOk) {
      // Mensagem igual nos dois casos: não revela se o usuário existe.
      throw new UnauthorizedException('Usuário ou senha inválidos');
    }

    const accessToken = await this.jwtService.signAsync({ username });
    return { accessToken };
  }
}
