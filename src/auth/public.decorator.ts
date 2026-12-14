import { SetMetadata } from '@nestjs/common';

export const IS_PUBLIC_KEY = 'isPublic';

// Marca uma rota como pública (não exige login). Ex.: @Public() no POST /auth/login.
// Todas as outras rotas ficam protegidas pelo AuthGuard (RN05).
export const Public = () => SetMetadata(IS_PUBLIC_KEY, true);
