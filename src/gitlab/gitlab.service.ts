import {
  BadGatewayException,
  ForbiddenException,
  Injectable,
  NotFoundException,
  ServiceUnavailableException,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';

export interface GitlabProject {
  id: number;
  name: string;
  path_with_namespace: string;
  default_branch: string;
  web_url: string;
}

@Injectable()
export class GitlabService {
  private readonly baseUrl: string;
  private readonly token: string;

  constructor(private readonly config: ConfigService) {
    this.baseUrl = this.config.getOrThrow<string>('GITLAB_URL');
    this.token = this.config.getOrThrow<string>('GITLAB_TOKEN');
  }

  private async request(path: string): Promise<Response> {
    try {
      return await fetch(`${this.baseUrl}/api/v4${path}`, {
        headers: { 'PRIVATE-TOKEN': this.token },
        signal: AbortSignal.timeout(15_000),
      });
    } catch {
      throw new ServiceUnavailableException(
        'Não foi possível conectar ao GitLab (rede, VPN ou tempo esgotado)',
      );
    }
  }

  private assertOk(response: Response, action: string): void {
    if (response.ok) return;

    switch (response.status) {
      case 401:
        throw new UnauthorizedException(
          'Token do GitLab inválido ou expirado',
        );
      case 403:
        throw new ForbiddenException(`Sem permissão no GitLab para ${action}`);
      case 404:
        throw new NotFoundException(
          `Não encontrado no GitLab ao ${action} (ou sem acesso)`,
        );
      default:
        throw new BadGatewayException(
          `GitLab respondeu ${response.status} ao ${action}`,
        );
    }
  }

  async listMyProjects(): Promise<GitlabProject[]> {
    const response = await this.request(
      '/projects?membership=true&per_page=100',
    );
    this.assertOk(response, 'listar projetos');
    return response.json();
  }

  async getProject(projectId: number): Promise<GitlabProject> {
    const response = await this.request(`/projects/${projectId}`);
    this.assertOk(response, 'buscar o projeto');
    return response.json();
  }

  async getFileContent(
    projectId: number,
    filePath: string,
    ref: string,
  ): Promise<string | null> {
    const encodedPath = encodeURIComponent(filePath);
    const response = await this.request(
      `/projects/${projectId}/repository/files/${encodedPath}/raw?ref=${encodeURIComponent(ref)}`,
    );
    if (response.status === 404) return null; // arquivo não existe nesse projeto
    this.assertOk(response, `ler o arquivo ${filePath}`);
    return response.text();
  }

  async getLanguages(projectId: number): Promise<Record<string, number>> {
    const response = await this.request(`/projects/${projectId}/languages`);
    this.assertOk(response, 'ler as linguagens do projeto');
    return response.json();
  }
}
