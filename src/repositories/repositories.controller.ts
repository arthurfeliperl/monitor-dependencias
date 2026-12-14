import {
  BadRequestException,
  Body,
  Controller,
  Get,
  HttpCode,
  Param,
  ParseIntPipe,
  Post,
  Query,
} from '@nestjs/common';
import {
  parseBoolean,
  parseOptionalPositiveInt,
  parseSeverity,
  parseStatus,
} from '../common/query-parsers.js';
import {
  type GitlabAvailableProject,
  type RepositoriesByVulnerabilityStatus,
  type RepositorySummary,
  RepositoriesService,
} from './repositories.service.js';

@Controller('repositories')
export class RepositoriesController {
  constructor(private readonly repositoriesService: RepositoriesService) {}

  // GET /repositories
  // GET /repositories?hasVulnerabilities=true&includeVulnerabilities=true
  // GET /repositories?hasVulnerabilities=false
  @Get()
  list(
    @Query('hasVulnerabilities') hasVulnerabilities?: string,
    @Query('includeVulnerabilities') includeVulnerabilities?: string,
  ): Promise<RepositorySummary[]> {
    return this.repositoriesService.list({
      hasVulnerabilities: parseBoolean(
        'hasVulnerabilities',
        hasVulnerabilities,
      ),
      includeVulnerabilities: parseBoolean(
        'includeVulnerabilities',
        includeVulnerabilities,
      ),
    });
  }

  // GET /repositories/gitlab-projects -> lista projetos da empresa acessíveis pelo token
  @Get('gitlab-projects')
  listAvailableGitlabProjects(): Promise<GitlabAvailableProject[]> {
    return this.repositoriesService.listAvailableGitlabProjects();
  }

  // GET /repositories/vulnerability-status -> separa projetos com e sem vulnerabilidades + lista de falhas
  @Get('vulnerability-status')
  getVulnerabilityStatus(): Promise<RepositoriesByVulnerabilityStatus> {
    return this.repositoriesService.getVulnerabilityStatus();
  }

  // POST /repositories/scan { "projectId": 123 }
  @Post('scan')
  @HttpCode(200)
  scan(@Body() body: { projectId?: number }): Promise<RepositorySummary> {
    const projectId = body?.projectId;
    if (!Number.isInteger(projectId) || (projectId as number) < 1) {
      throw new BadRequestException(
        'Envie o corpo no formato { "projectId": 123 } com o id do projeto no GitLab',
      );
    }
    return this.repositoriesService.scan(projectId as number);
  }

  // GET /repositories/5 -> resumo de um repositório (com lista de vulnerabilidades)
  @Get(':id')
  getOne(@Param('id', ParseIntPipe) id: number): Promise<RepositorySummary> {
    return this.repositoriesService.getOne(id, true);
  }

  // GET /repositories/5/dependencies?status=vulnerable&updatable=true
  @Get(':id/dependencies')
  listDependencies(
    @Param('id', ParseIntPipe) id: number,
    @Query('status') status?: string,
    @Query('updatable') updatable?: string,
  ) {
    return this.repositoriesService.listDependencies(
      id,
      parseStatus(status),
      parseBoolean('updatable', updatable),
    );
  }

  // GET /repositories/5/vulnerabilities?severity=URGENT&packageName=lodash&page=1&limit=20
  @Get(':id/vulnerabilities')
  listVulnerabilities(
    @Param('id', ParseIntPipe) id: number,
    @Query('severity') severity?: string,
    @Query('packageName') packageName?: string,
    @Query('page') page?: string,
    @Query('limit') limit?: string,
  ) {
    return this.repositoriesService.listVulnerabilities(id, {
      severity: parseSeverity(severity),
      packageName: packageName?.trim() || undefined,
      page: parseOptionalPositiveInt('page', page) ?? 1,
      limit: Math.min(parseOptionalPositiveInt('limit', limit) ?? 20, 100),
    });
  }
}