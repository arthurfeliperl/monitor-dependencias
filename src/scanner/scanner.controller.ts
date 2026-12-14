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
import { ScannerService } from './scanner.service.js';
import {
  DEPENDENCY_STATUSES,
  type DependencyResult,
  type DependencyStatus,
  type PackageJsonContent,
  Severity,
  type VulnerabilityListItem,
} from './scanner.types.js';

function parseStatus(value?: string): DependencyStatus | undefined {
  if (value === undefined) return undefined;
  if (!(DEPENDENCY_STATUSES as readonly string[]).includes(value)) {
    throw new BadRequestException(
      `status inválido. Use: ${DEPENDENCY_STATUSES.join(', ')}`,
    );
  }
  return value as DependencyStatus;
}

function parseSeverity(value?: string): Severity | undefined {
  if (value === undefined) return undefined;
  const normalized = value.toUpperCase();
  if (!(Object.values(Severity) as string[]).includes(normalized)) {
    throw new BadRequestException(
      `severity inválida. Use: ${Object.values(Severity).join(', ')}`,
    );
  }
  return normalized as Severity;
}

function parseBoolean(name: string, value?: string): boolean | undefined {
  if (value === undefined) return undefined;
  if (value !== 'true' && value !== 'false') {
    throw new BadRequestException(`${name} deve ser true ou false`);
  }
  return value === 'true';
}

@Controller('scanner')
export class ScannerController {
  constructor(private readonly scannerService: ScannerService) {}

  @Post('analyze')
  @HttpCode(200)
  analyze(
    @Body() body: { dependencies?: Record<string, string> },
  ): Promise<DependencyResult[]> {
    const dependencies = body?.dependencies;

    if (
      !dependencies ||
      typeof dependencies !== 'object' ||
      Array.isArray(dependencies)
    ) {
      throw new BadRequestException(
        'Envie o corpo no formato { "dependencies": { "pacote": "versão" } }',
      );
    }

    return this.scannerService.analyze(dependencies);
  }

  @Post('analyze-package-json')
  @HttpCode(200)
  analyzePackageJson(
    @Body()
    packageJson: {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    },
  ): Promise<DependencyResult[]> {
    return this.scannerService.analyze({
      ...packageJson?.dependencies,
      ...packageJson?.devDependencies,
    });
  }

  @Post('analyze-package-json/dependencies')
  @HttpCode(200)
  packageJsonDependencies(
    @Body() packageJson: PackageJsonContent,
    @Query('status') status?: string,
    @Query('updatable') updatable?: string,
  ): Promise<DependencyResult[]> {
    return this.scannerService.getPackageJsonDependencies(
      packageJson,
      parseStatus(status),
      parseBoolean('updatable', updatable),
    );
  }

  @Post('analyze-package-json/vulnerabilities')
  @HttpCode(200)
  packageJsonVulnerabilities(
    @Body() packageJson: PackageJsonContent,
    @Query('severity') severity?: string,
  ): Promise<VulnerabilityListItem[]> {
    return this.scannerService.getPackageJsonVulnerabilities(
      packageJson,
      parseSeverity(severity),
    );
  }
  @Get('projects')
  listProjects() {
    return this.scannerService.listProjects();
  }

  @Get('projects/:projectId')
  analyzeProject(
    @Param('projectId', ParseIntPipe) projectId: number,
  ): Promise<DependencyResult[]> {
    return this.scannerService.analyzeProject(projectId);
  }

  @Get('projects/:projectId/dependencies')
  getDependencies(
    @Param('projectId', ParseIntPipe) projectId: number,
    @Query('status') status?: string,
    @Query('updatable') updatable?: string,
  ): Promise<DependencyResult[]> {
    return this.scannerService.getProjectDependencies(
      projectId,
      parseStatus(status),
      parseBoolean('updatable', updatable),
    );
  }

  @Get('projects/:projectId/vulnerabilities')
  getVulnerabilities(
    @Param('projectId', ParseIntPipe) projectId: number,
    @Query('severity') severity?: string,
  ): Promise<VulnerabilityListItem[]> {
    return this.scannerService.getProjectVulnerabilities(
      projectId,
      parseSeverity(severity),
    );
  }
}
