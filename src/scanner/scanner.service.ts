import {
  Injectable,
  Logger,
  UnprocessableEntityException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import semver from 'semver';
import { type GitlabProject, GitlabService } from '../gitlab/gitlab.service.js';
import { filterDependencies, listVulnerabilities } from './scanner.filters.js';
import {
  type DependencyResult,
  type DependencyStatus,
  type OsvVulnerability,
  Severity,
  type PackageJsonContent,
  type VulnerabilityListItem,
  type VulnerabilityResult,
} from './scanner.types.js';

const ANALYSIS_CACHE_TTL_MS = 10 * 60 * 1000;

@Injectable()
export class ScannerService {
  private readonly logger = new Logger(ScannerService.name);

  private readonly internalScopes: string[];

  private readonly analysisCache = new Map<
    number,
    { at: number; results: DependencyResult[] }
  >();

  constructor(
    private readonly gitlabService: GitlabService,
    private readonly config: ConfigService,
  ) {
    this.internalScopes = (this.config.get<string>('INTERNAL_SCOPES') ?? '')
      .split(',')
      .map((scope) => scope.trim())
      .filter(Boolean);
  }

  listProjects() {
    return this.gitlabService.listMyProjects();
  }

  async analyzeProject(projectId: number): Promise<DependencyResult[]> {
    return (await this.getProjectAnalysis(projectId)).results;
  }
  
async scanProject(
    projectId: number,
  ): Promise<{ project: GitlabProject; results: DependencyResult[] }> {
    const project = await this.gitlabService.getProject(projectId);
    const results = await this.analyzeProjectFile(project);
    this.analysisCache.set(projectId, { at: Date.now(), results });
    return { project, results };
  }

  async getProjectDependencies(
    projectId: number,
    status?: DependencyStatus,
    updatable?: boolean,
  ): Promise<DependencyResult[]> {
    const { results } = await this.getProjectAnalysis(projectId);
    return filterDependencies(results, status, updatable);
  }

  async getProjectVulnerabilities(
    projectId: number,
    severity?: Severity,
  ): Promise<VulnerabilityListItem[]> {
    const { project, results } = await this.getProjectAnalysis(projectId);
    return listVulnerabilities(
      results,
      { id: project.id, name: project.path_with_namespace },
      severity,
    );
  }

  private async getProjectAnalysis(
    projectId: number,
  ): Promise<{ project: GitlabProject; results: DependencyResult[] }> {
    const project = await this.gitlabService.getProject(projectId);

    const cached = this.analysisCache.get(projectId);
    if (cached && Date.now() - cached.at < ANALYSIS_CACHE_TTL_MS) {
      return { project, results: cached.results };
    }

    const results = await this.analyzeProjectFile(project);
    this.analysisCache.set(projectId, { at: Date.now(), results });
    return { project, results };
  }

  private async analyzeProjectFile(
    project: GitlabProject,
  ): Promise<DependencyResult[]> {
    const content = await this.gitlabService.getFileContent(
      project.id,
      'package.json',
      project.default_branch,
    );
    if (!content) return [];

    let packageJson: {
      dependencies?: Record<string, string>;
      devDependencies?: Record<string, string>;
    };
    try {
      packageJson = JSON.parse(content);
    } catch {
      throw new UnprocessableEntityException(
        'O package.json deste projeto não é um JSON válido',
      );
    }

    return this.analyze({
      ...packageJson.dependencies,
      ...packageJson.devDependencies,
    });
  }

  async analyze(
    dependencies: Record<string, string>,
  ): Promise<DependencyResult[]> {
    const results: DependencyResult[] = [];

    for (const [name, versionRange] of Object.entries(dependencies)) {
      results.push(await this.analyzeDependency(name, versionRange));
    }

    return results;
  }

  async getPackageJsonDependencies(
    packageJson: PackageJsonContent,
    status?: DependencyStatus,
    updatable?: boolean,
  ): Promise<DependencyResult[]> {
    const results = await this.analyze({
      ...packageJson?.dependencies,
      ...packageJson?.devDependencies,
    });
    return filterDependencies(results, status, updatable);
  }

  async getPackageJsonVulnerabilities(
    packageJson: PackageJsonContent,
    severity?: Severity,
  ): Promise<VulnerabilityListItem[]> {
    const results = await this.analyze({
      ...packageJson?.dependencies,
      ...packageJson?.devDependencies,
    });
    return listVulnerabilities(
      results,
      { id: 0, name: packageJson?.name ?? 'package.json' },
      severity,
    );
  }

  private async analyzeDependency(
    name: string,
    versionRange: string,
  ): Promise<DependencyResult> {
    const base: DependencyResult = {
      name,
      currentVersion: versionRange,
      latestVersion: null,
      updatable: false,
      vulnerabilities: [],
    };

    if (this.isInternal(name)) {
      return { ...base, error: 'Pacote interno: não consultado' };
    }

    if (/[:/]/.test(versionRange)) {
      return {
        ...base,
        error: 'Versão por link, git ou workspace: não analisada',
      };
    }

    const currentVersion = semver.valid(semver.coerce(versionRange));
    if (!currentVersion) {
      return { ...base, error: `Versão não reconhecida: ${versionRange}` };
    }

    try {
      const latestVersion = await this.getLatestVersion(name);
      const vulnerabilities = await this.getVulnerabilities(
        name,
        currentVersion,
      );

      return {
        name,
        currentVersion,
        latestVersion,
        updatable: semver.gt(latestVersion, currentVersion),
        vulnerabilities,
      };
    } catch (error) {
      const message = error instanceof Error ? error.message : 'Erro desconhecido';
      this.logger.warn(`Falha ao analisar "${name}": ${message}`);
      return { ...base, currentVersion, error: message };
    }
  }

  private isInternal(name: string): boolean {
    return this.internalScopes.some((scope) => name.startsWith(`${scope}/`));
  }

  private async safeFetch(
    url: string,
    init: RequestInit | undefined,
    serviceName: string,
  ): Promise<Response> {
    try {
      return await fetch(url, { ...init, signal: AbortSignal.timeout(10_000) });
    } catch {
      throw new Error(`${serviceName} não respondeu (rede ou tempo esgotado)`);
    }
  }
  private async getLatestVersion(name: string): Promise<string> {

    const encodedName = name.replace('/', '%2F');
    const response = await this.safeFetch(
      `https://registry.npmjs.org/${encodedName}/latest`,
      undefined,
      'Registro do npm',
    );

    if (response.status === 404) {
      throw new Error('Pacote não encontrado no npm (pode ser privado)');
    }
    if (!response.ok) {
      throw new Error(`Registro do npm respondeu ${response.status}`);
    }

    const data = await response.json();
    return data.version;
  }
  private async getVulnerabilities(
    name: string,
    version: string,
  ): Promise<VulnerabilityResult[]> {
    const response = await this.safeFetch(
      'https://api.osv.dev/v1/query',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          package: { name, ecosystem: 'npm' },
          version,
        }),
      },
      'OSV.dev',
    );

    if (!response.ok) {
      throw new Error(`OSV.dev respondeu ${response.status}`);
    }

    const data = await response.json();
    const vulns: OsvVulnerability[] = data.vulns ?? [];

    return vulns.map((vuln) => ({
      id: vuln.id,
      description: vuln.summary ?? vuln.details ?? '',
      severity: this.mapSeverity(vuln.database_specific?.severity),
      affectedVersion: version,
      fixedVersion: this.getFixedVersion(vuln, name, version),
    }));
  }
  private mapSeverity(raw?: string): Severity | null {
    switch (raw?.toUpperCase()) {
      case 'LOW':
        return Severity.LOW;
      case 'MODERATE':
        return Severity.MEDIUM;
      case 'HIGH':
        return Severity.HIGH;
      case 'CRITICAL':
        return Severity.URGENT;
      default:
        return null;
    }
  }
  private getFixedVersion(
    vuln: OsvVulnerability,
    packageName: string,
    currentVersion: string,
  ): string | null {
    for (const affected of vuln.affected ?? []) {
      if (affected.package?.name !== packageName) continue;
      for (const range of affected.ranges ?? []) {
        let introduced = '0';
        for (const event of range.events ?? []) {
          if (event.introduced !== undefined) introduced = event.introduced;
          const afterIntroduced =
            introduced === '0' ||
            (semver.valid(introduced) !== null &&
              semver.gte(currentVersion, introduced));
          if (
            event.fixed &&
            semver.valid(event.fixed) &&
            afterIntroduced &&
            semver.lt(currentVersion, event.fixed)
          ) {
            return event.fixed;
          }
        }
      }
    }
    return null;
  }
}
