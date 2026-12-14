import { Injectable, NotFoundException } from '@nestjs/common';
import { InjectConnection, InjectModel } from '@nestjs/sequelize';
import { Op } from 'sequelize';
import { Sequelize } from 'sequelize-typescript';
import type { SeverityFilter } from '../common/query-parsers.js';
import type { SeverityCounts } from '../common/severity-counts.js';
import { Dependency } from '../database/models/dependency.model.js';
import { Repository } from '../database/models/repository.model.js';
import { Vulnerability } from '../database/models/vulnerability.model.js';
import { GitlabService } from '../gitlab/gitlab.service.js';
import { getStatus } from '../scanner/scanner.filters.js';
import { ScannerService } from '../scanner/scanner.service.js';
import { type DependencyStatus, Severity } from '../scanner/scanner.types.js';
import { RepositoryAccessService } from './repository-access.service.js';
import { RepositoryMetricsService } from './repository-metrics.service.js';

function toSeverityRank(severity: Severity | null | undefined): number {
  switch (severity) {
    case Severity.URGENT:
      return 4;
    case Severity.HIGH:
      return 3;
    case Severity.MEDIUM:
      return 2;
    case Severity.LOW:
      return 1;
    default:
      return 0;
  }
}

export interface RepositoryVulnerabilityItem {
  id: number;
  osvId: string;
  description: string;
  severity: Severity | null;
  affectedVersion: string;
  fixedVersion: string | null;
  advisoryUrl: string;
  dependency: {
    id: number;
    name: string;
    currentVersion: string;
    latestVersion: string | null;
  } | null;
}

export interface RepositorySummary {
  id: number;
  platform: string;
  externalId: number;
  name: string;
  pathWithNamespace: string;
  webUrl: string | null;
  defaultBranch: string | null;
  lastScannedAt: Date | null;
  hasVulnerabilities: boolean;
  dependencies: { total: number; updatable: number };
  vulnerabilities: {
    total: number;
    bySeverity: SeverityCounts;
    items?: RepositoryVulnerabilityItem[];
  };
}

export interface RepositoriesByVulnerabilityStatus {
  summary: {
    totalRepositories: number;
    withVulnerabilitiesCount: number;
    withoutVulnerabilitiesCount: number;
    totalVulnerabilities: number;
  };
  withVulnerabilities: RepositorySummary[];
  withoutVulnerabilities: RepositorySummary[];
}

export interface GitlabAvailableProject {
  externalId: number;
  name: string;
  pathWithNamespace: string;
  webUrl: string | null;
  defaultBranch: string | null;
  scanned: boolean;
  repositoryId: number | null;
  lastScannedAt: Date | null;
}

export interface ListRepositoriesOptions {
  hasVulnerabilities?: boolean;
  includeVulnerabilities?: boolean;
}

export interface RepositoryVulnerabilityFilters {
  severity?: SeverityFilter;
  packageName?: string;
  page: number;
  limit: number;
}

@Injectable()
export class RepositoriesService {
  private readonly inFlightScans = new Map<number, Promise<RepositorySummary>>();

  constructor(
    @InjectModel(Repository)
    private readonly repositoryModel: typeof Repository,
    @InjectModel(Dependency)
    private readonly dependencyModel: typeof Dependency,
    @InjectModel(Vulnerability)
    private readonly vulnerabilityModel: typeof Vulnerability,
    @InjectConnection() private readonly sequelize: Sequelize,
    private readonly scannerService: ScannerService,
    private readonly gitlabService: GitlabService,
    private readonly access: RepositoryAccessService,
    private readonly metricsService: RepositoryMetricsService,
  ) {}

  async list(options: ListRepositoriesOptions = {}): Promise<RepositorySummary[]> {
    const { hasVulnerabilities, includeVulnerabilities = false } = options;
    const ids = await this.access.getVisibleRepositoryIds();
    if (ids.length === 0) return [];

    const repositories = await this.repositoryModel.findAll({
      where: { id: ids },
      order: [['name', 'ASC']],
    });

    const summaries = await this.buildSummaries(
      repositories,
      includeVulnerabilities,
    );

    if (hasVulnerabilities === undefined) return summaries;
    return summaries.filter(
      (repo) => repo.hasVulnerabilities === hasVulnerabilities,
    );
  }

  async getVulnerabilityStatus(): Promise<RepositoriesByVulnerabilityStatus> {
    const allRepositories = await this.list({ includeVulnerabilities: true });

    const withVulnerabilities: RepositorySummary[] = [];
    const withoutVulnerabilities: RepositorySummary[] = [];
    let totalVulnerabilities = 0;

    for (const repo of allRepositories) {
      if (repo.hasVulnerabilities) {
        withVulnerabilities.push(repo);
        totalVulnerabilities += repo.vulnerabilities.total;
      } else {
        const { items: _ignored, ...cleanVulnSummary } = repo.vulnerabilities;
        withoutVulnerabilities.push({
          ...repo,
          vulnerabilities: cleanVulnSummary,
        });
      }
    }

    return {
      summary: {
        totalRepositories: allRepositories.length,
        withVulnerabilitiesCount: withVulnerabilities.length,
        withoutVulnerabilitiesCount: withoutVulnerabilities.length,
        totalVulnerabilities,
      },
      withVulnerabilities,
      withoutVulnerabilities,
    };
  }

  async listAvailableGitlabProjects(): Promise<GitlabAvailableProject[]> {
    const projects = await this.gitlabService.listMyProjects();
    if (projects.length === 0) return [];

    const externalIds = projects.map((project) => project.id);
    const savedRepositories = await this.repositoryModel.findAll({
      attributes: ['id', 'externalId', 'lastScannedAt'],
      where: {
        platform: 'GITLAB',
        externalId: { [Op.in]: externalIds },
      },
    });

    const byExternalId = new Map<number, Repository>();
    for (const repo of savedRepositories) {
      byExternalId.set(repo.externalId, repo);
    }

    return projects
      .map((project) => {
        const saved = byExternalId.get(project.id);
        return {
          externalId: project.id,
          name: project.name,
          pathWithNamespace: project.path_with_namespace,
          webUrl: project.web_url ?? null,
          defaultBranch: project.default_branch ?? null,
          scanned: Boolean(saved),
          repositoryId: saved?.id ?? null,
          lastScannedAt: saved?.lastScannedAt ?? null,
        };
      })
      .sort((a, b) => a.name.localeCompare(b.name));
  }

  async getOne(
    id: number,
    includeVulnerabilities = true,
  ): Promise<RepositorySummary> {
    await this.access.assertCanSee(id);
    const repository = await this.repositoryModel.findByPk(id);
    if (!repository) {
      throw new NotFoundException('Repositório não encontrado ou sem acesso');
    }
    return (await this.buildSummaries([repository], includeVulnerabilities))[0];
  }

  async listDependencies(
    id: number,
    status?: DependencyStatus,
    updatable?: boolean,
  ): Promise<Dependency[]> {
    await this.access.assertCanSee(id);

    const where: Record<string, unknown> = { repositoryId: id };
    if (status) where.status = status;
    if (updatable !== undefined) where.updatable = updatable;

    return this.dependencyModel.findAll({
      where,
      include: [
        {
          model: Vulnerability,
          attributes: ['id', 'osvId', 'severity', 'fixedVersion'],
        },
      ],
      order: [['name', 'ASC']],
    });
  }

  async listVulnerabilities(
    id: number,
    filters: RepositoryVulnerabilityFilters,
  ) {
    await this.access.assertCanSee(id);

    const { severity, packageName, page, limit } = filters;
    const where: Record<string, unknown> = { repositoryId: id };
    if (severity === 'UNCLASSIFIED') {
      where.severity = { [Op.is]: null };
    } else if (severity) {
      where.severity = severity;
    }

    const { rows, count } = await this.vulnerabilityModel.findAndCountAll({
      where,
      include: [
        {
          model: Dependency,
          attributes: ['id', 'name', 'currentVersion', 'latestVersion'],
          ...(packageName
            ? {
                required: true,
                where: { name: { [Op.iLike]: `%${packageName}%` } },
              }
            : {}),
        },
      ],
      order: [
        ['severityRank', 'DESC'],
        ['id', 'ASC'],
      ],
      limit,
      offset: (page - 1) * limit,
    });

    return {
      total: count,
      page,
      limit,
      totalPages: count === 0 ? 0 : Math.ceil(count / limit),
      items: rows.map((row) => this.mapVulnerabilityItem(row)),
    };
  }

  scan(projectId: number): Promise<RepositorySummary> {
    const existing = this.inFlightScans.get(projectId);
    if (existing) return existing;

    const promise = this.executeScan(projectId).finally(() => {
      this.inFlightScans.delete(projectId);
    });
    this.inFlightScans.set(projectId, promise);
    return promise;
  }

  private async executeScan(projectId: number): Promise<RepositorySummary> {
    const { project, results } = await this.scannerService.scanProject(projectId);

    const repositoryId = await this.sequelize.transaction(
      async (transaction) => {
        const data = {
          platform: 'GITLAB' as const,
          externalId: project.id,
          name: project.name,
          pathWithNamespace: project.path_with_namespace,
          webUrl: project.web_url,
          defaultBranch: project.default_branch,
          lastScannedAt: new Date(),
        };

        let repository = await this.repositoryModel.findOne({
          where: { platform: 'GITLAB', externalId: project.id },
          transaction,
        });
        if (repository) {
          await repository.update(data, { transaction });
        } else {
          repository = await this.repositoryModel.create(data, { transaction });
        }

        await this.vulnerabilityModel.destroy({
          where: { repositoryId: repository.id },
          transaction,
        });
        await this.dependencyModel.destroy({
          where: { repositoryId: repository.id },
          transaction,
        });

        const createdDependencies = await this.dependencyModel.bulkCreate(
          results.map((result) => ({
            repositoryId: repository.id,
            name: result.name,
            currentVersion: result.currentVersion,
            latestVersion: result.latestVersion,
            updatable: result.updatable,
            status: getStatus(result),
            error: result.error ?? null,
          })),
          { transaction, returning: true },
        );

        const vulnerabilityRows = createdDependencies.flatMap(
          (dependency, index) =>
            results[index].vulnerabilities.map((vulnerability) => ({
              repositoryId: repository.id,
              dependencyId: dependency.id,
              osvId: vulnerability.id,
              description: vulnerability.description,
              severity: vulnerability.severity,
              severityRank: toSeverityRank(vulnerability.severity),
              affectedVersion: vulnerability.affectedVersion,
              fixedVersion: vulnerability.fixedVersion,
            })),
        );

        if (vulnerabilityRows.length > 0) {
          await this.vulnerabilityModel.bulkCreate(vulnerabilityRows, {
            transaction,
          });
        }

        return repository.id;
      },
    );

    this.access.invalidateCache();

    const saved = await this.repositoryModel.findByPk(repositoryId);
    return (await this.buildSummaries([saved as Repository], true))[0];
  }

  private async buildSummaries(
    repositories: Repository[],
    includeVulnerabilities = false,
  ): Promise<RepositorySummary[]> {
    if (repositories.length === 0) return [];
    const ids = repositories.map((repository) => repository.id);

    const [metricsByRepo, vulnerabilitiesByRepo] = await Promise.all([
      this.metricsService.getMetricsByRepository(ids),
      includeVulnerabilities
        ? this.fetchVulnerabilitiesGroupedByRepository(ids)
        : Promise.resolve(new Map<number, RepositoryVulnerabilityItem[]>()),
    ]);

    return repositories.map((repository) => {
      const metrics =
        metricsByRepo.get(repository.id) ?? this.metricsService.emptyMetrics();
      const hasVulnerabilities = metrics.vulnerabilities.total > 0;

      return {
        id: repository.id,
        platform: repository.platform,
        externalId: repository.externalId,
        name: repository.name,
        pathWithNamespace: repository.pathWithNamespace,
        webUrl: repository.webUrl,
        defaultBranch: repository.defaultBranch,
        lastScannedAt: repository.lastScannedAt,
        hasVulnerabilities,
        dependencies: metrics.dependencies,
        vulnerabilities: {
          ...metrics.vulnerabilities,
          ...(includeVulnerabilities
            ? { items: vulnerabilitiesByRepo.get(repository.id) ?? [] }
            : {}),
        },
      };
    });
  }

  private async fetchVulnerabilitiesGroupedByRepository(
    repositoryIds: number[],
  ){
    const grouped = new Map<number, RepositoryVulnerabilityItem[]>();
    if (repositoryIds.length === 0) return grouped;

    const rows = await this.vulnerabilityModel.findAll({
      where: { repositoryId: repositoryIds },
      include: [
        {
          model: Dependency,
          attributes: ['id', 'name', 'currentVersion', 'latestVersion'],
        },
      ],
      order: [
        ['severityRank', 'DESC'],
        ['id', 'ASC'],
      ],
    });

    for (const row of rows) {
      const list = grouped.get(row.repositoryId) ?? [];
      list.push(this.mapVulnerabilityItem(row));
      grouped.set(row.repositoryId, list);
    }

    return grouped;
  }

  private mapVulnerabilityItem(row: Vulnerability): RepositoryVulnerabilityItem {
    return {
      id: row.id,
      osvId: row.osvId,
      description: row.description,
      severity: row.severity,
      affectedVersion: row.affectedVersion,
      fixedVersion: row.fixedVersion,
      advisoryUrl: `https://osv.dev/vulnerability/${row.osvId}`,
      dependency: row.dependency
        ? {
            id: row.dependency.id,
            name: row.dependency.name,
            currentVersion: row.dependency.currentVersion,
            latestVersion: row.dependency.latestVersion ?? null,
          }
        : null,
    };
  }
}