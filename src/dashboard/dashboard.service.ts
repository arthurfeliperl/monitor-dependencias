import { Injectable } from '@nestjs/common';
import { InjectModel } from '@nestjs/sequelize';
import type { SeverityCounts } from '../common/severity-counts.js';
import { Repository } from '../database/models/repository.model.js';
import { Vulnerability } from '../database/models/vulnerability.model.js';
import { RepositoryAccessService } from '../repositories/repository-access.service.js';
import { RepositoryMetricsService } from '../repositories/repository-metrics.service.js';

export interface DashboardSummary {
  repositories: number;
  repositoriesBreakdown: {
    withVulnerabilities: number;
    withoutVulnerabilities: number;
  };
  dependencies: { total: number; updatable: number };
  vulnerabilities: { total: number; bySeverity: SeverityCounts };
  lastScanAt: Date | null;
}

@Injectable()
export class DashboardService {
  constructor(
    @InjectModel(Repository)
    private readonly repositoryModel: typeof Repository,
    @InjectModel(Vulnerability)
    private readonly vulnerabilityModel: typeof Vulnerability,
    private readonly access: RepositoryAccessService,
    private readonly metricsService: RepositoryMetricsService,
  ) {}

  async getSummary(repositoryId?: number): Promise<DashboardSummary> {
    const ids = await this.access.resolveScope(repositoryId);

    if (ids.length === 0) {
      const empty = this.metricsService.emptyMetrics();
      return {
        repositories: 0,
        repositoriesBreakdown: {
          withVulnerabilities: 0,
          withoutVulnerabilities: 0,
        },
        dependencies: empty.dependencies,
        vulnerabilities: empty.vulnerabilities,
        lastScanAt: null,
      };
    }

    const [metrics, vulnerableRepoRows, lastScanAt] = await Promise.all([
      this.metricsService.getGlobalMetrics(ids),
      this.vulnerabilityModel.findAll({
        attributes: ['repositoryId'],
        where: { repositoryId: ids },
        group: ['repositoryId'],
        raw: true,
      }),
      this.repositoryModel.max('lastScannedAt', { where: { id: ids } }),
    ]);

    const withVulnerabilities = vulnerableRepoRows.length;
    const withoutVulnerabilities = Math.max(0, ids.length - withVulnerabilities);

    return {
      repositories: ids.length,
      repositoriesBreakdown: {
        withVulnerabilities,
        withoutVulnerabilities,
      },
      dependencies: metrics.dependencies,
      vulnerabilities: metrics.vulnerabilities,
      lastScanAt: (lastScanAt as Date | null) ?? null,
    };
  }
}