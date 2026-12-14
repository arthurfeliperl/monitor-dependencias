import { Injectable } from '@nestjs/common';
import { InjectModel } from '@nestjs/sequelize';
import {
  addCount,
  emptySeverityCounts,
  type SeverityCounts,
  totalOf,
} from '../common/severity-counts.js';
import { Dependency } from '../database/models/dependency.model.js';
import { Vulnerability } from '../database/models/vulnerability.model.js';

export interface RepositoryMetrics {
  dependencies: { total: number; updatable: number };
  vulnerabilities: { total: number; bySeverity: SeverityCounts };
}

@Injectable()
export class RepositoryMetricsService {
  constructor(
    @InjectModel(Dependency)
    private readonly dependencyModel: typeof Dependency,
    @InjectModel(Vulnerability)
    private readonly vulnerabilityModel: typeof Vulnerability,
  ) {}

  emptyMetrics(): RepositoryMetrics {
    const bySeverity = emptySeverityCounts();
    return {
      dependencies: { total: 0, updatable: 0 },
      vulnerabilities: { total: 0, bySeverity },
    };
  }

  async getMetricsByRepository(repositoryIds: number[]) {
    const result = new Map<number, RepositoryMetrics>();
    if (repositoryIds.length === 0) return result;

    const [dependencyRows, updatableRows, severityRows] = await Promise.all([
      this.dependencyModel.count({
        where: { repositoryId: repositoryIds },
        group: ['repositoryId'],
      }),
      this.dependencyModel.count({
        where: { repositoryId: repositoryIds, updatable: true },
        group: ['repositoryId'],
      }),
      this.vulnerabilityModel.count({
        where: { repositoryId: repositoryIds },
        group: ['repositoryId', 'severity'],
      }),
    ]);

    const dependencyTotals = new Map<number, number>();
    for (const row of dependencyRows) {
      dependencyTotals.set(Number(row.repositoryId), Number(row.count));
    }

    const updatableTotals = new Map<number, number>();
    for (const row of updatableRows) {
      updatableTotals.set(Number(row.repositoryId), Number(row.count));
    }

    const severityByRepository = new Map<number, SeverityCounts>();
    for (const row of severityRows) {
      const repoId = Number(row.repositoryId);
      const counts = severityByRepository.get(repoId) ?? emptySeverityCounts();
      addCount(counts, row.severity as string | null, Number(row.count));
      severityByRepository.set(repoId, counts);
    }

    for (const repoId of repositoryIds) {
      const bySeverity =
        severityByRepository.get(repoId) ?? emptySeverityCounts();
      result.set(repoId, {
        dependencies: {
          total: dependencyTotals.get(repoId) ?? 0,
          updatable: updatableTotals.get(repoId) ?? 0,
        },
        vulnerabilities: {
          total: totalOf(bySeverity),
          bySeverity,
        },
      });
    }

    return result;
  }

  async getGlobalMetrics(repositoryIds: number[]): Promise<RepositoryMetrics> {
    if (repositoryIds.length === 0) return this.emptyMetrics();

    const bySeverity = emptySeverityCounts();
    const [dependencyTotal, updatableTotal, severityRows] = await Promise.all([
      this.dependencyModel.count({ where: { repositoryId: repositoryIds } }),
      this.dependencyModel.count({
        where: { repositoryId: repositoryIds, updatable: true },
      }),
      this.vulnerabilityModel.count({
        where: { repositoryId: repositoryIds },
        group: ['severity'],
      }),
    ]);

    for (const row of severityRows) {
      addCount(bySeverity, row.severity as string | null, Number(row.count));
    }

    return {
      dependencies: { total: dependencyTotal, updatable: updatableTotal },
      vulnerabilities: { total: totalOf(bySeverity), bySeverity },
    };
  }
}