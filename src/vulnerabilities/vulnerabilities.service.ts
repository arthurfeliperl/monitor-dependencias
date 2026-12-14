// src/dashboard/vulnerabilities.service.ts
import { Injectable, NotFoundException } from '@nestjs/common';
import { InjectModel } from '@nestjs/sequelize';
import { Op } from 'sequelize';
import type { SeverityFilter } from '../common/query-parsers.js';
import { Dependency } from '../database/models/dependency.model.js';
import { Repository } from '../database/models/repository.model.js';
import { Vulnerability } from '../database/models/vulnerability.model.js';
import { RepositoryAccessService } from '../repositories/repository-access.service.js';

export interface VulnerabilityFilters {
  severity?: SeverityFilter;
  repositoryId?: number;
  packageName?: string;
  page: number;
  limit: number;
}

@Injectable()
export class VulnerabilitiesService {
  constructor(
    @InjectModel(Vulnerability)
    private readonly vulnerabilityModel: typeof Vulnerability,
    private readonly access: RepositoryAccessService,
  ) {}

  async list(filters: VulnerabilityFilters) {
    const { severity, repositoryId, packageName, page, limit } = filters;
    const scope = await this.access.resolveScope(repositoryId);
    if (scope.length === 0) {
      return { total: 0, page, limit, totalPages: 0, items: [] };
    }

    const where: Record<string, unknown> = { repositoryId: scope };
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
        { model: Repository, attributes: ['id', 'name', 'pathWithNamespace'] },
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
      items: rows.map((row) => ({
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
        repository: row.repository
          ? {
              id: row.repository.id,
              name: row.repository.name,
              pathWithNamespace: row.repository.pathWithNamespace,
            }
          : null,
      })),
    };
  }

  async getOne(id: number) {
    const vulnerability = await this.vulnerabilityModel.findByPk(id, {
      include: [Dependency, Repository],
    });
    if (!vulnerability) {
      throw new NotFoundException('Vulnerabilidade não encontrada ou sem acesso');
    }

    try {
      await this.access.assertCanSee(vulnerability.repositoryId);
    } catch {
      throw new NotFoundException('Vulnerabilidade não encontrada ou sem acesso');
    }

    return {
      id: vulnerability.id,
      osvId: vulnerability.osvId,
      description: vulnerability.description,
      severity: vulnerability.severity,
      affectedVersion: vulnerability.affectedVersion,
      fixedVersion: vulnerability.fixedVersion,
      advisoryUrl: `https://osv.dev/vulnerability/${vulnerability.osvId}`,
      dependency: {
        id: vulnerability.dependency.id,
        name: vulnerability.dependency.name,
        currentVersion: vulnerability.dependency.currentVersion,
        latestVersion: vulnerability.dependency.latestVersion,
      },
      repository: {
        id: vulnerability.repository.id,
        name: vulnerability.repository.name,
        pathWithNamespace: vulnerability.repository.pathWithNamespace,
        webUrl: vulnerability.repository.webUrl,
      },
    };
  }
}