import { Injectable, NotFoundException } from '@nestjs/common';
import { InjectModel } from '@nestjs/sequelize';
import { Op } from 'sequelize';
import { Repository } from '../database/models/repository.model.js';
import { GitlabService } from '../gitlab/gitlab.service.js';

const VISIBLE_PROJECTS_TTL_MS = 60 * 1000;

@Injectable()
export class RepositoryAccessService {
  private cache?: { at: number; projectIds: number[] };

  constructor(
    @InjectModel(Repository)
    private readonly repositoryModel: typeof Repository,
    private readonly gitlabService: GitlabService,
  ) {}

  invalidateCache(): void {
    this.cache = undefined;
  }

  private async getVisibleGitlabProjectIds(): Promise<number[]> {
    if (this.cache && Date.now() - this.cache.at < VISIBLE_PROJECTS_TTL_MS) {
      return this.cache.projectIds;
    }
    const projects = await this.gitlabService.listMyProjects();
    const projectIds = projects.map((project) => project.id);
    this.cache = { at: Date.now(), projectIds };
    return projectIds;
  }

  async getVisibleRepositoryIds(): Promise<number[]> {
    const projectIds = await this.getVisibleGitlabProjectIds();
    if (projectIds.length === 0) return [];

    const repositories = await this.repositoryModel.findAll({
      attributes: ['id'],
      where: { platform: 'GITLAB', externalId: { [Op.in]: projectIds } },
    });
    return repositories.map((repository) => repository.id);
  }

  async assertCanSee(repositoryId: number): Promise<void> {
    const visibleIds = await this.getVisibleRepositoryIds();
    if (!visibleIds.includes(repositoryId)) {
      throw new NotFoundException('Repositório não encontrado ou sem acesso');
    }
  }

  async resolveScope(repositoryId?: number): Promise<number[]> {
    const visibleIds = await this.getVisibleRepositoryIds();
    if (repositoryId === undefined) return visibleIds;
    if (!visibleIds.includes(repositoryId)) {
      throw new NotFoundException('Repositório não encontrado ou sem acesso');
    }
    return [repositoryId];
  }
}