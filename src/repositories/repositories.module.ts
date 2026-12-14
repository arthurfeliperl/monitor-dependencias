import { Module } from '@nestjs/common';
import { SequelizeModule } from '@nestjs/sequelize';
import { Dependency } from '../database/models/dependency.model.js';
import { Repository } from '../database/models/repository.model.js';
import { Vulnerability } from '../database/models/vulnerability.model.js';
import { GitlabModule } from '../gitlab/gitlab.module.js';
import { ScannerModule } from '../scanner/scanner.module.js';
import { RepositoriesController } from './repositories.controller.js';
import { RepositoriesService } from './repositories.service.js';
import { RepositoryAccessService } from './repository-access.service.js';
import { RepositoryMetricsService } from './repository-metrics.service.js';
import { ScannerService } from '../scanner/scanner.service.js';

@Module({
  imports: [
    SequelizeModule.forFeature([Repository, Dependency, Vulnerability]),
    GitlabModule,
    ScannerModule,
  ],
  controllers: [RepositoriesController],
  providers: [
    RepositoriesService,
    RepositoryAccessService,
    RepositoryMetricsService,
  ],
  exports: [RepositoryAccessService, RepositoryMetricsService,],
})
export class RepositoriesModule {}