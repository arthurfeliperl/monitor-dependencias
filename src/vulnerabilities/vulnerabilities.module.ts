import { Module } from '@nestjs/common';
import { SequelizeModule } from '@nestjs/sequelize';
import { Dependency } from '../database/models/dependency.model.js';
import { Repository } from '../database/models/repository.model.js';
import { Vulnerability } from '../database/models/vulnerability.model.js';
import { RepositoriesModule } from '../repositories/repositories.module.js';
import { VulnerabilitiesController } from './vulnerabilities.controller.js';
import { VulnerabilitiesService } from './vulnerabilities.service.js';

@Module({
  imports: [
    SequelizeModule.forFeature([Vulnerability, Dependency, Repository]),
    RepositoriesModule,
  ],
  controllers: [VulnerabilitiesController],
  providers: [VulnerabilitiesService],
  exports: [VulnerabilitiesService],
})
export class VulnerabilitiesModule {}