import { Module } from '@nestjs/common';
import { SequelizeModule } from '@nestjs/sequelize';
import { Repository } from '../database/models/repository.model.js';
import { Vulnerability } from '../database/models/vulnerability.model.js';
import { RepositoriesModule } from '../repositories/repositories.module.js';
import { DashboardController } from './dashboard.controller.js';
import { DashboardService } from './dashboard.service.js';

@Module({
  imports: [
    SequelizeModule.forFeature([Repository, Vulnerability]),
    RepositoriesModule,
  ],
  controllers: [DashboardController],
  providers: [DashboardService],
})
export class DashboardModule {}