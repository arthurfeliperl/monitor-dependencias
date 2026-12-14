import { Controller, Get, Query } from '@nestjs/common';
import { parseOptionalPositiveInt } from '../common/query-parsers.js';
import { type DashboardSummary, DashboardService } from './dashboard.service.js';

@Controller('dashboard')
export class DashboardController {
  constructor(private readonly dashboardService: DashboardService) {}

  @Get('summary')
  getSummary(
    @Query('repositoryId') repositoryId?: string,
  ): Promise<DashboardSummary> {
    return this.dashboardService.getSummary(
      parseOptionalPositiveInt('repositoryId', repositoryId),
    );
  }
}