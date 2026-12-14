// src/dashboard/vulnerabilities.controller.ts
import { Controller, Get, Param, ParseIntPipe, Query } from '@nestjs/common';
import {
  parseOptionalPositiveInt,
  parseSeverity,
} from '../common/query-parsers.js';
import { VulnerabilitiesService } from './vulnerabilities.service.js';

@Controller('vulnerabilities')
export class VulnerabilitiesController {
  constructor(private readonly vulnerabilitiesService: VulnerabilitiesService) {}

  // GET /vulnerabilities?severity=URGENT|HIGH|MEDIUM|LOW|UNCLASSIFIED&repositoryId=5&packageName=lodash&page=1&limit=20
  @Get()
  list(
    @Query('severity') severity?: string,
    @Query('repositoryId') repositoryId?: string,
    @Query('packageName') packageName?: string,
    @Query('page') page?: string,
    @Query('limit') limit?: string,
  ) {
    return this.vulnerabilitiesService.list({
      severity: parseSeverity(severity),
      repositoryId: parseOptionalPositiveInt('repositoryId', repositoryId),
      packageName: packageName?.trim() || undefined,
      page: parseOptionalPositiveInt('page', page) ?? 1,
      limit: Math.min(parseOptionalPositiveInt('limit', limit) ?? 20, 100),
    });
  }

  // GET /vulnerabilities/42
  @Get(':id')
  getOne(@Param('id', ParseIntPipe) id: number) {
    return this.vulnerabilitiesService.getOne(id);
  }
}