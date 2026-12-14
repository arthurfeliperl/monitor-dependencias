import { Module } from '@nestjs/common';
import { GitlabService } from './gitlab.service.js';

@Module({
  providers: [GitlabService],
  exports: [GitlabService],
})
export class GitlabModule {}