import { Module } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { SequelizeModule } from '@nestjs/sequelize';
import { AuthModule } from './auth/auth.module.js';
import { ScannerModule } from './scanner/scanner.module.js';
import { RepositoriesModule } from './repositories/repositories.module.js';
import { DashboardModule } from './dashboard/dashboard.module.js';
import { VulnerabilitiesModule } from './vulnerabilities/vulnerabilities.module.js';

@Module({
  imports: [

    ConfigModule.forRoot({ isGlobal: true }),

    SequelizeModule.forRootAsync({
      inject: [ConfigService],
      useFactory: (config: ConfigService) => ({
        dialect: 'postgres',
        host: config.getOrThrow<string>('DB_HOST'),
        port: Number(config.getOrThrow<string>('DB_PORT')),
        username: config.getOrThrow<string>('DB_USER'),
        password: config.getOrThrow<string>('DB_PASSWORD'),
        database: config.getOrThrow<string>('DB_NAME'),

      
        autoLoadModels: true,
        synchronize: true,
      }),
    }),

    AuthModule,
    ScannerModule,
    RepositoriesModule,
    DashboardModule,
    VulnerabilitiesModule,
  ],
})
export class AppModule {}
