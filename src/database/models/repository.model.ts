import { Column, DataType, HasMany, Model, Table } from 'sequelize-typescript';
import { Dependency } from './dependency.model.js';
import { Vulnerability } from './vulnerability.model.js';

export type RepositoryPlatform = 'GITLAB' | 'AZURE_DEVOPS';

@Table({
  tableName: 'repositories',
  indexes: [{ unique: true, fields: ['platform', 'externalId'] }],
})
export class Repository extends Model {
  declare id: number;

  @Column({ type: DataType.STRING, allowNull: false })
  declare platform: RepositoryPlatform;

  @Column({ type: DataType.INTEGER, allowNull: false })
  declare externalId: number;

  @Column({ type: DataType.STRING, allowNull: false })
  declare name: string;

  @Column({ type: DataType.STRING, allowNull: false })
  declare pathWithNamespace: string;

  @Column({ type: DataType.STRING, allowNull: true })
  declare webUrl: string | null;

  @Column({ type: DataType.STRING, allowNull: true })
  declare defaultBranch: string | null;

  @Column({ type: DataType.DATE, allowNull: true })
  declare lastScannedAt: Date | null;

  @HasMany(() => Dependency)
  declare dependencies: Dependency[];

  @HasMany(() => Vulnerability)
  declare vulnerabilities: Vulnerability[];
}