import {
  BelongsTo,
  Column,
  DataType,
  ForeignKey,
  HasMany,
  Model,
  Table,
} from 'sequelize-typescript';
import type { DependencyStatus } from '../../scanner/scanner.types.js';
import type { Relation } from '../relation.type.js';
import { Repository } from './repository.model.js';
import { Vulnerability } from './vulnerability.model.js';

// Uma dependência de um repositório, com o resultado da última verificação (RN10 a RN12).
@Table({
  tableName: 'dependencies',
  indexes: [{ fields: ['repositoryId'] }, { fields: ['status'] }],
})
export class Dependency extends Model {
  declare id: number;

  @ForeignKey(() => Repository)
  @Column({ type: DataType.INTEGER, allowNull: false })
  declare repositoryId: number;

  @BelongsTo(() => Repository)
  declare repository: Relation<Repository>;

  @Column({ type: DataType.STRING, allowNull: false })
  declare name: string;

  @Column({ type: DataType.STRING, allowNull: false })
  declare currentVersion: string;

  @Column({ type: DataType.STRING, allowNull: true })
  declare latestVersion: string | null;

  @Column({ type: DataType.BOOLEAN, allowNull: false, defaultValue: false })
  declare updatable: boolean;

  // safe, vulnerable ou unanalyzed.
  @Column({ type: DataType.STRING, allowNull: false })
  declare status: DependencyStatus;

  // Motivo de não ter sido analisada (quando status = unanalyzed).
  @Column({ type: DataType.TEXT, allowNull: true })
  declare error: string | null;

  @HasMany(() => Vulnerability)
  declare vulnerabilities: Vulnerability[];
}