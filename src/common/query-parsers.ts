import { BadRequestException } from '@nestjs/common';
import {
  DEPENDENCY_STATUSES,
  type DependencyStatus,
  Severity,
} from '../scanner/scanner.types.js';

export type SeverityFilter = Severity | 'UNCLASSIFIED';

export function parseStatus(value?: string): DependencyStatus | undefined {
  if (value === undefined) return undefined;
  if (!(DEPENDENCY_STATUSES as readonly string[]).includes(value)) {
    throw new BadRequestException(
      `status inválido. Use: ${DEPENDENCY_STATUSES.join(', ')}`,
    );
  }
  return value as DependencyStatus;
}

export function parseSeverity(value?: string): SeverityFilter | undefined {
  if (value === undefined) return undefined;
  const normalized = value.trim().toUpperCase();
  if (normalized === 'UNCLASSIFIED') return 'UNCLASSIFIED';

  if (!(Object.values(Severity) as string[]).includes(normalized)) {
    throw new BadRequestException(
      `severity inválida. Use: ${[...Object.values(Severity), 'UNCLASSIFIED'].join(', ')}`,
    );
  }
  return normalized as Severity;
}

export function parseBoolean(name: string, value?: string): boolean | undefined {
  if (value === undefined) return undefined;
  if (value !== 'true' && value !== 'false') {
    throw new BadRequestException(`${name} deve ser true ou false`);
  }
  return value === 'true';
}

export function parseOptionalPositiveInt(
  name: string,
  value?: string,
): number | undefined {
  if (value === undefined) return undefined;
  const parsed = Number(value);
  if (!Number.isInteger(parsed) || parsed < 1) {
    throw new BadRequestException(
      `${name} deve ser um número inteiro maior que zero`,
    );
  }
  return parsed;
}