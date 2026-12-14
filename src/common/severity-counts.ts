import { Severity } from '../scanner/scanner.types.js';

// Contagem de vulnerabilidades por severidade (RN19).
// UNCLASSIFIED = vulnerabilidades para as quais o OSV não informou a severidade.
export type SeverityCounts = Record<Severity | 'UNCLASSIFIED', number>;

export function emptySeverityCounts(): SeverityCounts {
  return {
    [Severity.URGENT]: 0,
    [Severity.HIGH]: 0,
    [Severity.MEDIUM]: 0,
    [Severity.LOW]: 0,
    UNCLASSIFIED: 0,
  };
}

// Soma "amount" na severidade indicada (null ou desconhecida vira UNCLASSIFIED).
export function addCount(
  counts: SeverityCounts,
  severity: string | null | undefined,
  amount: number,
): void {
  const key = (
    severity && severity in counts ? severity : 'UNCLASSIFIED'
  ) as keyof SeverityCounts;
  counts[key] += amount;
}

export function totalOf(counts: SeverityCounts): number {
  return Object.values(counts).reduce((sum, value) => sum + value, 0);
}