import {
  type DependencyResult,
  type DependencyStatus,
  Severity,
  type VulnerabilityListItem,
} from './scanner.types.js';

const SEVERITY_RANK: Record<Severity, number> = {
  [Severity.URGENT]: 4,
  [Severity.HIGH]: 3,
  [Severity.MEDIUM]: 2,
  [Severity.LOW]: 1,
};

function rank(severity: Severity | null): number {
  return severity ? SEVERITY_RANK[severity] : 0;
}


export function getStatus(dependency: DependencyResult): DependencyStatus {
  if (dependency.error) return 'unanalyzed';
  return dependency.vulnerabilities.length === 0 ? 'safe' : 'vulnerable';
}

export function filterDependencies(
  results: DependencyResult[],
  status?: DependencyStatus,
  updatable?: boolean,
): DependencyResult[] {
  return results.filter(
    (dependency) =>
      (status === undefined || getStatus(dependency) === status) &&
      (updatable === undefined || dependency.updatable === updatable),
  );
}

export function listVulnerabilities(
  results: DependencyResult[],
  repository: { id: number; name: string },
  severity?: Severity,
): VulnerabilityListItem[] {
  return results
    .flatMap((dependency) =>
      dependency.vulnerabilities.map((vulnerability) => ({
        ...vulnerability,
        dependencyName: dependency.name,
        repositoryId: repository.id,
        repositoryName: repository.name,
      })),
    )
    .filter((item) => severity === undefined || item.severity === severity)
    .sort((a, b) => rank(b.severity) - rank(a.severity));
}
