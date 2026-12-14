export enum Severity {
  LOW = 'LOW',
  MEDIUM = 'MEDIUM',
  HIGH = 'HIGH',
  URGENT = 'URGENT',
}
export interface VulnerabilityResult {
  id: string;
  description: string;
  severity: Severity | null; 
  affectedVersion: string;
  fixedVersion: string | null; 
}

export interface DependencyResult {
  name: string;
  currentVersion: string;
  latestVersion: string | null; 
  updatable: boolean;
  vulnerabilities: VulnerabilityResult[];
  error?: string;
}

export interface OsvVulnerability {
  id: string;
  summary?: string;
  details?: string;
  database_specific?: { severity?: string };
  affected?: Array<{
    package?: { name?: string; ecosystem?: string };
    ranges?: Array<{
      type?: string;
      events?: Array<{ introduced?: string; fixed?: string }>;
    }>;
  }>;
}

export const DEPENDENCY_STATUSES = ['safe', 'vulnerable', 'unanalyzed'] as const;
export type DependencyStatus = (typeof DEPENDENCY_STATUSES)[number];

export interface VulnerabilityListItem extends VulnerabilityResult {
  dependencyName: string;
  repositoryId: number;
  repositoryName: string;
}

export interface PackageJsonContent {
  name?: string;
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
}
