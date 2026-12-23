export interface User {
  id: string;
  email: string;
  fullName: string;
  roles: string[];
  createdAt: string;
}

export type EnvironmentType = 'DEVELOPMENT' | 'STAGING' | 'PRODUCTION' | 'LAB';

export interface Project {
  id: string;
  name: string;
  description: string | null;
  ownerId: string;
  ownerName: string;
  ownerEmail: string;
  repositoryReference: string | null;
  environmentType: EnvironmentType;
  archived: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface CreateProjectPayload {
  name: string;
  description?: string;
  repositoryReference?: string;
  environmentType: EnvironmentType;
}

export interface UpdateProjectPayload {
  name?: string;
  description?: string;
  repositoryReference?: string;
  environmentType?: EnvironmentType;
  archived?: boolean;
}

export type AssetType =
  | 'WEBSITE'
  | 'API'
  | 'REPOSITORY'
  | 'MODULE'
  | 'CONTAINER_IMAGE'
  | 'CONFIG_BUNDLE';

export type AuthorisationStatus = 'PENDING' | 'AUTHORISED' | 'REVOKED' | 'EXPIRED';

export interface Asset {
  id: string;
  projectId: string;
  parentAssetId: string | null;
  parentAssetName: string | null;
  name: string;
  assetType: AssetType;
  canonicalTarget: string;
  ownerContact: string;
  authorisationStatus: AuthorisationStatus;
  approvedScope: string | null;
  exclusions: string | null;
  allowedTestMethods: string[];
  windowStart: string | null;
  windowEnd: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface CreateAssetPayload {
  name: string;
  assetType: AssetType;
  canonicalTarget: string;
  parentAssetId?: string | null;
  ownerContact: string;
  approvedScope?: string;
  exclusions?: string;
  allowedTestMethods?: string[];
}

export interface AuthorisationRecord {
  id: string;
  assetId: string;
  status: AuthorisationStatus;
  evidenceReference: string;
  approvedByName: string;
  recordedByEmail: string;
  notes: string | null;
  validFrom: string;
  validUntil: string | null;
  createdAt: string;
}

export interface CreateAuthorisationPayload {
  status: 'AUTHORISED' | 'REVOKED';
  evidenceReference: string;
  approvedByName: string;
  notes?: string;
  validUntil?: string;
}

export interface SafetyCheckResult {
  assetId: string;
  assetName: string;
  assetType: AssetType;
  requestedMethod: string;
  allowed: boolean;
  authorisationStatus: AuthorisationStatus;
  allowlistMatched: boolean;
  matchedAllowlistEntry: string | null;
  resolvedAddresses: string[];
  reasons: string[];
}

export type AllowlistEntryType = 'HOSTNAME' | 'CIDR';

export interface AllowlistEntry {
  id: string;
  hostOrCidr: string;
  entryType: AllowlistEntryType;
  authorisationReference: string;
  justification: string;
  createdByEmail: string;
  expiresAt: string;
  active: boolean;
  currentlyEffective: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface CreateAllowlistPayload {
  hostOrCidr: string;
  entryType: AllowlistEntryType;
  authorisationReference: string;
  justification: string;
  expiresAt: string;
}

export interface PageResponse<T> {
  items: T[];
  page: number;
  size: number;
  totalItems: number;
  totalPages: number;
}

export interface DashboardSummary {
  totalProjects: number;
  authorisedAssets: number;
  completedScans: number;
  openFindings: number;
  scopeLabel: string;
  phaseStatusNotes: string[];
}

export interface AuditEvent {
  id: string;
  actorId: string | null;
  actorEmail: string | null;
  action: string;
  resourceType: string;
  resourceId: string | null;
  outcome: string;
  details: string | null;
  createdAt: string;
}

export interface HealthResponse {
  status: string;
  components?: Record<string, { status: string }>;
}

export interface ApiErrorPayload {
  status: number;
  error: string;
  message: string;
  fieldErrors?: Record<string, string>;
}

export type ScanStatus = 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'PARTIAL' | 'FAILED' | 'CANCELLED';
export type ExecutionStatus = 'COMPLETED' | 'SKIPPED' | 'FAILED' | 'CANCELLED';
export type FindingSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFORMATIONAL';
export type FindingConfidence = 'HIGH' | 'MEDIUM' | 'LOW';
export type FindingStatus =
  | 'OPEN'
  | 'ACCEPTED_RISK'
  | 'FALSE_POSITIVE'
  | 'IN_PROGRESS'
  | 'FIXED'
  | 'REOPENED';

export interface ScannerStatus {
  toolName: string;
  description: string;
  supportedMethods: string[];
  available: boolean;
  versionOrImage: string;
  availabilityNote: string;
}

export interface ScanExecution {
  id: string;
  toolName: string;
  toolVersion: string | null;
  status: ExecutionStatus;
  findingsCount: number;
  message: string | null;
  durationMs: number;
  finishedAt: string | null;
}

export interface ScanJob {
  id: string;
  projectId: string;
  projectName: string;
  assetId: string;
  assetName: string;
  requestedByEmail: string;
  scanProfile: string;
  status: ScanStatus;
  requestedMethods: string[];
  sourceKind: string;
  sourceLabel: string;
  totalFindings: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  infoCount: number;
  summary: string | null;
  errorMessage: string | null;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  executions: ScanExecution[];
}

export interface Finding {
  id: string;
  projectId: string;
  projectName: string;
  assetId: string;
  assetName: string;
  scanJobId: string;
  toolName: string;
  ruleId: string;
  title: string;
  description: string;
  category: string;
  severity: FindingSeverity;
  confidence: FindingConfidence;
  status: FindingStatus;
  filePath: string | null;
  lineNumber: number | null;
  redactedEvidence: string | null;
  impact: string | null;
  remediation: string | null;
  referenceUrl: string | null;
  firstSeenAt: string;
  lastSeenAt: string;
  updatedAt: string;
}

export type EndpointSourceKind = 'OPENAPI_3' | 'SPRING_MVC_SOURCE';
export type EndpointAuthStatus =
  | 'DECLARED'
  | 'MISSING'
  | 'ANON_OR_PUBLIC'
  | 'EXEMPT_BY_RULE'
  | 'INCONSISTENT';

export interface EndpointEntry {
  id: string;
  projectId: string;
  projectName: string;
  assetId: string;
  assetName: string;
  sourceKind: EndpointSourceKind;
  httpMethod: string;
  path: string;
  controllerClass: string | null;
  handlerMethod: string | null;
  responseMode: string;
  authStatus: EndpointAuthStatus;
  securityDetails: string | null;
  reviewFlags: string[];
  filePath: string | null;
  lineNumber: number | null;
  updatedAt: string;
}

export interface EndpointSummary {
  totalEndpoints: number;
  openApiCount: number;
  springMvcCount: number;
  missingAuthCount: number;
  anonOrPublicCount: number;
  bolaReviewCount: number;
}

export interface EndpointImportResult {
  sourceKind: EndpointSourceKind;
  discoveredCount: number;
  upsertedCount: number;
  anonOrMissingAuthCount: number;
  bolaReviewCount: number;
  notes: string[];
}

export type RemediationPriority = 'P1_CRITICAL' | 'P2_HIGH' | 'P3_MEDIUM' | 'P4_LOW';

export interface FindingComment {
  id: string;
  findingId: string;
  authorName: string;
  authorEmail: string;
  body: string;
  createdAt: string;
}

export interface RemediationTask {
  id: string;
  findingId: string;
  findingTitle: string;
  findingSeverity: FindingSeverity;
  findingStatus: FindingStatus;
  projectName: string;
  assetName: string;
  assigneeEmail: string | null;
  priority: RemediationPriority;
  dueDate: string | null;
  notes: string | null;
  updatedByEmail: string;
  updatedAt: string;
}

export interface RescanDiff {
  previousScanId: string;
  previousScanDate: string;
  newFindingsCount: number;
  persistingFindingsCount: number;
  resolvedSincePreviousCount: number;
}

export interface ReportFindingItem {
  id: string;
  toolName: string;
  ruleId: string;
  title: string;
  category: string;
  severity: FindingSeverity;
  confidence: FindingConfidence;
  status: FindingStatus;
  filePath: string | null;
  lineNumber: number | null;
  redactedEvidence: string | null;
  remediation: string | null;
  complianceTags: string[];
}

export interface ScanReport {
  scanId: string;
  projectName: string;
  assetName: string;
  assetType: string;
  targetScope: string;
  scanProfile: string;
  scanStatus: ScanStatus;
  generatedAt: string;
  scanStartedAt: string | null;
  scanFinishedAt: string | null;
  totalFindings: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  infoCount: number;
  rescanDiff: RescanDiff | null;
  toolExecutions: ScanExecution[];
  limitations: string[];
  findings: ReportFindingItem[];
}
