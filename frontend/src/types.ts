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
