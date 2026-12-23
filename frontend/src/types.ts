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
