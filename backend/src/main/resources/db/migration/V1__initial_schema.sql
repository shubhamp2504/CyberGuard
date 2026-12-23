-- CyberGuard Phase 1 Initial Schema (PostgreSQL / H2 PostgreSQL-mode compatible)

CREATE TABLE roles (
    id          SMALLINT     PRIMARY KEY,
    name        VARCHAR(32)  NOT NULL UNIQUE,
    description VARCHAR(255) NOT NULL
);

INSERT INTO roles (id, name, description) VALUES
    (1, 'ADMIN',            'Full platform administration, user management, and cross-project access'),
    (2, 'SECURITY_ANALYST', 'Cross-project assessment visibility, triage, and reporting'),
    (3, 'DEVELOPER',        'Create and manage owned projects, assets, and remediation tasks'),
    (4, 'READ_ONLY',        'Read-only access to assigned or owned projects and reports');

CREATE TABLE users (
    id            UUID         PRIMARY KEY,
    email         VARCHAR(255) NOT NULL UNIQUE,
    full_name     VARCHAR(160) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    enabled       BOOLEAN      NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_at    TIMESTAMP WITH TIME ZONE NOT NULL
);

CREATE INDEX idx_users_email ON users (email);

CREATE TABLE user_roles (
    user_id UUID     NOT NULL,
    role_id SMALLINT NOT NULL,
    PRIMARY KEY (user_id, role_id),
    CONSTRAINT fk_user_roles_user FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    CONSTRAINT fk_user_roles_role FOREIGN KEY (role_id) REFERENCES roles (id) ON DELETE RESTRICT
);

CREATE TABLE projects (
    id                   UUID          PRIMARY KEY,
    name                 VARCHAR(120)  NOT NULL,
    description          VARCHAR(2000),
    owner_id             UUID          NOT NULL,
    repository_reference VARCHAR(500),
    environment_type     VARCHAR(32)   NOT NULL DEFAULT 'DEVELOPMENT',
    archived             BOOLEAN       NOT NULL DEFAULT FALSE,
    created_at           TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_at           TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT fk_projects_owner FOREIGN KEY (owner_id) REFERENCES users (id) ON DELETE RESTRICT,
    CONSTRAINT uq_projects_owner_name UNIQUE (owner_id, name)
);

CREATE INDEX idx_projects_owner_id ON projects (owner_id);
CREATE INDEX idx_projects_created_at ON projects (created_at DESC);

CREATE TABLE audit_events (
    id            UUID         PRIMARY KEY,
    actor_id      UUID,
    actor_email   VARCHAR(255),
    action        VARCHAR(64)  NOT NULL,
    resource_type VARCHAR(64)  NOT NULL,
    resource_id   VARCHAR(128),
    outcome       VARCHAR(24)  NOT NULL,
    details       VARCHAR(2000),
    ip_address    VARCHAR(64),
    created_at    TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT fk_audit_events_actor FOREIGN KEY (actor_id) REFERENCES users (id) ON DELETE SET NULL
);

CREATE INDEX idx_audit_events_created_at ON audit_events (created_at DESC);
CREATE INDEX idx_audit_events_actor_id ON audit_events (actor_id);
CREATE INDEX idx_audit_events_action ON audit_events (action);
