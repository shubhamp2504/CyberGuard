-- CyberGuard Phase 2 Schema: Assets (multi-module hierarchy), Authorisation Records, Staging Allowlist

CREATE TABLE assets (
    id                   UUID          PRIMARY KEY,
    project_id           UUID          NOT NULL,
    parent_asset_id      UUID,
    name                 VARCHAR(160)  NOT NULL,
    asset_type           VARCHAR(32)   NOT NULL,
    canonical_target     VARCHAR(1000) NOT NULL,
    owner_contact        VARCHAR(255)  NOT NULL,
    authorisation_status VARCHAR(32)   NOT NULL DEFAULT 'PENDING',
    approved_scope       VARCHAR(2000),
    exclusions           VARCHAR(2000),
    allowed_test_methods VARCHAR(500)  NOT NULL DEFAULT 'SAST,SECRETS,SCA',
    window_start         TIMESTAMP WITH TIME ZONE,
    window_end           TIMESTAMP WITH TIME ZONE,
    created_at           TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_at           TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT fk_assets_project FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
    CONSTRAINT fk_assets_parent FOREIGN KEY (parent_asset_id) REFERENCES assets (id) ON DELETE SET NULL,
    CONSTRAINT uq_assets_project_name UNIQUE (project_id, name)
);

CREATE INDEX idx_assets_project_id ON assets (project_id);
CREATE INDEX idx_assets_parent_id ON assets (parent_asset_id);
CREATE INDEX idx_assets_auth_status ON assets (authorisation_status);

CREATE TABLE authorisation_records (
    id                 UUID          PRIMARY KEY,
    asset_id           UUID          NOT NULL,
    status             VARCHAR(32)   NOT NULL,
    evidence_reference VARCHAR(1000) NOT NULL,
    approved_by_name   VARCHAR(160)  NOT NULL,
    recorded_by_id     UUID          NOT NULL,
    notes              VARCHAR(2000),
    valid_from         TIMESTAMP WITH TIME ZONE NOT NULL,
    valid_until        TIMESTAMP WITH TIME ZONE,
    created_at         TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT fk_auth_records_asset FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT fk_auth_records_recorded_by FOREIGN KEY (recorded_by_id) REFERENCES users (id) ON DELETE RESTRICT
);

CREATE INDEX idx_auth_records_asset_id ON authorisation_records (asset_id);
CREATE INDEX idx_auth_records_created_at ON authorisation_records (created_at DESC);

CREATE TABLE allowlist_entries (
    id                      UUID          PRIMARY KEY,
    host_or_cidr            VARCHAR(255)  NOT NULL UNIQUE,
    entry_type              VARCHAR(16)   NOT NULL,
    authorisation_reference VARCHAR(500)  NOT NULL,
    justification           VARCHAR(1000) NOT NULL,
    created_by_id           UUID          NOT NULL,
    expires_at              TIMESTAMP WITH TIME ZONE NOT NULL,
    active                  BOOLEAN       NOT NULL DEFAULT TRUE,
    created_at              TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_at              TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT fk_allowlist_created_by FOREIGN KEY (created_by_id) REFERENCES users (id) ON DELETE RESTRICT
);

CREATE INDEX idx_allowlist_active_expires ON allowlist_entries (active, expires_at);
