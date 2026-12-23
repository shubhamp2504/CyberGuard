-- CyberGuard Phase 4 Schema: Unified Endpoint Inventory (OpenAPI 3.x + Legacy Spring MVC Source Discovery)

CREATE TABLE endpoint_inventory (
    id               UUID          PRIMARY KEY,
    project_id       UUID          NOT NULL,
    asset_id         UUID          NOT NULL,
    source_kind      VARCHAR(32)   NOT NULL,
    http_method      VARCHAR(16)   NOT NULL,
    path             VARCHAR(1000) NOT NULL,
    controller_class VARCHAR(255),
    handler_method   VARCHAR(255),
    response_mode    VARCHAR(32)   NOT NULL DEFAULT 'UNKNOWN',
    auth_status      VARCHAR(32)   NOT NULL DEFAULT 'MISSING',
    security_details VARCHAR(1000),
    review_flags     VARCHAR(1000),
    file_path        VARCHAR(1000),
    line_number      INTEGER,
    created_at       TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_at       TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT fk_endpoints_project FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
    CONSTRAINT fk_endpoints_asset FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT uq_endpoints_asset_route UNIQUE (asset_id, source_kind, http_method, path)
);

CREATE INDEX idx_endpoints_project_id ON endpoint_inventory (project_id);
CREATE INDEX idx_endpoints_asset_id ON endpoint_inventory (asset_id);
CREATE INDEX idx_endpoints_auth_status ON endpoint_inventory (auth_status);
CREATE INDEX idx_endpoints_source_kind ON endpoint_inventory (source_kind);
