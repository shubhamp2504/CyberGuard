-- CyberGuard Phase 3 Schema: Scan Jobs, Tool Executions, and Normalized Findings

CREATE TABLE scan_jobs (
    id                UUID          PRIMARY KEY,
    project_id        UUID          NOT NULL,
    asset_id          UUID          NOT NULL,
    requested_by_id   UUID          NOT NULL,
    scan_profile      VARCHAR(32)   NOT NULL DEFAULT 'SOURCE_BASELINE',
    status            VARCHAR(24)   NOT NULL DEFAULT 'QUEUED',
    requested_methods VARCHAR(500)  NOT NULL,
    source_kind       VARCHAR(32)   NOT NULL,
    source_label      VARCHAR(500)  NOT NULL,
    idempotency_key   VARCHAR(128)  UNIQUE,
    total_findings    INTEGER       NOT NULL DEFAULT 0,
    critical_count    INTEGER       NOT NULL DEFAULT 0,
    high_count        INTEGER       NOT NULL DEFAULT 0,
    medium_count      INTEGER       NOT NULL DEFAULT 0,
    low_count         INTEGER       NOT NULL DEFAULT 0,
    info_count        INTEGER       NOT NULL DEFAULT 0,
    summary           VARCHAR(2000),
    error_message     VARCHAR(2000),
    cancel_requested  BOOLEAN       NOT NULL DEFAULT FALSE,
    created_at        TIMESTAMP WITH TIME ZONE NOT NULL,
    started_at        TIMESTAMP WITH TIME ZONE,
    finished_at       TIMESTAMP WITH TIME ZONE,
    updated_at        TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT fk_scan_jobs_project FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
    CONSTRAINT fk_scan_jobs_asset FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT fk_scan_jobs_user FOREIGN KEY (requested_by_id) REFERENCES users (id) ON DELETE RESTRICT
);

CREATE INDEX idx_scan_jobs_project_id ON scan_jobs (project_id);
CREATE INDEX idx_scan_jobs_asset_id ON scan_jobs (asset_id);
CREATE INDEX idx_scan_jobs_status ON scan_jobs (status);
CREATE INDEX idx_scan_jobs_created_at ON scan_jobs (created_at DESC);

CREATE TABLE scan_executions (
    id             UUID          PRIMARY KEY,
    scan_job_id    UUID          NOT NULL,
    tool_name      VARCHAR(64)   NOT NULL,
    tool_version   VARCHAR(128),
    status         VARCHAR(24)   NOT NULL,
    findings_count INTEGER       NOT NULL DEFAULT 0,
    message        VARCHAR(2000),
    duration_ms    BIGINT        NOT NULL DEFAULT 0,
    created_at     TIMESTAMP WITH TIME ZONE NOT NULL,
    finished_at    TIMESTAMP WITH TIME ZONE,
    CONSTRAINT fk_scan_exec_job FOREIGN KEY (scan_job_id) REFERENCES scan_jobs (id) ON DELETE CASCADE
);

CREATE INDEX idx_scan_exec_job_id ON scan_executions (scan_job_id);

CREATE TABLE findings (
    id                UUID          PRIMARY KEY,
    project_id        UUID          NOT NULL,
    asset_id          UUID          NOT NULL,
    scan_job_id       UUID          NOT NULL,
    tool_name         VARCHAR(64)   NOT NULL,
    rule_id           VARCHAR(255)  NOT NULL,
    fingerprint       VARCHAR(64)   NOT NULL,
    title             VARCHAR(300)  NOT NULL,
    description       VARCHAR(2000) NOT NULL,
    category          VARCHAR(64)   NOT NULL,
    severity          VARCHAR(24)   NOT NULL,
    confidence        VARCHAR(24)   NOT NULL,
    status            VARCHAR(24)   NOT NULL DEFAULT 'OPEN',
    file_path         VARCHAR(1000),
    line_number       INTEGER,
    redacted_evidence VARCHAR(2000),
    impact            VARCHAR(2000),
    remediation       VARCHAR(2000),
    reference_url     VARCHAR(1000),
    first_seen_at     TIMESTAMP WITH TIME ZONE NOT NULL,
    last_seen_at      TIMESTAMP WITH TIME ZONE NOT NULL,
    created_at        TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_at        TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT fk_findings_project FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
    CONSTRAINT fk_findings_asset FOREIGN KEY (asset_id) REFERENCES assets (id) ON DELETE CASCADE,
    CONSTRAINT fk_findings_scan_job FOREIGN KEY (scan_job_id) REFERENCES scan_jobs (id) ON DELETE CASCADE,
    CONSTRAINT uq_findings_asset_fingerprint UNIQUE (asset_id, fingerprint)
);

CREATE INDEX idx_findings_project_id ON findings (project_id);
CREATE INDEX idx_findings_asset_id ON findings (asset_id);
CREATE INDEX idx_findings_scan_job_id ON findings (scan_job_id);
CREATE INDEX idx_findings_severity ON findings (severity);
CREATE INDEX idx_findings_status ON findings (status);
CREATE INDEX idx_findings_category ON findings (category);
