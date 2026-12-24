-- CyberGuard Release Gate & SonarQube Quality Gate Snapshots
-- Note: SonarQube authentication tokens are NEVER stored in the database.

CREATE TABLE sonarqube_snapshots (
    id                       UUID          PRIMARY KEY,
    project_id               UUID          NOT NULL,
    sonar_project_key        VARCHAR(200)  NOT NULL,
    sonar_base_url           VARCHAR(300)  NOT NULL,
    quality_gate_status      VARCHAR(24)   NOT NULL,
    conditions_json          VARCHAR(4000),
    bugs                     INTEGER,
    vulnerabilities          INTEGER,
    security_hotspots        INTEGER,
    code_smells              INTEGER,
    coverage                 DOUBLE PRECISION,
    duplicated_lines_density DOUBLE PRECISION,
    ncloc                    INTEGER,
    reliability_rating       VARCHAR(8),
    security_rating          VARCHAR(8),
    sqale_rating             VARCHAR(8),
    measures_available       BOOLEAN       NOT NULL DEFAULT FALSE,
    message                  VARCHAR(1000),
    synced_by_id             UUID,
    synced_at                TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT fk_sonar_snapshot_project FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE,
    CONSTRAINT fk_sonar_snapshot_user FOREIGN KEY (synced_by_id) REFERENCES users (id) ON DELETE SET NULL
);

CREATE INDEX idx_sonar_snapshots_project_at ON sonarqube_snapshots (project_id, synced_at DESC);
