-- CyberGuard Phase 8 Schema: Threat Intelligence & CISA KEV Watchlist

CREATE TABLE threat_feed_syncs (
    id                  UUID          PRIMARY KEY,
    source              VARCHAR(64)   NOT NULL,
    catalog_version     VARCHAR(64),
    date_released       VARCHAR(64),
    status              VARCHAR(24)   NOT NULL,
    total_entries       INTEGER       NOT NULL DEFAULT 0,
    stack_matched_count INTEGER       NOT NULL DEFAULT 0,
    ransomware_count    INTEGER       NOT NULL DEFAULT 0,
    message             VARCHAR(1000),
    synced_by_id        UUID,
    synced_at           TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT fk_threat_sync_user FOREIGN KEY (synced_by_id) REFERENCES users (id) ON DELETE SET NULL
);

CREATE INDEX idx_threat_feed_syncs_at ON threat_feed_syncs (synced_at DESC);

CREATE TABLE threat_advisories (
    cve_id               VARCHAR(32)   PRIMARY KEY,
    vendor_project       VARCHAR(200)  NOT NULL,
    product              VARCHAR(255)  NOT NULL,
    vulnerability_name   VARCHAR(500)  NOT NULL,
    date_added           DATE,
    short_description    VARCHAR(2000),
    required_action      VARCHAR(2000),
    due_date             DATE,
    known_ransomware_use BOOLEAN       NOT NULL DEFAULT FALSE,
    notes                VARCHAR(2000),
    cwes                 VARCHAR(500),
    stack_matched        BOOLEAN       NOT NULL DEFAULT FALSE,
    stack_matches        VARCHAR(500),
    source               VARCHAR(64)   NOT NULL DEFAULT 'CISA_KEV',
    synced_at            TIMESTAMP WITH TIME ZONE NOT NULL
);

CREATE INDEX idx_threat_advisories_date_added ON threat_advisories (date_added DESC);
CREATE INDEX idx_threat_advisories_stack_matched ON threat_advisories (stack_matched);
CREATE INDEX idx_threat_advisories_ransomware ON threat_advisories (known_ransomware_use);
