-- CyberGuard Phase 6 Schema: Finding Comments and Remediation Tasks

CREATE TABLE finding_comments (
    id         UUID          PRIMARY KEY,
    finding_id UUID          NOT NULL,
    author_id  UUID          NOT NULL,
    body       VARCHAR(2000) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT fk_finding_comments_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE CASCADE,
    CONSTRAINT fk_finding_comments_author FOREIGN KEY (author_id) REFERENCES users (id) ON DELETE RESTRICT
);

CREATE INDEX idx_finding_comments_finding_id ON finding_comments (finding_id);
CREATE INDEX idx_finding_comments_created_at ON finding_comments (created_at ASC);

CREATE TABLE remediation_tasks (
    id             UUID          PRIMARY KEY,
    finding_id     UUID          NOT NULL UNIQUE,
    assignee_email VARCHAR(255),
    priority       VARCHAR(24)   NOT NULL DEFAULT 'P3_MEDIUM',
    due_date       DATE,
    notes          VARCHAR(2000),
    updated_by_id  UUID          NOT NULL,
    created_at     TIMESTAMP WITH TIME ZONE NOT NULL,
    updated_at     TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT fk_remediation_finding FOREIGN KEY (finding_id) REFERENCES findings (id) ON DELETE CASCADE,
    CONSTRAINT fk_remediation_updated_by FOREIGN KEY (updated_by_id) REFERENCES users (id) ON DELETE RESTRICT
);

CREATE INDEX idx_remediation_priority ON remediation_tasks (priority);
CREATE INDEX idx_remediation_due_date ON remediation_tasks (due_date);
