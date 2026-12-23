package com.cyberguard.finding;

import com.cyberguard.asset.Asset;
import com.cyberguard.project.Project;
import com.cyberguard.scan.ScanJob;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "findings")
public class Finding {

    @Id
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "asset_id", nullable = false)
    private Asset asset;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "scan_job_id", nullable = false)
    private ScanJob scanJob;

    @Column(name = "tool_name", nullable = false, length = 64)
    private String toolName;

    @Column(name = "rule_id", nullable = false, length = 255)
    private String ruleId;

    @Column(nullable = false, length = 64)
    private String fingerprint;

    @Column(nullable = false, length = 300)
    private String title;

    @Column(nullable = false, length = 2000)
    private String description;

    @Column(nullable = false, length = 64)
    private String category;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 24)
    private FindingSeverity severity;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 24)
    private FindingConfidence confidence;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 24)
    private FindingStatus status = FindingStatus.OPEN;

    @Column(name = "file_path", length = 1000)
    private String filePath;

    @Column(name = "line_number")
    private Integer lineNumber;

    @Column(name = "redacted_evidence", length = 2000)
    private String redactedEvidence;

    @Column(length = 2000)
    private String impact;

    @Column(length = 2000)
    private String remediation;

    @Column(name = "reference_url", length = 1000)
    private String referenceUrl;

    @Column(name = "first_seen_at", nullable = false)
    private Instant firstSeenAt;

    @Column(name = "last_seen_at", nullable = false)
    private Instant lastSeenAt;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected Finding() {
    }

    public Finding(UUID id, Project project, Asset asset, ScanJob scanJob, String toolName,
                   String ruleId, String fingerprint, String title, String description,
                   String category, FindingSeverity severity, FindingConfidence confidence,
                   String filePath, Integer lineNumber, String redactedEvidence,
                   String impact, String remediation, String referenceUrl, Instant seenAt) {
        this.id = id;
        this.project = project;
        this.asset = asset;
        this.scanJob = scanJob;
        this.toolName = toolName;
        this.ruleId = ruleId;
        this.fingerprint = fingerprint;
        this.title = title;
        this.description = description;
        this.category = category;
        this.severity = severity;
        this.confidence = confidence;
        this.status = FindingStatus.OPEN;
        this.filePath = filePath;
        this.lineNumber = lineNumber;
        this.redactedEvidence = redactedEvidence;
        this.impact = impact;
        this.remediation = remediation;
        this.referenceUrl = referenceUrl;
        this.firstSeenAt = seenAt;
        this.lastSeenAt = seenAt;
    }

    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        if (this.id == null) {
            this.id = UUID.randomUUID();
        }
        this.createdAt = now;
        this.updatedAt = now;
        if (this.firstSeenAt == null) this.firstSeenAt = now;
        if (this.lastSeenAt == null) this.lastSeenAt = now;
    }

    @PreUpdate
    void onUpdate() {
        this.updatedAt = Instant.now();
    }

    public UUID getId() { return id; }
    public Project getProject() { return project; }
    public Asset getAsset() { return asset; }
    public ScanJob getScanJob() { return scanJob; }
    public void setScanJob(ScanJob scanJob) { this.scanJob = scanJob; }
    public String getToolName() { return toolName; }
    public String getRuleId() { return ruleId; }
    public String getFingerprint() { return fingerprint; }
    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public String getCategory() { return category; }
    public FindingSeverity getSeverity() { return severity; }
    public void setSeverity(FindingSeverity severity) { this.severity = severity; }
    public FindingConfidence getConfidence() { return confidence; }
    public void setConfidence(FindingConfidence confidence) { this.confidence = confidence; }
    public FindingStatus getStatus() { return status; }
    public void setStatus(FindingStatus status) { this.status = status; }
    public String getFilePath() { return filePath; }
    public Integer getLineNumber() { return lineNumber; }
    public String getRedactedEvidence() { return redactedEvidence; }
    public void setRedactedEvidence(String redactedEvidence) { this.redactedEvidence = redactedEvidence; }
    public String getImpact() { return impact; }
    public String getRemediation() { return remediation; }
    public String getReferenceUrl() { return referenceUrl; }
    public Instant getFirstSeenAt() { return firstSeenAt; }
    public Instant getLastSeenAt() { return lastSeenAt; }
    public void setLastSeenAt(Instant lastSeenAt) { this.lastSeenAt = lastSeenAt; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}
