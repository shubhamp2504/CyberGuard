package com.cyberguard.scan;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "scan_executions")
public class ScanExecution {

    @Id
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "scan_job_id", nullable = false)
    private ScanJob scanJob;

    @Column(name = "tool_name", nullable = false, length = 64)
    private String toolName;

    @Column(name = "tool_version", length = 128)
    private String toolVersion;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 24)
    private ExecutionStatus status;

    @Column(name = "findings_count", nullable = false)
    private int findingsCount;

    @Column(length = 2000)
    private String message;

    @Column(name = "duration_ms", nullable = false)
    private long durationMs;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "finished_at")
    private Instant finishedAt;

    protected ScanExecution() {
    }

    public ScanExecution(UUID id, ScanJob scanJob, String toolName, String toolVersion,
                         ExecutionStatus status, int findingsCount, String message,
                         long durationMs, Instant finishedAt) {
        this.id = id;
        this.scanJob = scanJob;
        this.toolName = toolName;
        this.toolVersion = toolVersion;
        this.status = status;
        this.findingsCount = findingsCount;
        this.message = message;
        this.durationMs = durationMs;
        this.finishedAt = finishedAt;
    }

    @PrePersist
    void onCreate() {
        if (this.id == null) {
            this.id = UUID.randomUUID();
        }
        this.createdAt = Instant.now();
    }

    public UUID getId() { return id; }
    public ScanJob getScanJob() { return scanJob; }
    public String getToolName() { return toolName; }
    public String getToolVersion() { return toolVersion; }
    public ExecutionStatus getStatus() { return status; }
    public int getFindingsCount() { return findingsCount; }
    public String getMessage() { return message; }
    public long getDurationMs() { return durationMs; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getFinishedAt() { return finishedAt; }
}
