package com.cyberguard.releasegate;

import com.cyberguard.project.Project;
import com.cyberguard.user.UserAccount;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "sonarqube_snapshots")
public class SonarQubeSnapshot {

    @Id
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @Column(name = "sonar_project_key", nullable = false, length = 200)
    private String sonarProjectKey;

    @Column(name = "sonar_base_url", nullable = false, length = 300)
    private String sonarBaseUrl;

    @Column(name = "quality_gate_status", nullable = false, length = 24)
    private String qualityGateStatus;

    @Column(name = "conditions_json", length = 4000)
    private String conditionsJson;

    private Integer bugs;
    private Integer vulnerabilities;

    @Column(name = "security_hotspots")
    private Integer securityHotspots;

    @Column(name = "code_smells")
    private Integer codeSmells;

    private Double coverage;

    @Column(name = "duplicated_lines_density")
    private Double duplicatedLinesDensity;

    private Integer ncloc;

    @Column(name = "reliability_rating", length = 8)
    private String reliabilityRating;

    @Column(name = "security_rating", length = 8)
    private String securityRating;

    @Column(name = "sqale_rating", length = 8)
    private String sqaleRating;

    @Column(name = "measures_available", nullable = false)
    private boolean measuresAvailable;

    @Column(length = 1000)
    private String message;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "synced_by_id")
    private UserAccount syncedBy;

    @Column(name = "synced_at", nullable = false)
    private Instant syncedAt;

    protected SonarQubeSnapshot() {
    }

    public SonarQubeSnapshot(UUID id, Project project, String sonarProjectKey, String sonarBaseUrl,
                             String qualityGateStatus, String conditionsJson,
                             Integer bugs, Integer vulnerabilities, Integer securityHotspots,
                             Integer codeSmells, Double coverage, Double duplicatedLinesDensity,
                             Integer ncloc, String reliabilityRating, String securityRating,
                             String sqaleRating, boolean measuresAvailable, String message,
                             UserAccount syncedBy, Instant syncedAt) {
        this.id = id;
        this.project = project;
        this.sonarProjectKey = sonarProjectKey;
        this.sonarBaseUrl = sonarBaseUrl;
        this.qualityGateStatus = qualityGateStatus;
        this.conditionsJson = conditionsJson;
        this.bugs = bugs;
        this.vulnerabilities = vulnerabilities;
        this.securityHotspots = securityHotspots;
        this.codeSmells = codeSmells;
        this.coverage = coverage;
        this.duplicatedLinesDensity = duplicatedLinesDensity;
        this.ncloc = ncloc;
        this.reliabilityRating = reliabilityRating;
        this.securityRating = securityRating;
        this.sqaleRating = sqaleRating;
        this.measuresAvailable = measuresAvailable;
        this.message = message;
        this.syncedBy = syncedBy;
        this.syncedAt = syncedAt;
    }

    public UUID getId() { return id; }
    public Project getProject() { return project; }
    public String getSonarProjectKey() { return sonarProjectKey; }
    public String getSonarBaseUrl() { return sonarBaseUrl; }
    public String getQualityGateStatus() { return qualityGateStatus; }
    public String getConditionsJson() { return conditionsJson; }
    public Integer getBugs() { return bugs; }
    public Integer getVulnerabilities() { return vulnerabilities; }
    public Integer getSecurityHotspots() { return securityHotspots; }
    public Integer getCodeSmells() { return codeSmells; }
    public Double getCoverage() { return coverage; }
    public Double getDuplicatedLinesDensity() { return duplicatedLinesDensity; }
    public Integer getNcloc() { return ncloc; }
    public String getReliabilityRating() { return reliabilityRating; }
    public String getSecurityRating() { return securityRating; }
    public String getSqaleRating() { return sqaleRating; }
    public boolean isMeasuresAvailable() { return measuresAvailable; }
    public String getMessage() { return message; }
    public UserAccount getSyncedBy() { return syncedBy; }
    public Instant getSyncedAt() { return syncedAt; }
}
