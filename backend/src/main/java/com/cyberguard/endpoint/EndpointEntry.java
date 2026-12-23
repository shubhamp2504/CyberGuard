package com.cyberguard.endpoint;

import com.cyberguard.asset.Asset;
import com.cyberguard.project.Project;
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
@Table(name = "endpoint_inventory")
public class EndpointEntry {

    @Id
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "asset_id", nullable = false)
    private Asset asset;

    @Enumerated(EnumType.STRING)
    @Column(name = "source_kind", nullable = false, length = 32)
    private EndpointSourceKind sourceKind;

    @Column(name = "http_method", nullable = false, length = 16)
    private String httpMethod;

    @Column(nullable = false, length = 1000)
    private String path;

    @Column(name = "controller_class", length = 255)
    private String controllerClass;

    @Column(name = "handler_method", length = 255)
    private String handlerMethod;

    @Column(name = "response_mode", nullable = false, length = 32)
    private String responseMode = "UNKNOWN";

    @Enumerated(EnumType.STRING)
    @Column(name = "auth_status", nullable = false, length = 32)
    private EndpointAuthStatus authStatus = EndpointAuthStatus.MISSING;

    @Column(name = "security_details", length = 1000)
    private String securityDetails;

    @Column(name = "review_flags", length = 1000)
    private String reviewFlags;

    @Column(name = "file_path", length = 1000)
    private String filePath;

    @Column(name = "line_number")
    private Integer lineNumber;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected EndpointEntry() {
    }

    public EndpointEntry(UUID id, Project project, Asset asset, EndpointSourceKind sourceKind,
                         String httpMethod, String path, String controllerClass, String handlerMethod,
                         String responseMode, EndpointAuthStatus authStatus, String securityDetails,
                         String reviewFlags, String filePath, Integer lineNumber) {
        this.id = id;
        this.project = project;
        this.asset = asset;
        this.sourceKind = sourceKind;
        this.httpMethod = httpMethod;
        this.path = path;
        this.controllerClass = controllerClass;
        this.handlerMethod = handlerMethod;
        this.responseMode = responseMode;
        this.authStatus = authStatus;
        this.securityDetails = securityDetails;
        this.reviewFlags = reviewFlags;
        this.filePath = filePath;
        this.lineNumber = lineNumber;
    }

    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        if (this.id == null) this.id = UUID.randomUUID();
        this.createdAt = now;
        this.updatedAt = now;
    }

    @PreUpdate
    void onUpdate() {
        this.updatedAt = Instant.now();
    }

    public UUID getId() { return id; }
    public Project getProject() { return project; }
    public Asset getAsset() { return asset; }
    public EndpointSourceKind getSourceKind() { return sourceKind; }
    public String getHttpMethod() { return httpMethod; }
    public String getPath() { return path; }
    public String getControllerClass() { return controllerClass; }
    public void setControllerClass(String controllerClass) { this.controllerClass = controllerClass; }
    public String getHandlerMethod() { return handlerMethod; }
    public void setHandlerMethod(String handlerMethod) { this.handlerMethod = handlerMethod; }
    public String getResponseMode() { return responseMode; }
    public void setResponseMode(String responseMode) { this.responseMode = responseMode; }
    public EndpointAuthStatus getAuthStatus() { return authStatus; }
    public void setAuthStatus(EndpointAuthStatus authStatus) { this.authStatus = authStatus; }
    public String getSecurityDetails() { return securityDetails; }
    public void setSecurityDetails(String securityDetails) { this.securityDetails = securityDetails; }
    public String getReviewFlags() { return reviewFlags; }
    public void setReviewFlags(String reviewFlags) { this.reviewFlags = reviewFlags; }
    public String getFilePath() { return filePath; }
    public void setFilePath(String filePath) { this.filePath = filePath; }
    public Integer getLineNumber() { return lineNumber; }
    public void setLineNumber(Integer lineNumber) { this.lineNumber = lineNumber; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}
