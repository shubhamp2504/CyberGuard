package com.cyberguard.asset;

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
@Table(name = "assets")
public class Asset {

    @Id
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "project_id", nullable = false)
    private Project project;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "parent_asset_id")
    private Asset parentAsset;

    @Column(nullable = false, length = 160)
    private String name;

    @Enumerated(EnumType.STRING)
    @Column(name = "asset_type", nullable = false, length = 32)
    private AssetType assetType;

    @Column(name = "canonical_target", nullable = false, length = 1000)
    private String canonicalTarget;

    @Column(name = "owner_contact", nullable = false, length = 255)
    private String ownerContact;

    @Enumerated(EnumType.STRING)
    @Column(name = "authorisation_status", nullable = false, length = 32)
    private AuthorisationStatus authorisationStatus = AuthorisationStatus.PENDING;

    @Column(name = "approved_scope", length = 2000)
    private String approvedScope;

    @Column(length = 2000)
    private String exclusions;

    @Column(name = "allowed_test_methods", nullable = false, length = 500)
    private String allowedTestMethods = "SAST,SECRETS,SCA";

    @Column(name = "window_start")
    private Instant windowStart;

    @Column(name = "window_end")
    private Instant windowEnd;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected Asset() {
    }

    public Asset(UUID id, Project project, Asset parentAsset, String name, AssetType assetType,
                 String canonicalTarget, String ownerContact, String approvedScope, String exclusions,
                 String allowedTestMethods, Instant windowStart, Instant windowEnd) {
        this.id = id;
        this.project = project;
        this.parentAsset = parentAsset;
        this.name = name;
        this.assetType = assetType;
        this.canonicalTarget = canonicalTarget;
        this.ownerContact = ownerContact;
        this.authorisationStatus = AuthorisationStatus.PENDING;
        this.approvedScope = approvedScope;
        this.exclusions = exclusions;
        this.allowedTestMethods = allowedTestMethods;
        this.windowStart = windowStart;
        this.windowEnd = windowEnd;
    }

    @PrePersist
    void onCreate() {
        Instant now = Instant.now();
        if (this.id == null) {
            this.id = UUID.randomUUID();
        }
        this.createdAt = now;
        this.updatedAt = now;
    }

    @PreUpdate
    void onUpdate() {
        this.updatedAt = Instant.now();
    }

    public UUID getId() { return id; }
    public Project getProject() { return project; }
    public Asset getParentAsset() { return parentAsset; }
    public void setParentAsset(Asset parentAsset) { this.parentAsset = parentAsset; }
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    public AssetType getAssetType() { return assetType; }
    public void setAssetType(AssetType assetType) { this.assetType = assetType; }
    public String getCanonicalTarget() { return canonicalTarget; }
    public void setCanonicalTarget(String canonicalTarget) { this.canonicalTarget = canonicalTarget; }
    public String getOwnerContact() { return ownerContact; }
    public void setOwnerContact(String ownerContact) { this.ownerContact = ownerContact; }
    public AuthorisationStatus getAuthorisationStatus() { return authorisationStatus; }
    public void setAuthorisationStatus(AuthorisationStatus authorisationStatus) { this.authorisationStatus = authorisationStatus; }
    public String getApprovedScope() { return approvedScope; }
    public void setApprovedScope(String approvedScope) { this.approvedScope = approvedScope; }
    public String getExclusions() { return exclusions; }
    public void setExclusions(String exclusions) { this.exclusions = exclusions; }
    public String getAllowedTestMethods() { return allowedTestMethods; }
    public void setAllowedTestMethods(String allowedTestMethods) { this.allowedTestMethods = allowedTestMethods; }
    public Instant getWindowStart() { return windowStart; }
    public void setWindowStart(Instant windowStart) { this.windowStart = windowStart; }
    public Instant getWindowEnd() { return windowEnd; }
    public void setWindowEnd(Instant windowEnd) { this.windowEnd = windowEnd; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}
