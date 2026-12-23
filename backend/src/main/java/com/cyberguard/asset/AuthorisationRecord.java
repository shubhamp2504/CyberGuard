package com.cyberguard.asset;

import com.cyberguard.user.UserAccount;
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
@Table(name = "authorisation_records")
public class AuthorisationRecord {

    @Id
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "asset_id", nullable = false)
    private Asset asset;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 32)
    private AuthorisationStatus status;

    @Column(name = "evidence_reference", nullable = false, length = 1000)
    private String evidenceReference;

    @Column(name = "approved_by_name", nullable = false, length = 160)
    private String approvedByName;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "recorded_by_id", nullable = false)
    private UserAccount recordedBy;

    @Column(length = 2000)
    private String notes;

    @Column(name = "valid_from", nullable = false)
    private Instant validFrom;

    @Column(name = "valid_until")
    private Instant validUntil;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    protected AuthorisationRecord() {
    }

    public AuthorisationRecord(UUID id, Asset asset, AuthorisationStatus status, String evidenceReference,
                               String approvedByName, UserAccount recordedBy, String notes,
                               Instant validFrom, Instant validUntil) {
        this.id = id;
        this.asset = asset;
        this.status = status;
        this.evidenceReference = evidenceReference;
        this.approvedByName = approvedByName;
        this.recordedBy = recordedBy;
        this.notes = notes;
        this.validFrom = validFrom;
        this.validUntil = validUntil;
    }

    @PrePersist
    void onCreate() {
        if (this.id == null) {
            this.id = UUID.randomUUID();
        }
        this.createdAt = Instant.now();
    }

    public UUID getId() { return id; }
    public Asset getAsset() { return asset; }
    public AuthorisationStatus getStatus() { return status; }
    public String getEvidenceReference() { return evidenceReference; }
    public String getApprovedByName() { return approvedByName; }
    public UserAccount getRecordedBy() { return recordedBy; }
    public String getNotes() { return notes; }
    public Instant getValidFrom() { return validFrom; }
    public Instant getValidUntil() { return validUntil; }
    public Instant getCreatedAt() { return createdAt; }
}
