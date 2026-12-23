package com.cyberguard.allowlist;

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
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "allowlist_entries")
public class AllowlistEntry {

    @Id
    private UUID id;

    @Column(name = "host_or_cidr", nullable = false, unique = true, length = 255)
    private String hostOrCidr;

    @Enumerated(EnumType.STRING)
    @Column(name = "entry_type", nullable = false, length = 16)
    private AllowlistEntryType entryType;

    @Column(name = "authorisation_reference", nullable = false, length = 500)
    private String authorisationReference;

    @Column(nullable = false, length = 1000)
    private String justification;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "created_by_id", nullable = false)
    private UserAccount createdBy;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(nullable = false)
    private boolean active = true;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected AllowlistEntry() {
    }

    public AllowlistEntry(UUID id, String hostOrCidr, AllowlistEntryType entryType,
                          String authorisationReference, String justification,
                          UserAccount createdBy, Instant expiresAt) {
        this.id = id;
        this.hostOrCidr = hostOrCidr;
        this.entryType = entryType;
        this.authorisationReference = authorisationReference;
        this.justification = justification;
        this.createdBy = createdBy;
        this.expiresAt = expiresAt;
        this.active = true;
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
    public String getHostOrCidr() { return hostOrCidr; }
    public AllowlistEntryType getEntryType() { return entryType; }
    public String getAuthorisationReference() { return authorisationReference; }
    public String getJustification() { return justification; }
    public UserAccount getCreatedBy() { return createdBy; }
    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }
    public boolean isActive() { return active; }
    public void setActive(boolean active) { this.active = active; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}
