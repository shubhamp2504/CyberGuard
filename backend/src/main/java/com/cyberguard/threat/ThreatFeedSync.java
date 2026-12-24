package com.cyberguard.threat;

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
@Table(name = "threat_feed_syncs")
public class ThreatFeedSync {

    @Id
    private UUID id;

    @Column(nullable = false, length = 64)
    private String source;

    @Column(name = "catalog_version", length = 64)
    private String catalogVersion;

    @Column(name = "date_released", length = 64)
    private String dateReleased;

    @Column(nullable = false, length = 24)
    private String status;

    @Column(name = "total_entries", nullable = false)
    private int totalEntries;

    @Column(name = "stack_matched_count", nullable = false)
    private int stackMatchedCount;

    @Column(name = "ransomware_count", nullable = false)
    private int ransomwareCount;

    @Column(length = 1000)
    private String message;

    @ManyToOne(fetch = FetchType.LAZY)
    @JoinColumn(name = "synced_by_id")
    private UserAccount syncedBy;

    @Column(name = "synced_at", nullable = false)
    private Instant syncedAt;

    protected ThreatFeedSync() {
    }

    public ThreatFeedSync(UUID id, String source, String catalogVersion, String dateReleased,
                          String status, int totalEntries, int stackMatchedCount,
                          int ransomwareCount, String message, UserAccount syncedBy, Instant syncedAt) {
        this.id = id;
        this.source = source;
        this.catalogVersion = catalogVersion;
        this.dateReleased = dateReleased;
        this.status = status;
        this.totalEntries = totalEntries;
        this.stackMatchedCount = stackMatchedCount;
        this.ransomwareCount = ransomwareCount;
        this.message = message;
        this.syncedBy = syncedBy;
        this.syncedAt = syncedAt;
    }

    public UUID getId() { return id; }
    public String getSource() { return source; }
    public String getCatalogVersion() { return catalogVersion; }
    public String getDateReleased() { return dateReleased; }
    public String getStatus() { return status; }
    public int getTotalEntries() { return totalEntries; }
    public int getStackMatchedCount() { return stackMatchedCount; }
    public int getRansomwareCount() { return ransomwareCount; }
    public String getMessage() { return message; }
    public UserAccount getSyncedBy() { return syncedBy; }
    public Instant getSyncedAt() { return syncedAt; }
}
