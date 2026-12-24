package com.cyberguard.threat;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;
import java.time.LocalDate;

@Entity
@Table(name = "threat_advisories")
public class ThreatAdvisory {

    @Id
    @Column(name = "cve_id", length = 32)
    private String cveId;

    @Column(name = "vendor_project", nullable = false, length = 200)
    private String vendorProject;

    @Column(nullable = false, length = 255)
    private String product;

    @Column(name = "vulnerability_name", nullable = false, length = 500)
    private String vulnerabilityName;

    @Column(name = "date_added")
    private LocalDate dateAdded;

    @Column(name = "short_description", length = 2000)
    private String shortDescription;

    @Column(name = "required_action", length = 2000)
    private String requiredAction;

    @Column(name = "due_date")
    private LocalDate dueDate;

    @Column(name = "known_ransomware_use", nullable = false)
    private boolean knownRansomwareUse;

    @Column(length = 2000)
    private String notes;

    @Column(length = 500)
    private String cwes;

    @Column(name = "stack_matched", nullable = false)
    private boolean stackMatched;

    @Column(name = "stack_matches", length = 500)
    private String stackMatches;

    @Column(nullable = false, length = 64)
    private String source = "CISA_KEV";

    @Column(name = "synced_at", nullable = false)
    private Instant syncedAt;

    protected ThreatAdvisory() {
    }

    public ThreatAdvisory(String cveId, String vendorProject, String product, String vulnerabilityName,
                          LocalDate dateAdded, String shortDescription, String requiredAction,
                          LocalDate dueDate, boolean knownRansomwareUse, String notes, String cwes,
                          boolean stackMatched, String stackMatches, String source, Instant syncedAt) {
        this.cveId = cveId;
        this.vendorProject = vendorProject;
        this.product = product;
        this.vulnerabilityName = vulnerabilityName;
        this.dateAdded = dateAdded;
        this.shortDescription = shortDescription;
        this.requiredAction = requiredAction;
        this.dueDate = dueDate;
        this.knownRansomwareUse = knownRansomwareUse;
        this.notes = notes;
        this.cwes = cwes;
        this.stackMatched = stackMatched;
        this.stackMatches = stackMatches;
        this.source = source;
        this.syncedAt = syncedAt;
    }

    public String getCveId() { return cveId; }
    public String getVendorProject() { return vendorProject; }
    public String getProduct() { return product; }
    public String getVulnerabilityName() { return vulnerabilityName; }
    public LocalDate getDateAdded() { return dateAdded; }
    public String getShortDescription() { return shortDescription; }
    public String getRequiredAction() { return requiredAction; }
    public LocalDate getDueDate() { return dueDate; }
    public boolean isKnownRansomwareUse() { return knownRansomwareUse; }
    public String getNotes() { return notes; }
    public String getCwes() { return cwes; }
    public boolean isStackMatched() { return stackMatched; }
    public String getStackMatches() { return stackMatches; }
    public String getSource() { return source; }
    public Instant getSyncedAt() { return syncedAt; }
}
