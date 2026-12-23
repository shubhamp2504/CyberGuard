package com.cyberguard.remediation;

import com.cyberguard.finding.Finding;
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
import java.time.LocalDate;
import java.util.UUID;

@Entity
@Table(name = "remediation_tasks")
public class RemediationTask {

    @Id
    private UUID id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "finding_id", nullable = false, unique = true)
    private Finding finding;

    @Column(name = "assignee_email", length = 255)
    private String assigneeEmail;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 24)
    private RemediationPriority priority = RemediationPriority.P3_MEDIUM;

    @Column(name = "due_date")
    private LocalDate dueDate;

    @Column(length = 2000)
    private String notes;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "updated_by_id", nullable = false)
    private UserAccount updatedBy;

    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected RemediationTask() {
    }

    public RemediationTask(UUID id, Finding finding, String assigneeEmail,
                           RemediationPriority priority, LocalDate dueDate,
                           String notes, UserAccount updatedBy) {
        this.id = id;
        this.finding = finding;
        this.assigneeEmail = assigneeEmail;
        this.priority = priority != null ? priority : RemediationPriority.P3_MEDIUM;
        this.dueDate = dueDate;
        this.notes = notes;
        this.updatedBy = updatedBy;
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
    public Finding getFinding() { return finding; }
    public String getAssigneeEmail() { return assigneeEmail; }
    public void setAssigneeEmail(String assigneeEmail) { this.assigneeEmail = assigneeEmail; }
    public RemediationPriority getPriority() { return priority; }
    public void setPriority(RemediationPriority priority) { this.priority = priority; }
    public LocalDate getDueDate() { return dueDate; }
    public void setDueDate(LocalDate dueDate) { this.dueDate = dueDate; }
    public String getNotes() { return notes; }
    public void setNotes(String notes) { this.notes = notes; }
    public UserAccount getUpdatedBy() { return updatedBy; }
    public void setUpdatedBy(UserAccount updatedBy) { this.updatedBy = updatedBy; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
}
