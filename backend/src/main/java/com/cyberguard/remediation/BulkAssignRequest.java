package com.cyberguard.remediation;

import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.time.LocalDate;
import java.util.List;
import java.util.UUID;

public record BulkAssignRequest(
        @NotEmpty @Size(max = 200) List<UUID> findingIds,
        @Size(max = 255) String assigneeEmail,
        @NotNull RemediationPriority priority,
        LocalDate dueDate,
        @Size(max = 2000) String notes
) {}
