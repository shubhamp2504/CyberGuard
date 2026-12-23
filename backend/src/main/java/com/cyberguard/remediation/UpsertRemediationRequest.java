package com.cyberguard.remediation;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.time.LocalDate;

public record UpsertRemediationRequest(
        @Size(max = 255)
        String assigneeEmail,

        @NotNull(message = "Priority is required")
        RemediationPriority priority,

        LocalDate dueDate,

        @Size(max = 2000)
        String notes
) {
}
