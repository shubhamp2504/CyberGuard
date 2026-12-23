package com.cyberguard.asset;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.time.Instant;

public record CreateAuthorisationRequest(
        @NotNull(message = "Authorisation status is required (AUTHORISED or REVOKED)")
        AuthorisationStatus status,

        @NotBlank(message = "Evidence reference (ticket/approval ID) is required")
        @Size(max = 1000)
        String evidenceReference,

        @NotBlank(message = "Approver name is required")
        @Size(max = 160)
        String approvedByName,

        @Size(max = 2000)
        String notes,

        Instant validFrom,

        Instant validUntil
) {
}
