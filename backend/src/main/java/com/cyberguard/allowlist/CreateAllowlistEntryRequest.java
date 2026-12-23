package com.cyberguard.allowlist;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.time.Instant;

public record CreateAllowlistEntryRequest(
        @NotBlank(message = "Hostname or CIDR is required")
        @Size(max = 255)
        String hostOrCidr,

        @NotNull(message = "Entry type is required")
        AllowlistEntryType entryType,

        @NotBlank(message = "Authorisation reference is required")
        @Size(max = 500)
        String authorisationReference,

        @NotBlank(message = "Justification is required")
        @Size(max = 1000)
        String justification,

        @NotNull(message = "Expiry timestamp is required")
        Instant expiresAt
) {
}
