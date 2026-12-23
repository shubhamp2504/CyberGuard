package com.cyberguard.allowlist;

import java.time.Instant;
import java.util.UUID;

public record AllowlistEntryResponse(
        UUID id,
        String hostOrCidr,
        AllowlistEntryType entryType,
        String authorisationReference,
        String justification,
        String createdByEmail,
        Instant expiresAt,
        boolean active,
        boolean currentlyEffective,
        Instant createdAt,
        Instant updatedAt
) {
    public static AllowlistEntryResponse from(AllowlistEntry entry) {
        boolean effective = entry.isActive() && entry.getExpiresAt().isAfter(Instant.now());
        return new AllowlistEntryResponse(
                entry.getId(),
                entry.getHostOrCidr(),
                entry.getEntryType(),
                entry.getAuthorisationReference(),
                entry.getJustification(),
                entry.getCreatedBy().getEmail(),
                entry.getExpiresAt(),
                entry.isActive(),
                effective,
                entry.getCreatedAt(),
                entry.getUpdatedAt()
        );
    }
}
