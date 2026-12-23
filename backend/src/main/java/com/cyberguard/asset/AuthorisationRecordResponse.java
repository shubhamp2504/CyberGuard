package com.cyberguard.asset;

import java.time.Instant;
import java.util.UUID;

public record AuthorisationRecordResponse(
        UUID id,
        UUID assetId,
        AuthorisationStatus status,
        String evidenceReference,
        String approvedByName,
        String recordedByEmail,
        String notes,
        Instant validFrom,
        Instant validUntil,
        Instant createdAt
) {
    public static AuthorisationRecordResponse from(AuthorisationRecord record) {
        return new AuthorisationRecordResponse(
                record.getId(),
                record.getAsset().getId(),
                record.getStatus(),
                record.getEvidenceReference(),
                record.getApprovedByName(),
                record.getRecordedBy().getEmail(),
                record.getNotes(),
                record.getValidFrom(),
                record.getValidUntil(),
                record.getCreatedAt()
        );
    }
}
