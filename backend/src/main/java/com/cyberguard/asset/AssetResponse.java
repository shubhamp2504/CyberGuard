package com.cyberguard.asset;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;

public record AssetResponse(
        UUID id,
        UUID projectId,
        UUID parentAssetId,
        String parentAssetName,
        String name,
        AssetType assetType,
        String canonicalTarget,
        String ownerContact,
        AuthorisationStatus authorisationStatus,
        String approvedScope,
        String exclusions,
        List<String> allowedTestMethods,
        Instant windowStart,
        Instant windowEnd,
        Instant createdAt,
        Instant updatedAt
) {
    public static AssetResponse from(Asset asset) {
        List<String> methods = Arrays.stream(asset.getAllowedTestMethods().split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();
        return new AssetResponse(
                asset.getId(),
                asset.getProject().getId(),
                asset.getParentAsset() != null ? asset.getParentAsset().getId() : null,
                asset.getParentAsset() != null ? asset.getParentAsset().getName() : null,
                asset.getName(),
                asset.getAssetType(),
                asset.getCanonicalTarget(),
                asset.getOwnerContact(),
                asset.getAuthorisationStatus(),
                asset.getApprovedScope(),
                asset.getExclusions(),
                methods,
                asset.getWindowStart(),
                asset.getWindowEnd(),
                asset.getCreatedAt(),
                asset.getUpdatedAt()
        );
    }
}
