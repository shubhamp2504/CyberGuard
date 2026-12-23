package com.cyberguard.asset;

import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record UpdateAssetRequest(
        @Size(min = 2, max = 160)
        String name,

        AssetType assetType,

        @Size(max = 1000)
        String canonicalTarget,

        UUID parentAssetId,

        Boolean clearParent,

        @Size(max = 255)
        String ownerContact,

        @Size(max = 2000)
        String approvedScope,

        @Size(max = 2000)
        String exclusions,

        List<String> allowedTestMethods,

        Instant windowStart,

        Instant windowEnd
) {
}
