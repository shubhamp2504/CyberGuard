package com.cyberguard.asset;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record CreateAssetRequest(
        @NotBlank(message = "Asset name is required")
        @Size(min = 2, max = 160, message = "Asset name must be between 2 and 160 characters")
        String name,

        @NotNull(message = "Asset type is required")
        AssetType assetType,

        @NotBlank(message = "Canonical target (URL, repo reference, or module path) is required")
        @Size(max = 1000)
        String canonicalTarget,

        UUID parentAssetId,

        @NotBlank(message = "Owner contact is required")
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
