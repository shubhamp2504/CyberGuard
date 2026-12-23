package com.cyberguard.scan;

import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

import java.util.List;
import java.util.UUID;

public record CreateScanRequest(
        @NotNull(message = "assetId is required")
        UUID assetId,

        List<String> requestedMethods,

        @Size(max = 1000)
        String localSourcePath,

        @Size(max = 128)
        String idempotencyKey
) {
}
