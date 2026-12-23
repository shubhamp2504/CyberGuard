package com.cyberguard.asset;

import java.util.List;
import java.util.UUID;

public record SafetyCheckResponse(
        UUID assetId,
        String assetName,
        AssetType assetType,
        String requestedMethod,
        boolean allowed,
        AuthorisationStatus authorisationStatus,
        boolean allowlistMatched,
        String matchedAllowlistEntry,
        List<String> resolvedAddresses,
        List<String> reasons
) {
}
