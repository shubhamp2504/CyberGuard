package com.cyberguard.allowlist;

import java.time.Instant;

public record UpdateAllowlistEntryRequest(
        Boolean active,
        Instant expiresAt
) {
}
