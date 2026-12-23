package com.cyberguard.security;

import java.util.List;

public record TargetValidationResult(
        boolean allowed,
        String normalizedTarget,
        String resolvedHost,
        List<String> resolvedAddresses,
        boolean allowlistMatched,
        String matchedAllowlistEntry,
        List<String> reasons
) {
}
