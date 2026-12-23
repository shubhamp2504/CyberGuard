package com.cyberguard.endpoint;

public enum EndpointAuthStatus {
    DECLARED,
    MISSING,
    ANON_OR_PUBLIC,
    EXEMPT_BY_RULE,
    INCONSISTENT
}
