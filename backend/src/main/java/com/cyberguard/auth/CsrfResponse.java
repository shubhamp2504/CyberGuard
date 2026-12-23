package com.cyberguard.auth;

public record CsrfResponse(String headerName, String token) {
}
