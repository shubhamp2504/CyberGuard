package com.cyberguard.scanner;

import java.util.List;

public record ScannerStatusResponse(
        String toolName,
        String description,
        List<String> supportedMethods,
        boolean available,
        String versionOrImage,
        String availabilityNote
) {
}
