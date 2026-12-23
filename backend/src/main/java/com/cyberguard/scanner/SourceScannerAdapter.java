package com.cyberguard.scanner;

import java.nio.file.Path;
import java.util.Set;
import java.util.function.BooleanSupplier;

public interface SourceScannerAdapter {

    String toolName();

    String description();

    Set<String> supportedMethods();

    ScannerStatusResponse checkAvailability();

    ScannerExecutionResult scan(Path workspace, BooleanSupplier isCancelled);
}
