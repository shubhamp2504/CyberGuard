package com.cyberguard.scanner;

import com.cyberguard.scan.ExecutionStatus;

import java.util.List;

public record ScannerExecutionResult(
        String toolName,
        String toolVersion,
        ExecutionStatus status,
        String message,
        long durationMs,
        List<NormalizedFinding> findings
) {
}
