package com.cyberguard.scanner;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;

@Component
public class GitleaksDockerAdapter extends DockerCliScannerAdapter {

    private static final ThreadLocal<Boolean> USE_GIT_HISTORY = ThreadLocal.withInitial(() -> false);

    public GitleaksDockerAdapter(
            @Value("${cyberguard.scanner.images.gitleaks:zricethezav/gitleaks:v8.21.2}") String image
    ) {
        super(
                "GITLEAKS",
                "Exposed secret detection across source code, configs, and optional Git commit history (isolated container)",
                image,
                Set.of("SECRETS"),
                240,
                ScannerJsonParsers::parseGitleaksJson
        );
    }

    @Override
    public ScannerExecutionResult scan(Path workspace, java.util.function.BooleanSupplier isCancelled) {
        boolean hasGit = Files.isDirectory(workspace.resolve(".git"));
        USE_GIT_HISTORY.set(hasGit);
        try {
            return super.scan(workspace, isCancelled);
        } finally {
            USE_GIT_HISTORY.remove();
        }
    }

    @Override
    protected List<String> buildDockerCommand(String hostWorkspacePath, String pinnedImage) {
        boolean scanHistory = Boolean.TRUE.equals(USE_GIT_HISTORY.get());
        if (scanHistory) {
            return List.of(
                    "docker", "run", "--rm",
                    "--network", "none",
                    "--read-only",
                    "--tmpfs", "/tmp",
                    "--memory", "512m",
                    "--cpus", "1",
                    "-v", hostWorkspacePath + ":/src:ro",
                    pinnedImage,
                    "detect", "--source=/src", "--no-banner",
                    "--report-format=json", "--report-path=/dev/stdout", "--exit-code=0"
            );
        }
        return List.of(
                "docker", "run", "--rm",
                "--network", "none",
                "--read-only",
                "--tmpfs", "/tmp",
                "--memory", "512m",
                "--cpus", "1",
                "-v", hostWorkspacePath + ":/src:ro",
                pinnedImage,
                "detect", "--source=/src", "--no-git", "--no-banner",
                "--report-format=json", "--report-path=/dev/stdout", "--exit-code=0"
        );
    }
}
