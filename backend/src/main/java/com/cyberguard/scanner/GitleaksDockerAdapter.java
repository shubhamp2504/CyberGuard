package com.cyberguard.scanner;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Set;

@Component
public class GitleaksDockerAdapter extends DockerCliScannerAdapter {

    public GitleaksDockerAdapter(
            @Value("${cyberguard.scanner.images.gitleaks:zricethezav/gitleaks:v8.21.2}") String image
    ) {
        super(
                "GITLEAKS",
                "Exposed secret detection across source code and config files (isolated container)",
                image,
                Set.of("SECRETS"),
                180,
                ScannerJsonParsers::parseGitleaksJson
        );
    }

    @Override
    protected List<String> buildDockerCommand(String hostWorkspacePath, String pinnedImage) {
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
