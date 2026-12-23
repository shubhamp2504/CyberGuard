package com.cyberguard.scanner;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Set;

@Component
public class TrivyDockerAdapter extends DockerCliScannerAdapter {

    public TrivyDockerAdapter(
            @Value("${cyberguard.scanner.images.trivy:aquasec/trivy:0.58.2}") String image
    ) {
        super(
                "TRIVY",
                "Dependency, SBOM, and configuration vulnerability scanning (isolated container)",
                image,
                Set.of("SCA", "SBOM"),
                300,
                ScannerJsonParsers::parseTrivyJson
        );
    }

    @Override
    protected List<String> buildDockerCommand(String hostWorkspacePath, String pinnedImage) {
        return List.of(
                "docker", "run", "--rm",
                "--network", "none",
                "--memory", "1g",
                "--cpus", "2",
                "-v", hostWorkspacePath + ":/src:ro",
                pinnedImage,
                "fs", "--scanners", "vuln,misconfig", "--format", "json", "--quiet", "--skip-db-update", "/src"
        );
    }
}
