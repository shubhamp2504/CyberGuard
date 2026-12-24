package com.cyberguard.scanner;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Set;

@Component
public class TrivyDockerAdapter extends DockerCliScannerAdapter {

    private final String cacheVolume;

    public TrivyDockerAdapter(
            @Value("${cyberguard.scanner.images.trivy:aquasec/trivy:0.58.2}") String image,
            @Value("${cyberguard.scanner.trivy-cache-volume:cyberguard-trivy-cache}") String cacheVolume
    ) {
        super(
                "TRIVY",
                "Dependency, SBOM, and configuration vulnerability scanning (isolated offline container)",
                image,
                Set.of("SCA", "SBOM"),
                300,
                ScannerJsonParsers::parseTrivyJson
        );
        this.cacheVolume = cacheVolume;
    }

    @Override
    protected String checkOfflinePrerequisites() {
        if (!isDockerVolumePresent(cacheVolume)) {
            return "Trivy offline DB volume '" + cacheVolume + "' not initialized yet. Pre-populate once to enable offline CVE scanning.";
        }
        return null;
    }

    @Override
    protected List<String> buildDockerCommand(String hostWorkspacePath, String pinnedImage) {
        return List.of(
                "docker", "run", "--rm",
                "--network", "none",
                "--tmpfs", "/tmp",
                "--memory", "1g",
                "--cpus", "2",
                "-v", hostWorkspacePath + ":/src:ro",
                "-v", cacheVolume + ":/root/.cache/trivy:rw",
                pinnedImage,
                "fs", "--scanners", "vuln,misconfig", "--format", "json", "--quiet",
                "--offline-scan", "--skip-db-update", "--skip-java-db-update", "/src"
        );
    }
}
