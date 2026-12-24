package com.cyberguard.scanner;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;

@Component
public class SemgrepDockerAdapter extends DockerCliScannerAdapter {

    private final Path rulesFile;

    public SemgrepDockerAdapter(
            @Value("${cyberguard.scanner.images.semgrep:semgrep/semgrep:1.102.0}") String image,
            @Value("${cyberguard.scanner.semgrep-rules-file:scanners/semgrep/cyberguard-rules.yml}") String rulesPath
    ) {
        super(
                "SEMGREP",
                "Static analysis (SAST) across Java, JS/TS, XML, and config files (isolated offline container)",
                image,
                Set.of("SAST"),
                300,
                ScannerJsonParsers::parseSemgrepJson
        );
        this.rulesFile = Path.of(rulesPath).toAbsolutePath().normalize();
    }

    @Override
    protected String checkOfflinePrerequisites() {
        if (!Files.isRegularFile(rulesFile)) {
            return "Offline Semgrep rules file not found at " + rulesFile + ".";
        }
        return null;
    }

    @Override
    protected List<String> buildDockerCommand(String hostWorkspacePath, String pinnedImage) {
        return List.of(
                "docker", "run", "--rm",
                "--network", "none",
                "--memory", "1g",
                "--cpus", "2",
                "-v", hostWorkspacePath + ":/src:ro",
                "-v", rulesFile + ":/rules/cyberguard-rules.yml:ro",
                pinnedImage,
                "semgrep", "scan",
                "--config", "/rules/cyberguard-rules.yml",
                "--json", "--quiet", "--no-git-ignore",
                "--metrics=off", "--disable-version-check",
                "/src"
        );
    }
}
