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
            @Value("${cyberguard.scanner.semgrep-rules-file:scanners/semgrep/cyberguard-rules.yml}") String rulesPath,
            @Value("${cyberguard.scanner.semgrep-timeout-seconds:600}") long timeoutSeconds
    ) {
        super(
                "SEMGREP",
                "Static analysis (SAST) across Java, JS/TS, XML, and config files (isolated offline container)",
                image,
                Set.of("SAST"),
                timeoutSeconds,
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
                "--memory", "2g",
                "--cpus", "2",
                "-v", hostWorkspacePath + ":/src:ro",
                "-v", rulesFile + ":/rules/cyberguard-rules.yml:ro",
                pinnedImage,
                "semgrep", "scan",
                "--config", "/rules/cyberguard-rules.yml",
                // Cap worker subprocesses to container CPUs so Semgrep does not spawn host-core workers and OOM-thrash.
                "--jobs", "2",
                "--max-target-bytes", "500000",
                "--timeout", "10",
                "--timeout-threshold", "3",
                "--exclude", "target",
                "--exclude", "node_modules",
                "--exclude", "dist",
                "--exclude", "build",
                "--exclude", ".git",
                "--exclude", ".mvn",
                "--exclude", "vendor",
                "--exclude", "*.min.js",
                "--exclude", "*.min.css",
                "--exclude", "*.map",
                "--exclude", "*.jar",
                "--exclude", "*.war",
                "--exclude", "*.ear",
                "--exclude", "*.class",
                "--exclude", "*.zip",
                "--json", "--quiet", "--no-git-ignore",
                "--metrics=off", "--disable-version-check",
                "/src"
        );
    }
}
