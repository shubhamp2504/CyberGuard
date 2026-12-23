package com.cyberguard.scanner;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Set;

@Component
public class SemgrepDockerAdapter extends DockerCliScannerAdapter {

    public SemgrepDockerAdapter(
            @Value("${cyberguard.scanner.images.semgrep:semgrep/semgrep:1.102.0}") String image
    ) {
        super(
                "SEMGREP",
                "Static analysis (SAST) across Java, JS/TS, XML, and config files (isolated container)",
                image,
                Set.of("SAST"),
                300,
                ScannerJsonParsers::parseSemgrepJson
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
                "semgrep", "scan", "--config", "auto", "--json", "--quiet", "--no-git-ignore", "/src"
        );
    }
}
