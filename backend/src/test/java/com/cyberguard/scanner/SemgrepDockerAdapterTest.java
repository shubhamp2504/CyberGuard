package com.cyberguard.scanner;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

class SemgrepDockerAdapterTest {

    @Test
    void buildsResourceBoundedCommandWithWorkerCapAndExclusions() {
        SemgrepDockerAdapter adapter = new SemgrepDockerAdapter(
                "semgrep/semgrep:1.102.0",
                "scanners/semgrep/cyberguard-rules.yml",
                600
        );

        List<String> cmd = adapter.buildDockerCommand("C:/tmp/workspace", "semgrep/semgrep:1.102.0");

        assertTrue(cmd.contains("--jobs") && cmd.get(cmd.indexOf("--jobs") + 1).equals("2"),
                "Semgrep must cap worker subprocesses to container CPUs");
        assertTrue(cmd.contains("--memory") && cmd.get(cmd.indexOf("--memory") + 1).equals("2g"),
                "Semgrep must have enough memory to avoid OOM thrashing");
        assertTrue(cmd.contains("--max-target-bytes"),
                "Semgrep must bound individual target file size");
        assertTrue(cmd.contains("--timeout"),
                "Semgrep must set a per-file rule timeout");
        assertTrue(cmd.contains("node_modules") && cmd.contains("target") && cmd.contains("*.min.js"),
                "Semgrep must exclude build artifacts and minified bundles");
    }
}
