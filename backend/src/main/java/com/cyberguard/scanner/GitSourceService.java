package com.cyberguard.scanner;

import com.cyberguard.common.ApiException;
import com.cyberguard.security.SsrfGuardService;
import com.cyberguard.security.TargetValidationResult;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;
import java.util.stream.Stream;

@Service
public class GitSourceService {

    private static final Pattern SAFE_BRANCH = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._/\\-]{0,127}$");
    private static final long MAX_WORKSPACE_BYTES = 2048L * 1024 * 1024;
    private static final int LIST_TIMEOUT_SEC = 20;
    private static final int CLONE_TIMEOUT_SEC = 120;

    private final SsrfGuardService ssrfGuardService;

    public GitSourceService(SsrfGuardService ssrfGuardService) {
        this.ssrfGuardService = ssrfGuardService;
    }

    public List<String> listBranches(String rawRepoUrl) {
        URI uri = validateRepoUrl(rawRepoUrl);
        List<String> cmd = List.of("git", "ls-remote", "--heads", "--", uri.toString());
        CmdResult res = runGit(cmd, LIST_TIMEOUT_SEC);
        if (res.exitCode != 0) {
            throw new ApiException(HttpStatus.BAD_GATEWAY,
                    "Could not list branches for repository. Confirm it is a reachable HTTPS Git repository"
                            + (res.stderr.isBlank() ? "." : ": " + safeMsg(res.stderr)));
        }

        Set<String> branches = new TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        for (String line : res.stdout.split("\\R")) {
            int idx = line.indexOf("refs/heads/");
            if (idx >= 0) {
                String branch = line.substring(idx + "refs/heads/".length()).trim();
                if (isSafeBranchName(branch)) {
                    branches.add(branch);
                }
            }
        }
        return new ArrayList<>(branches);
    }

    public Path cloneBranch(String rawRepoUrl, String rawBranch) {
        return cloneBranch(rawRepoUrl, rawBranch, false);
    }

    public Path cloneBranch(String rawRepoUrl, String rawBranch, boolean keepGitHistory) {
        URI uri = validateRepoUrl(rawRepoUrl);
        String branch = validateBranch(rawBranch);

        Path workspace;
        try {
            workspace = Files.createTempDirectory("cyberguard-git-" + UUID.randomUUID() + "-").toRealPath();
        } catch (IOException ex) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "Unable to allocate scan workspace.");
        }

        List<String> cmd = new ArrayList<>(List.of(
                "git",
                "-c", "core.hooksPath=/dev/null",
                "-c", "protocol.file.allow=never",
                "clone"
        ));
        if (!keepGitHistory) {
            cmd.add("--depth");
            cmd.add("1");
        }
        cmd.addAll(List.of(
                "--single-branch",
                "--branch", branch,
                "--no-tags",
                "--",
                uri.toString(),
                workspace.toString()
        ));

        CmdResult res = runGit(cmd, CLONE_TIMEOUT_SEC);
        if (res.exitCode != 0) {
            deleteQuietly(workspace);
            throw new ApiException(HttpStatus.BAD_GATEWAY,
                    "Could not clone branch '" + branch + "'"
                            + (res.stderr.isBlank() ? "." : ": " + safeMsg(res.stderr)));
        }

        // Remove .git directory immediately for shallow scans; when keepGitHistory=true,
        // ScanJobService runs Gitleaks over commit history first and deletes .git afterward.
        if (!keepGitHistory) {
            deleteQuietly(workspace.resolve(".git"));
        }

        long totalBytes = computeSize(workspace);
        if (totalBytes > MAX_WORKSPACE_BYTES) {
            deleteQuietly(workspace);
            throw new ApiException(HttpStatus.BAD_REQUEST,
                    "Cloned branch exceeds 2 GB workspace safety limit.");
        }
        return workspace;
    }

    public void stripGitMetadata(Path workspace) {
        if (workspace != null) {
            deleteQuietly(workspace.resolve(".git"));
        }
    }

    public URI validateRepoUrl(String rawRepoUrl) {
        if (rawRepoUrl == null || rawRepoUrl.isBlank()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Git repository URL is required.");
        }
        String trimmed = rawRepoUrl.trim();
        if (trimmed.length() > 500 || trimmed.startsWith("-")) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Invalid Git repository URL.");
        }
        URI uri;
        try {
            uri = URI.create(trimmed);
        } catch (IllegalArgumentException ex) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Invalid Git repository URL format.");
        }
        if (!"https".equalsIgnoreCase(uri.getScheme())) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Only HTTPS Git repository URLs are allowed.");
        }
        if (uri.getRawUserInfo() != null && !uri.getRawUserInfo().isBlank()) {
            throw new ApiException(HttpStatus.BAD_REQUEST,
                    "Embedded credentials in Git URLs are not allowed for security reasons.");
        }
        if (uri.getHost() == null || uri.getHost().isBlank()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Git repository URL must include a valid host.");
        }
        TargetValidationResult ssrf = ssrfGuardService.validateNetworkTarget(trimmed);
        if (!ssrf.allowed()) {
            throw new ApiException(HttpStatus.BAD_REQUEST,
                    "Git repository host blocked by SSRF guard: " + String.join("; ", ssrf.reasons()));
        }
        return uri;
    }

    public String validateBranch(String rawBranch) {
        if (rawBranch == null || rawBranch.isBlank()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Git branch name is required.");
        }
        String branch = rawBranch.trim();
        if (!isSafeBranchName(branch)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Invalid Git branch name.");
        }
        return branch;
    }

    private boolean isSafeBranchName(String branch) {
        return SAFE_BRANCH.matcher(branch).matches()
                && !branch.contains("..")
                && !branch.contains("@{")
                && !branch.endsWith(".lock")
                && !branch.endsWith("/");
    }

    private CmdResult runGit(List<String> command, long timeoutSeconds) {
        try {
            ProcessBuilder pb = new ProcessBuilder(command);
            pb.environment().put("GIT_TERMINAL_PROMPT", "0");
            pb.environment().put("GIT_ASKPASS", "");
            Process process = pb.start();

            ByteArrayOutputStream stdout = new ByteArrayOutputStream();
            ByteArrayOutputStream stderr = new ByteArrayOutputStream();
            Thread tOut = new Thread(() -> drainBounded(process.getInputStream(), stdout, 2 * 1024 * 1024));
            Thread tErr = new Thread(() -> drainBounded(process.getErrorStream(), stderr, 256 * 1024));
            tOut.start();
            tErr.start();

            boolean finished = process.waitFor(timeoutSeconds, TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                return new CmdResult(-1, "", "Git operation timed out after " + timeoutSeconds + "s.");
            }
            tOut.join(2000);
            tErr.join(2000);
            return new CmdResult(
                    process.exitValue(),
                    stdout.toString(StandardCharsets.UTF_8),
                    stderr.toString(StandardCharsets.UTF_8).trim()
            );
        } catch (Exception ex) {
            return new CmdResult(-1, "", safeMsg(String.valueOf(ex.getMessage())));
        }
    }

    private static String safeMsg(String raw) {
        String redacted = SecretRedactor.redactText(raw == null ? "" : raw).replaceAll("\\s+", " ").trim();
        return redacted.length() > 260 ? redacted.substring(0, 260) + "..." : redacted;
    }

    private static void drainBounded(InputStream in, ByteArrayOutputStream out, int maxBytes) {
        try {
            byte[] buf = new byte[4096];
            int total = 0;
            int read;
            while ((read = in.read(buf)) != -1) {
                if (total < maxBytes) {
                    int allowed = Math.min(read, maxBytes - total);
                    out.write(buf, 0, allowed);
                    total += allowed;
                }
            }
        } catch (IOException ignored) {
            // closed
        }
    }

    private static long computeSize(Path root) {
        try (Stream<Path> walk = Files.walk(root)) {
            return walk.filter(Files::isRegularFile).mapToLong(p -> {
                try {
                    return Files.size(p);
                } catch (IOException e) {
                    return 0L;
                }
            }).sum();
        } catch (IOException ex) {
            return 0L;
        }
    }

    private static void deleteQuietly(Path dir) {
        if (!Files.exists(dir)) return;
        try (Stream<Path> walk = Files.walk(dir)) {
            walk.sorted(Comparator.reverseOrder()).forEach(p -> {
                try {
                    Files.deleteIfExists(p);
                } catch (IOException ignored) {
                    // best effort
                }
            });
        } catch (IOException ignored) {
            // best effort
        }
    }

    private record CmdResult(int exitCode, String stdout, String stderr) {}
}
