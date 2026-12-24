package com.cyberguard.scanner;

import com.cyberguard.scan.ExecutionStatus;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.Function;

public abstract class DockerCliScannerAdapter implements SourceScannerAdapter {

    private static final int MAX_STDOUT_BYTES = 25 * 1024 * 1024;
    private static final int MAX_STDERR_BYTES = 512 * 1024;

    private final String toolName;
    private final String description;
    private final String image;
    private final Set<String> methods;
    private final long timeoutSeconds;
    private final Function<String, List<NormalizedFinding>> parser;

    protected DockerCliScannerAdapter(String toolName, String description, String image,
                                      Set<String> methods, long timeoutSeconds,
                                      Function<String, List<NormalizedFinding>> parser) {
        this.toolName = toolName;
        this.description = description;
        this.image = image;
        this.methods = methods;
        this.timeoutSeconds = timeoutSeconds;
        this.parser = parser;
    }

    @Override
    public String toolName() {
        return toolName;
    }

    @Override
    public String description() {
        return description;
    }

    @Override
    public Set<String> supportedMethods() {
        return methods;
    }

    @Override
    public ScannerStatusResponse checkAvailability() {
        boolean present = isDockerImagePresent();
        if (!present) {
            return new ScannerStatusResponse(
                    toolName,
                    description,
                    methods.stream().sorted().toList(),
                    false,
                    image,
                    "Docker image not pulled locally yet (run: docker pull " + image + "). Scan step will be marked SKIPPED until available."
            );
        }
        String prereqError = checkOfflinePrerequisites();
        if (prereqError != null) {
            return new ScannerStatusResponse(
                    toolName,
                    description,
                    methods.stream().sorted().toList(),
                    false,
                    image,
                    prereqError
            );
        }
        return new ScannerStatusResponse(
                toolName,
                description,
                methods.stream().sorted().toList(),
                true,
                image,
                "Isolated Docker image ready for offline execution (--network none)."
        );
    }

    @Override
    public ScannerExecutionResult scan(Path workspace, BooleanSupplier isCancelled) {
        long start = System.currentTimeMillis();
        if (isCancelled.getAsBoolean()) {
            return new ScannerExecutionResult(toolName, image, ExecutionStatus.CANCELLED,
                    "Scan cancelled before execution.", 0, List.of());
        }
        if (!isDockerImagePresent()) {
            return new ScannerExecutionResult(toolName, image, ExecutionStatus.SKIPPED,
                    "Scanner image not available locally (" + image + "). No fake findings generated.",
                    System.currentTimeMillis() - start, List.of());
        }
        String prereqError = checkOfflinePrerequisites();
        if (prereqError != null) {
            return new ScannerExecutionResult(toolName, image, ExecutionStatus.SKIPPED,
                    prereqError, System.currentTimeMillis() - start, List.of());
        }

        List<String> rawCommand = buildDockerCommand(workspace.toAbsolutePath().normalize().toString(), image);
        String containerName = "cyberguard-" + toolName.toLowerCase(Locale.ROOT)
                + "-" + UUID.randomUUID().toString().substring(0, 8);
        List<String> command = injectContainerName(rawCommand, containerName);
        try {
            ProcessBuilder pb = new ProcessBuilder(command);
            pb.redirectErrorStream(false);
            Process process = pb.start();

            ByteArrayOutputStream stdout = new ByteArrayOutputStream();
            ByteArrayOutputStream stderr = new ByteArrayOutputStream();
            Thread outReader = new Thread(() -> drainBounded(process.getInputStream(), stdout, MAX_STDOUT_BYTES));
            Thread errReader = new Thread(() -> drainBounded(process.getErrorStream(), stderr, MAX_STDERR_BYTES));
            outReader.start();
            errReader.start();

            long deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(timeoutSeconds);
            boolean finished = false;
            boolean cancelled = false;
            while (System.nanoTime() < deadlineNanos) {
                if (isCancelled.getAsBoolean()) {
                    cancelled = true;
                    break;
                }
                if (process.waitFor(1, TimeUnit.SECONDS)) {
                    finished = true;
                    break;
                }
            }
            if (cancelled) {
                forceRemoveContainer(containerName);
                process.destroyForcibly();
                return new ScannerExecutionResult(toolName, image, ExecutionStatus.CANCELLED,
                        "Scan cancelled during execution.",
                        System.currentTimeMillis() - start, List.of());
            }
            if (!finished) {
                forceRemoveContainer(containerName);
                process.destroyForcibly();
                return new ScannerExecutionResult(toolName, image, ExecutionStatus.FAILED,
                        "Scanner timed out after " + timeoutSeconds + "s.",
                        System.currentTimeMillis() - start, List.of());
            }
            outReader.join(2000);
            errReader.join(2000);

            int exitCode = process.exitValue();
            String output = stdout.toString(StandardCharsets.UTF_8);
            String errText = stderr.toString(StandardCharsets.UTF_8).trim();
            if (!isAcceptableExitCode(exitCode)) {
                String safeErr = SecretRedactor.redactText(errText);
                if (safeErr.length() > 400) {
                    safeErr = safeErr.substring(0, 400) + "...";
                }
                return new ScannerExecutionResult(toolName, image, ExecutionStatus.FAILED,
                        "Scanner exited with code " + exitCode + (safeErr.isBlank() ? "." : ": " + safeErr),
                        System.currentTimeMillis() - start, List.of());
            }

            List<NormalizedFinding> findings = parser.apply(output);
            return new ScannerExecutionResult(toolName, image, ExecutionStatus.COMPLETED,
                    "Completed via isolated offline container; findings=" + findings.size(),
                    System.currentTimeMillis() - start, findings);
        } catch (Exception ex) {
            return new ScannerExecutionResult(toolName, image, ExecutionStatus.FAILED,
                    "Isolated container execution failed: " + SecretRedactor.redactText(String.valueOf(ex.getMessage())),
                    System.currentTimeMillis() - start, List.of());
        }
    }

    protected abstract List<String> buildDockerCommand(String hostWorkspacePath, String pinnedImage);

    protected String checkOfflinePrerequisites() {
        return null;
    }

    protected boolean isAcceptableExitCode(int exitCode) {
        return exitCode == 0;
    }

    protected boolean isDockerVolumePresent(String volumeName) {
        try {
            Process process = new ProcessBuilder("docker", "volume", "inspect", volumeName)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .redirectError(ProcessBuilder.Redirect.DISCARD)
                    .start();
            return process.waitFor(5, TimeUnit.SECONDS) && process.exitValue() == 0;
        } catch (Exception ex) {
            return false;
        }
    }

    private boolean isDockerImagePresent() {
        try {
            Process process = new ProcessBuilder("docker", "image", "inspect", image)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .redirectError(ProcessBuilder.Redirect.DISCARD)
                    .start();
            boolean finished = process.waitFor(5, TimeUnit.SECONDS);
            return finished && process.exitValue() == 0;
        } catch (Exception ex) {
            return false;
        }
    }

    private List<String> injectContainerName(List<String> cmd, String containerName) {
        if (cmd.size() >= 2 && "docker".equals(cmd.get(0)) && "run".equals(cmd.get(1)) && !cmd.contains("--name")) {
            List<String> updated = new ArrayList<>(cmd.size() + 2);
            updated.add(cmd.get(0));
            updated.add(cmd.get(1));
            updated.add("--name");
            updated.add(containerName);
            updated.addAll(cmd.subList(2, cmd.size()));
            return updated;
        }
        return cmd;
    }

    private void forceRemoveContainer(String containerName) {
        try {
            Process rm = new ProcessBuilder("docker", "rm", "-f", containerName)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .redirectError(ProcessBuilder.Redirect.DISCARD)
                    .start();
            rm.waitFor(10, TimeUnit.SECONDS);
        } catch (Exception ignored) {
            // Best-effort cleanup.
        }
    }

    private void drainBounded(InputStream in, ByteArrayOutputStream out, int maxBytes) {
        try {
            byte[] buf = new byte[8192];
            int total = 0;
            int read;
            while ((read = in.read(buf)) != -1) {
                if (total < maxBytes) {
                    int allowed = Math.min(read, maxBytes - total);
                    out.write(buf, 0, allowed);
                    total += allowed;
                }
            }
        } catch (Exception ignored) {
            // Stream closed.
        }
    }
}
