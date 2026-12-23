package com.cyberguard.scanner;

import com.cyberguard.scan.ExecutionStatus;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;
import java.util.function.Function;

public abstract class DockerCliScannerAdapter implements SourceScannerAdapter {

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
        return new ScannerStatusResponse(
                toolName,
                description,
                methods.stream().sorted().toList(),
                present,
                image,
                present
                        ? "Isolated Docker image available locally."
                        : "Docker image not pulled locally yet (run: docker pull " + image + "). Scan step will be marked SKIPPED until available."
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

        List<String> command = buildDockerCommand(workspace.toAbsolutePath().normalize().toString(), image);
        try {
            ProcessBuilder pb = new ProcessBuilder(command);
            pb.redirectErrorStream(false);
            Process process = pb.start();

            ByteArrayOutputStream stdout = new ByteArrayOutputStream();
            ByteArrayOutputStream stderr = new ByteArrayOutputStream();
            Thread outReader = new Thread(() -> drain(process.getInputStream(), stdout));
            Thread errReader = new Thread(() -> drain(process.getErrorStream(), stderr));
            outReader.start();
            errReader.start();

            boolean finished = process.waitFor(timeoutSeconds, TimeUnit.SECONDS);
            if (!finished) {
                process.destroyForcibly();
                return new ScannerExecutionResult(toolName, image, ExecutionStatus.FAILED,
                        "Scanner timed out after " + timeoutSeconds + "s.",
                        System.currentTimeMillis() - start, List.of());
            }
            outReader.join(2000);
            errReader.join(2000);

            String output = stdout.toString(StandardCharsets.UTF_8);
            List<NormalizedFinding> findings = parser.apply(output);
            return new ScannerExecutionResult(toolName, image, ExecutionStatus.COMPLETED,
                    "Completed via isolated container; findings=" + findings.size(),
                    System.currentTimeMillis() - start, findings);
        } catch (Exception ex) {
            return new ScannerExecutionResult(toolName, image, ExecutionStatus.FAILED,
                    "Isolated container execution failed: " + ex.getMessage(),
                    System.currentTimeMillis() - start, List.of());
        }
    }

    protected abstract List<String> buildDockerCommand(String hostWorkspacePath, String pinnedImage);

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

    private void drain(InputStream in, ByteArrayOutputStream out) {
        try {
            in.transferTo(out);
        } catch (Exception ignored) {
            // Stream closed.
        }
    }
}
