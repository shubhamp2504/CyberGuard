package com.cyberguard.scanner;

import com.cyberguard.common.ApiException;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

@Service
public class SourceIntakeService {

    private static final long MAX_ZIP_BYTES = 500L * 1024 * 1024;         // 500 MB upload cap
    private static final long MAX_EXTRACTED_BYTES = 2048L * 1024 * 1024;  // 2 GB zip-bomb cap
    private static final int MAX_ENTRIES = 100_000;
    private static final int BUFFER_SIZE = 8192;

    private final List<Path> allowedLocalRoots;

    public SourceIntakeService(
            @Value("${cyberguard.scanner.allowed-local-roots:}") String allowedLocalRootsRaw
    ) {
        this.allowedLocalRoots = Arrays.stream(allowedLocalRootsRaw.split(","))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .map(p -> Path.of(p).toAbsolutePath().normalize())
                .toList();
    }

    public Path extractUploadedZip(MultipartFile file) {
        if (file == null || file.isEmpty()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Uploaded archive is empty.");
        }
        if (file.getSize() > MAX_ZIP_BYTES) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Uploaded archive exceeds 500 MB limit.");
        }
        String originalName = file.getOriginalFilename() != null ? file.getOriginalFilename().toLowerCase() : "";
        if (!originalName.endsWith(".zip")) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Only .zip source archives are supported.");
        }

        Path workspace;
        try {
            workspace = Files.createTempDirectory("cyberguard-scan-" + UUID.randomUUID() + "-").toRealPath();
        } catch (IOException ex) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "Unable to allocate isolated scan workspace.");
        }

        long totalExtracted = 0;
        int entryCount = 0;
        byte[] buffer = new byte[BUFFER_SIZE];

        try (InputStream rawIn = file.getInputStream();
             ZipInputStream zis = new ZipInputStream(rawIn)) {
            ZipEntry entry;
            while ((entry = zis.getNextEntry()) != null) {
                entryCount++;
                if (entryCount > MAX_ENTRIES) {
                    throw new ApiException(HttpStatus.BAD_REQUEST, "Archive contains too many entries.");
                }
                String entryName = entry.getName();
                if (entryName.contains("\0") || entryName.startsWith("/") || entryName.startsWith("\\")) {
                    throw new ApiException(HttpStatus.BAD_REQUEST, "Archive contains unsafe entry path.");
                }

                Path resolved = workspace.resolve(entryName).normalize();
                if (!resolved.startsWith(workspace)) {
                    throw new ApiException(HttpStatus.BAD_REQUEST,
                            "Archive rejected due to zip-slip path traversal attempt: " + entryName);
                }

                if (entry.isDirectory()) {
                    Files.createDirectories(resolved);
                } else {
                    Files.createDirectories(resolved.getParent());
                    try (OutputStream out = Files.newOutputStream(resolved)) {
                        int read;
                        while ((read = zis.read(buffer)) != -1) {
                            totalExtracted += read;
                            if (totalExtracted > MAX_EXTRACTED_BYTES) {
                                throw new ApiException(HttpStatus.BAD_REQUEST,
                                        "Extracted archive size exceeds 200 MB limit.");
                            }
                            out.write(buffer, 0, read);
                        }
                    }
                }
                zis.closeEntry();
            }
            return workspace;
        } catch (ApiException ex) {
            deleteQuietly(workspace);
            throw ex;
        } catch (IOException ex) {
            deleteQuietly(workspace);
            throw new ApiException(HttpStatus.BAD_REQUEST, "Failed to extract uploaded ZIP archive safely.");
        }
    }

    public Path validateLocalSourcePath(String requestedPath) {
        if (allowedLocalRoots.isEmpty()) {
            throw new ApiException(HttpStatus.FORBIDDEN,
                    "Local filesystem scanning is disabled. Upload a ZIP archive or configure cyberguard.scanner.allowed-local-roots.");
        }
        if (requestedPath == null || requestedPath.isBlank() || requestedPath.contains("\0")) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Local source path is invalid.");
        }
        Path candidate;
        try {
            candidate = Path.of(requestedPath.trim()).toAbsolutePath().normalize().toRealPath();
        } catch (IOException ex) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Local source path does not exist or cannot be resolved.");
        }
        boolean allowed = allowedLocalRoots.stream().anyMatch(root -> candidate.startsWith(root));
        if (!allowed) {
            throw new ApiException(HttpStatus.FORBIDDEN,
                    "Local source path is outside configured cyberguard.scanner.allowed-local-roots.");
        }
        if (!Files.isDirectory(candidate)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Local source path must be a directory.");
        }
        return candidate;
    }

    public void deleteQuietly(Path workspace) {
        if (workspace == null || !Files.exists(workspace)) {
            return;
        }
        try (Stream<Path> walk = Files.walk(workspace)) {
            walk.sorted(Comparator.reverseOrder()).forEach(path -> {
                try {
                    Files.deleteIfExists(path);
                } catch (IOException ignored) {
                    // Best-effort cleanup of temp workspace.
                }
            });
        } catch (IOException ignored) {
            // Best-effort cleanup.
        }
    }
}
