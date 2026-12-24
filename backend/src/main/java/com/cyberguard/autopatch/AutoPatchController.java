package com.cyberguard.autopatch;

import com.cyberguard.audit.AuditService;
import com.cyberguard.auth.AuthService;
import com.cyberguard.common.ApiException;
import com.cyberguard.finding.Finding;
import com.cyberguard.finding.FindingRepository;
import com.cyberguard.finding.FindingStatus;
import com.cyberguard.scanner.SourceIntakeService;
import com.cyberguard.user.RoleName;
import com.cyberguard.user.UserAccount;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RequestPart;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/autopatch")
@PreAuthorize("hasAnyRole('ADMIN','SECURITY_ANALYST','DEVELOPER')")
public class AutoPatchController {

    private final FindingRepository findingRepository;
    private final SourceIntakeService sourceIntakeService;
    private final AutoPatchService autoPatchService;
    private final AuthService authService;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;

    public AutoPatchController(FindingRepository findingRepository,
                               SourceIntakeService sourceIntakeService,
                               AutoPatchService autoPatchService,
                               AuthService authService,
                               AuditService auditService,
                               ObjectMapper objectMapper) {
        this.findingRepository = findingRepository;
        this.sourceIntakeService = sourceIntakeService;
        this.autoPatchService = autoPatchService;
        this.authService = authService;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
    }

    @PostMapping("/eligibility")
    @Transactional(readOnly = true)
    public List<AutoPatchService.EligibilityItem> eligibility(
            @RequestBody EligibilityRequest body,
            Authentication authentication
    ) {
        UserAccount actor = authService.getCurrentUser(authentication);
        List<Finding> findings = loadAuthorizedFindings(actor, body.findingIds());
        return autoPatchService.checkEligibility(findings);
    }

    @PostMapping(value = "/preview", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @Transactional(readOnly = true)
    public PatchPreviewResponse preview(
            @RequestPart("file") MultipartFile file,
            @RequestParam("request") String requestJson,
            Authentication authentication,
            HttpServletRequest httpRequest
    ) {
        UserAccount actor = authService.getCurrentUser(authentication);
        AutoPatchRequest req = parseRequest(requestJson);
        List<Finding> findings = loadAuthorizedFindings(actor, req.findingIds());

        Path workspace = sourceIntakeService.extractUploadedZip(file);
        try {
            PatchPreviewResponse preview = autoPatchService.preview(workspace, findings, req);
            auditService.record(
                    actor,
                    "AUTOPATCH_PREVIEWED",
                    "FINDING_BATCH",
                    preview.patchSha256().substring(0, Math.min(16, preview.patchSha256().length())),
                    "SUCCESS",
                    "selected=" + preview.totalSelected()
                            + " applicable=" + preview.applicableCount()
                            + " blocked=" + preview.blockedCount()
                            + " skipped=" + preview.skippedCount(),
                    httpRequest.getRemoteAddr()
            );
            return preview;
        } finally {
            sourceIntakeService.deleteQuietly(workspace);
        }
    }

    @PostMapping(value = "/apply-zip", consumes = MediaType.MULTIPART_FORM_DATA_VALUE)
    @Transactional
    public ResponseEntity<StreamingResponseBody> applyZip(
            @RequestPart("file") MultipartFile file,
            @RequestParam("request") String requestJson,
            Authentication authentication,
            HttpServletRequest httpRequest
    ) {
        UserAccount actor = authService.getCurrentUser(authentication);
        AutoPatchRequest req = parseRequest(requestJson);
        List<Finding> findings = loadAuthorizedFindings(actor, req.findingIds());

        String originalName = file.getOriginalFilename() == null ? "source.zip" : file.getOriginalFilename();
        String downloadName = sanitizeDownloadName(originalName);

        Path workspace = sourceIntakeService.extractUploadedZip(file);
        AutoPatchService.PackagedPatchZip packaged;
        try {
            packaged = autoPatchService.applyAndPackageZip(workspace, findings, req, originalName);
        } finally {
            sourceIntakeService.deleteQuietly(workspace);
        }

        if (req.markInProgress() && !packaged.appliedFindingIds().isEmpty()) {
            for (Finding f : findings) {
                if (packaged.appliedFindingIds().contains(f.getId()) && f.getStatus() == FindingStatus.OPEN) {
                    f.setStatus(FindingStatus.IN_PROGRESS);
                }
            }
            findingRepository.saveAll(findings);
        }

        PatchPreviewResponse preview = packaged.preview();
        auditService.record(
                actor,
                "AUTOPATCH_ZIP_GENERATED",
                "FINDING_BATCH",
                preview.patchSha256().substring(0, Math.min(16, preview.patchSha256().length())),
                "SUCCESS",
                "file=" + downloadName
                        + " applied=" + preview.applicableCount()
                        + " blocked=" + preview.blockedCount()
                        + " skipped=" + preview.skippedCount()
                        + " markedInProgress=" + req.markInProgress()
                        + " secretsRedacted=" + preview.containsRedactedSecrets(),
                httpRequest.getRemoteAddr()
        );

        Path tempZip = packaged.zipFilePath();
        long contentLength = -1L;
        try {
            contentLength = Files.size(tempZip);
        } catch (IOException ignored) {
            // fallback to chunked transfer
        }

        StreamingResponseBody body = outputStream -> {
            try (InputStream in = Files.newInputStream(tempZip)) {
                in.transferTo(outputStream);
                outputStream.flush();
            } finally {
                try {
                    Files.deleteIfExists(tempZip);
                } catch (IOException ignored) {
                    // best effort
                }
            }
        };

        ResponseEntity.BodyBuilder builder = ResponseEntity.ok()
                .contentType(MediaType.parseMediaType("application/zip"))
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + downloadName + "\"")
                .header("X-CyberGuard-Patch-Sha256", preview.patchSha256())
                .header("X-CyberGuard-Applied-Count", String.valueOf(preview.applicableCount()))
                .header("X-CyberGuard-Blocked-Count", String.valueOf(preview.blockedCount()))
                .header("X-CyberGuard-Skipped-Count", String.valueOf(preview.skippedCount()));
        if (contentLength >= 0) {
            builder.contentLength(contentLength);
        }
        return builder.body(body);
    }

    private AutoPatchRequest parseRequest(String requestJson) {
        if (requestJson == null || requestJson.isBlank()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Auto-patch request payload is required.");
        }
        try {
            AutoPatchRequest req = objectMapper.readValue(requestJson, AutoPatchRequest.class);
            if (req.findingIds().isEmpty()) {
                throw new ApiException(HttpStatus.BAD_REQUEST, "Select at least one finding.");
            }
            if (req.findingIds().size() > AutoPatchService.MAX_BATCH_SIZE) {
                throw new ApiException(HttpStatus.BAD_REQUEST,
                        "Maximum " + AutoPatchService.MAX_BATCH_SIZE + " findings per batch.");
            }
            return req;
        } catch (ApiException ex) {
            throw ex;
        } catch (Exception ex) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Invalid auto-patch request JSON.");
        }
    }

    private List<Finding> loadAuthorizedFindings(UserAccount actor, List<UUID> findingIds) {
        if (findingIds == null || findingIds.isEmpty()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Select at least one finding.");
        }
        if (findingIds.size() > AutoPatchService.MAX_BATCH_SIZE) {
            throw new ApiException(HttpStatus.BAD_REQUEST,
                    "Maximum " + AutoPatchService.MAX_BATCH_SIZE + " findings per batch.");
        }
        boolean allVisible = actor.hasRole(RoleName.ADMIN) || actor.hasRole(RoleName.SECURITY_ANALYST);
        List<Finding> findings = new ArrayList<>(findingIds.size());
        for (UUID id : findingIds) {
            Finding f = findingRepository.findByIdWithDetails(id)
                    .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Finding not found: " + id));
            if (!allVisible && !f.getProject().getOwner().getId().equals(actor.getId())) {
                throw new ApiException(HttpStatus.FORBIDDEN, "Access denied to finding: " + id);
            }
            findings.add(f);
        }
        return findings;
    }

    private String sanitizeDownloadName(String original) {
        String base = original.replaceAll("(?i)\\.zip$", "")
                .replaceAll("[^A-Za-z0-9._\\-]", "_");
        if (base.isBlank()) base = "source";
        if (base.length() > 64) base = base.substring(0, 64);
        return base + "-cyberguard-patched.zip";
    }

    public record EligibilityRequest(List<UUID> findingIds) {}
}
