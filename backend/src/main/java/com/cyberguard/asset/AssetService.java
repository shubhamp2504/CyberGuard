package com.cyberguard.asset;

import com.cyberguard.audit.AuditService;
import com.cyberguard.common.ApiException;
import com.cyberguard.project.Project;
import com.cyberguard.project.ProjectRepository;
import com.cyberguard.security.SsrfGuardService;
import com.cyberguard.security.TargetValidationResult;
import com.cyberguard.user.RoleName;
import com.cyberguard.user.UserAccount;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;

@Service
public class AssetService {

    private static final Set<String> SUPPORTED_METHODS = Set.of(
            "PASSIVE_WEB", "OPENAPI_REVIEW", "ROUTE_DISCOVERY", "SAST", "SECRETS", "SCA", "SBOM"
    );

    private final AssetRepository assetRepository;
    private final AuthorisationRecordRepository authRecordRepository;
    private final ProjectRepository projectRepository;
    private final SsrfGuardService ssrfGuardService;
    private final AuditService auditService;

    public AssetService(AssetRepository assetRepository,
                        AuthorisationRecordRepository authRecordRepository,
                        ProjectRepository projectRepository,
                        SsrfGuardService ssrfGuardService,
                        AuditService auditService) {
        this.assetRepository = assetRepository;
        this.authRecordRepository = authRecordRepository;
        this.projectRepository = projectRepository;
        this.ssrfGuardService = ssrfGuardService;
        this.auditService = auditService;
    }

    @Transactional
    public AssetResponse create(UUID projectId, CreateAssetRequest request, UserAccount actor, String ipAddress) {
        Project project = findProjectOrThrow(projectId);
        ensureCanModifyProject(project, actor);

        String trimmedName = request.name().trim();
        if (assetRepository.existsByProjectIdAndNameIgnoreCase(projectId, trimmedName)) {
            throw new ApiException(HttpStatus.CONFLICT, "An asset with this name already exists in the project.");
        }

        validateWindow(request.windowStart(), request.windowEnd());
        Asset parent = resolveParent(request.parentAssetId(), projectId, null);
        String canonicalTarget = normalizeTargetSyntax(request.assetType(), request.canonicalTarget());
        String allowedMethods = normalizeMethods(request.assetType(), request.allowedTestMethods());

        Asset asset = new Asset(
                UUID.randomUUID(),
                project,
                parent,
                trimmedName,
                request.assetType(),
                canonicalTarget,
                request.ownerContact().trim(),
                normalizeOptional(request.approvedScope()),
                normalizeOptional(request.exclusions()),
                allowedMethods,
                request.windowStart(),
                request.windowEnd()
        );
        Asset saved = assetRepository.save(asset);

        auditService.record(actor, "ASSET_CREATED", "ASSET", saved.getId().toString(),
                "SUCCESS", "Registered " + saved.getAssetType() + " '" + saved.getName()
                        + "' in project " + projectId, ipAddress);
        return AssetResponse.from(saved);
    }

    @Transactional(readOnly = true)
    public List<AssetResponse> listByProject(UUID projectId, UserAccount actor) {
        Project project = findProjectOrThrow(projectId);
        ensureCanReadProject(project, actor);
        return assetRepository.findByProjectIdWithDetails(projectId).stream()
                .map(AssetResponse::from)
                .toList();
    }

    @Transactional(readOnly = true)
    public AssetResponse get(UUID assetId, UserAccount actor) {
        Asset asset = findAssetOrThrow(assetId);
        ensureCanReadProject(asset.getProject(), actor);
        return AssetResponse.from(asset);
    }

    @Transactional
    public AssetResponse update(UUID assetId, UpdateAssetRequest request, UserAccount actor, String ipAddress) {
        Asset asset = findAssetOrThrow(assetId);
        ensureCanModifyProject(asset.getProject(), actor);

        if (request.name() != null) {
            String trimmedName = request.name().trim();
            if (assetRepository.existsByProjectIdAndNameIgnoreCaseAndIdNot(
                    asset.getProject().getId(), trimmedName, assetId)) {
                throw new ApiException(HttpStatus.CONFLICT, "An asset with this name already exists in the project.");
            }
            asset.setName(trimmedName);
        }
        AssetType effectiveType = request.assetType() != null ? request.assetType() : asset.getAssetType();
        if (request.assetType() != null) {
            asset.setAssetType(request.assetType());
        }
        if (request.canonicalTarget() != null) {
            asset.setCanonicalTarget(normalizeTargetSyntax(effectiveType, request.canonicalTarget()));
        }
        if (Boolean.TRUE.equals(request.clearParent())) {
            asset.setParentAsset(null);
        } else if (request.parentAssetId() != null) {
            asset.setParentAsset(resolveParent(request.parentAssetId(), asset.getProject().getId(), assetId));
        }
        if (request.ownerContact() != null && !request.ownerContact().isBlank()) {
            asset.setOwnerContact(request.ownerContact().trim());
        }
        if (request.approvedScope() != null) {
            asset.setApprovedScope(normalizeOptional(request.approvedScope()));
        }
        if (request.exclusions() != null) {
            asset.setExclusions(normalizeOptional(request.exclusions()));
        }
        if (request.allowedTestMethods() != null) {
            asset.setAllowedTestMethods(normalizeMethods(effectiveType, request.allowedTestMethods()));
        }
        Instant newStart = request.windowStart() != null ? request.windowStart() : asset.getWindowStart();
        Instant newEnd = request.windowEnd() != null ? request.windowEnd() : asset.getWindowEnd();
        validateWindow(newStart, newEnd);
        asset.setWindowStart(newStart);
        asset.setWindowEnd(newEnd);

        Asset saved = assetRepository.save(asset);
        auditService.record(actor, "ASSET_UPDATED", "ASSET", saved.getId().toString(),
                "SUCCESS", "Updated asset '" + saved.getName() + "'", ipAddress);
        return AssetResponse.from(saved);
    }

    @Transactional
    public void delete(UUID assetId, UserAccount actor, String ipAddress) {
        Asset asset = findAssetOrThrow(assetId);
        ensureCanModifyProject(asset.getProject(), actor);
        String name = asset.getName();
        assetRepository.delete(asset);
        auditService.record(actor, "ASSET_DELETED", "ASSET", assetId.toString(),
                "SUCCESS", "Deleted asset '" + name + "'", ipAddress);
    }

    @Transactional
    public AuthorisationRecordResponse recordAuthorisation(UUID assetId, CreateAuthorisationRequest request,
                                                         UserAccount actor, String ipAddress) {
        Asset asset = findAssetOrThrow(assetId);
        ensureCanModifyProject(asset.getProject(), actor);

        if (request.status() != AuthorisationStatus.AUTHORISED && request.status() != AuthorisationStatus.REVOKED) {
            throw new ApiException(HttpStatus.BAD_REQUEST,
                    "Authorisation decision must be AUTHORISED or REVOKED.");
        }
        Instant validFrom = request.validFrom() != null ? request.validFrom() : Instant.now();
        if (request.validUntil() != null && !request.validUntil().isAfter(validFrom)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "validUntil must be after validFrom.");
        }

        AuthorisationRecord record = new AuthorisationRecord(
                UUID.randomUUID(),
                asset,
                request.status(),
                request.evidenceReference().trim(),
                request.approvedByName().trim(),
                actor,
                normalizeOptional(request.notes()),
                validFrom,
                request.validUntil()
        );
        AuthorisationRecord saved = authRecordRepository.save(record);

        AuthorisationStatus newStatus = request.status();
        if (newStatus == AuthorisationStatus.AUTHORISED
                && request.validUntil() != null
                && !request.validUntil().isAfter(Instant.now())) {
            newStatus = AuthorisationStatus.EXPIRED;
        }
        asset.setAuthorisationStatus(newStatus);
        assetRepository.save(asset);

        auditService.record(actor, "ASSET_AUTHORISATION_" + newStatus.name(), "ASSET", asset.getId().toString(),
                "SUCCESS", "Ref: " + saved.getEvidenceReference() + ", approvedBy: " + saved.getApprovedByName(),
                ipAddress);
        return AuthorisationRecordResponse.from(saved);
    }

    @Transactional(readOnly = true)
    public List<AuthorisationRecordResponse> listAuthorisationHistory(UUID assetId, UserAccount actor) {
        Asset asset = findAssetOrThrow(assetId);
        ensureCanReadProject(asset.getProject(), actor);
        return authRecordRepository.findByAssetIdOrderByCreatedAtDesc(assetId).stream()
                .map(AuthorisationRecordResponse::from)
                .toList();
    }

    @Transactional(readOnly = true)
    public SafetyCheckResponse evaluateSafetyGate(UUID assetId, String requestedMethod, UserAccount actor,
                                                  String ipAddress, boolean auditDenied) {
        Asset asset = findAssetOrThrow(assetId);
        ensureCanReadProject(asset.getProject(), actor);

        String method = normalizeOptional(requestedMethod);
        if (method == null) {
            method = asset.getAssetType().isNetworkTarget() ? "PASSIVE_WEB" : "SAST";
        } else {
            method = method.toUpperCase(Locale.ROOT);
        }

        List<String> reasons = new ArrayList<>();
        boolean allowed = true;
        Instant now = Instant.now();

        AuthorisationStatus effectiveStatus = asset.getAuthorisationStatus();
        if (effectiveStatus != AuthorisationStatus.AUTHORISED) {
            allowed = false;
            reasons.add("Asset authorisation status is " + effectiveStatus + "; must be AUTHORISED before scanning.");
        } else {
            List<AuthorisationRecord> history = authRecordRepository.findByAssetIdOrderByCreatedAtDesc(assetId);
            if (!history.isEmpty()) {
                AuthorisationRecord latest = history.get(0);
                if (latest.getValidFrom().isAfter(now)) {
                    allowed = false;
                    reasons.add("Authorisation record is not yet valid (validFrom: " + latest.getValidFrom() + ").");
                }
                if (latest.getValidUntil() != null && !latest.getValidUntil().isAfter(now)) {
                    allowed = false;
                    effectiveStatus = AuthorisationStatus.EXPIRED;
                    reasons.add("Authorisation record expired at " + latest.getValidUntil() + ".");
                }
            }
        }

        if (asset.getWindowStart() != null && now.isBefore(asset.getWindowStart())) {
            allowed = false;
            reasons.add("Current time is before the approved assessment window start (" + asset.getWindowStart() + ").");
        }
        if (asset.getWindowEnd() != null && now.isAfter(asset.getWindowEnd())) {
            allowed = false;
            reasons.add("Current time is past the approved assessment window end (" + asset.getWindowEnd() + ").");
        }

        Set<String> allowedSet = new LinkedHashSet<>(Arrays.stream(asset.getAllowedTestMethods().split(","))
                .map(String::trim)
                .map(s -> s.toUpperCase(Locale.ROOT))
                .filter(s -> !s.isEmpty())
                .toList());
        if (!allowedSet.contains(method)) {
            allowed = false;
            reasons.add("Requested test method '" + method + "' is not in allowed methods " + allowedSet + ".");
        }

        boolean allowlistMatched = false;
        String matchedEntry = null;
        List<String> resolvedAddresses = List.of();

        if (asset.getAssetType().isNetworkTarget()) {
            TargetValidationResult ssrfResult = ssrfGuardService.validateNetworkTarget(asset.getCanonicalTarget());
            allowlistMatched = ssrfResult.allowlistMatched();
            matchedEntry = ssrfResult.matchedAllowlistEntry();
            resolvedAddresses = ssrfResult.resolvedAddresses();
            if (!ssrfResult.allowed()) {
                allowed = false;
                reasons.addAll(ssrfResult.reasons());
            } else {
                reasons.addAll(ssrfResult.reasons());
            }
        } else {
            // Defense in depth: non-network assets still cannot point to local traversal paths.
            if (asset.getCanonicalTarget().contains("..")) {
                allowed = false;
                reasons.add("Repository or module target path must not contain '..' traversal segments.");
            } else if (allowed) {
                reasons.add("Source/config target passed scope and path hygiene checks.");
            }
        }

        if (!allowed && auditDenied) {
            auditService.record(actor, "SCAN_GATE_BLOCKED", "ASSET", asset.getId().toString(),
                    "DENIED", "Method=" + method + " Reasons=" + String.join("; ", reasons), ipAddress);
        }

        return new SafetyCheckResponse(
                asset.getId(),
                asset.getName(),
                asset.getAssetType(),
                method,
                allowed,
                effectiveStatus,
                allowlistMatched,
                matchedEntry,
                resolvedAddresses,
                reasons
        );
    }

    private Asset resolveParent(UUID parentAssetId, UUID projectId, UUID selfId) {
        if (parentAssetId == null) {
            return null;
        }
        if (selfId != null && parentAssetId.equals(selfId)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "An asset cannot be its own parent.");
        }
        Asset parent = assetRepository.findByIdWithDetails(parentAssetId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Parent asset not found."));
        if (!parent.getProject().getId().equals(projectId)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Parent asset must belong to the same project.");
        }
        // Prevent hierarchy cycles when updating an existing asset
        if (selfId != null) {
            Asset cursor = parent;
            int depth = 0;
            while (cursor != null && depth++ < 32) {
                if (cursor.getId().equals(selfId)) {
                    throw new ApiException(HttpStatus.BAD_REQUEST, "Parent assignment would create a hierarchy cycle.");
                }
                cursor = cursor.getParentAsset();
            }
        }
        return parent;
    }

    private String normalizeTargetSyntax(AssetType type, String rawTarget) {
        String trimmed = rawTarget == null ? "" : rawTarget.trim();
        if (trimmed.isEmpty()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Canonical target is required.");
        }
        if (type.isNetworkTarget()) {
            String lower = trimmed.toLowerCase(Locale.ROOT);
            if (!lower.startsWith("http://") && !lower.startsWith("https://")) {
                throw new ApiException(HttpStatus.BAD_REQUEST,
                        "Network targets (WEBSITE/API) must start with http:// or https://.");
            }
            if (trimmed.contains("@")) {
                throw new ApiException(HttpStatus.BAD_REQUEST,
                        "Target URLs must not contain embedded credentials.");
            }
        } else if (trimmed.contains("..") || trimmed.indexOf('\0') >= 0) {
            throw new ApiException(HttpStatus.BAD_REQUEST,
                    "Source/module targets must not contain path traversal ('..') or null bytes.");
        }
        return trimmed;
    }

    private String normalizeMethods(AssetType type, List<String> requested) {
        List<String> defaults = type.isNetworkTarget()
                ? List.of("PASSIVE_WEB", "OPENAPI_REVIEW")
                : List.of("SAST", "SECRETS", "SCA", "SBOM");
        List<String> source = (requested == null || requested.isEmpty()) ? defaults : requested;
        Set<String> normalized = new LinkedHashSet<>();
        for (String m : source) {
            if (m == null || m.isBlank()) continue;
            String upper = m.trim().toUpperCase(Locale.ROOT);
            if (!SUPPORTED_METHODS.contains(upper)) {
                throw new ApiException(HttpStatus.BAD_REQUEST,
                        "Unsupported test method '" + upper + "'. Allowed values: " + SUPPORTED_METHODS);
            }
            normalized.add(upper);
        }
        if (normalized.isEmpty()) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "At least one allowed test method is required.");
        }
        return String.join(",", normalized);
    }

    private void validateWindow(Instant start, Instant end) {
        if (start != null && end != null && !end.isAfter(start)) {
            throw new ApiException(HttpStatus.BAD_REQUEST, "Assessment windowEnd must be after windowStart.");
        }
    }

    private Project findProjectOrThrow(UUID projectId) {
        return projectRepository.findByIdWithOwner(projectId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Project not found."));
    }

    private Asset findAssetOrThrow(UUID assetId) {
        return assetRepository.findByIdWithDetails(assetId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Asset not found."));
    }

    private boolean canViewAll(UserAccount actor) {
        return actor.hasRole(RoleName.ADMIN) || actor.hasRole(RoleName.SECURITY_ANALYST);
    }

    private void ensureCanReadProject(Project project, UserAccount actor) {
        if (canViewAll(actor) || project.getOwner().getId().equals(actor.getId())) {
            return;
        }
        throw new ApiException(HttpStatus.FORBIDDEN, "You do not have access to this project.");
    }

    private void ensureCanModifyProject(Project project, UserAccount actor) {
        if (actor.hasRole(RoleName.ADMIN)) {
            return;
        }
        boolean canWriteRole = actor.hasRole(RoleName.SECURITY_ANALYST) || actor.hasRole(RoleName.DEVELOPER);
        if (canWriteRole && project.getOwner().getId().equals(actor.getId())) {
            return;
        }
        throw new ApiException(HttpStatus.FORBIDDEN, "Only the project owner or an admin can modify assets.");
    }

    private String normalizeOptional(String value) {
        if (value == null) return null;
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
