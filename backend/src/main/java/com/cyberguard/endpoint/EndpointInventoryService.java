package com.cyberguard.endpoint;

import com.cyberguard.asset.Asset;
import com.cyberguard.asset.AssetRepository;
import com.cyberguard.audit.AuditService;
import com.cyberguard.common.ApiException;
import com.cyberguard.common.PageResponse;
import com.cyberguard.scanner.SourceIntakeService;
import com.cyberguard.user.RoleName;
import com.cyberguard.user.UserAccount;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.multipart.MultipartFile;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.UUID;

@Service
public class EndpointInventoryService {

    private final EndpointEntryRepository endpointRepository;
    private final AssetRepository assetRepository;
    private final OpenApiImportParser openApiParser;
    private final SpringMvcRouteExtractor routeExtractor;
    private final SourceIntakeService intakeService;
    private final AuditService auditService;

    public EndpointInventoryService(EndpointEntryRepository endpointRepository,
                                    AssetRepository assetRepository,
                                    OpenApiImportParser openApiParser,
                                    SpringMvcRouteExtractor routeExtractor,
                                    SourceIntakeService intakeService,
                                    AuditService auditService) {
        this.endpointRepository = endpointRepository;
        this.assetRepository = assetRepository;
        this.openApiParser = openApiParser;
        this.routeExtractor = routeExtractor;
        this.intakeService = intakeService;
        this.auditService = auditService;
    }

    @Transactional
    public EndpointImportResult importOpenApi(UUID assetId, OpenApiImportRequest request,
                                              UserAccount actor, String ipAddress) {
        Asset asset = loadAssetForModify(assetId, actor);
        List<DiscoveredEndpoint> discovered = openApiParser.parse(request.content(), request.sourceLabel());
        EndpointImportResult result = upsertEndpoints(asset, EndpointSourceKind.OPENAPI_3, discovered,
                List.of("Parsed OpenAPI 3.x declarations. Verify runtime enforcement separately."));

        auditService.record(actor, "OPENAPI_IMPORTED", "ASSET", assetId.toString(),
                "SUCCESS", "Imported " + result.upsertedCount() + " endpoints from OpenAPI 3.x", ipAddress);
        return result;
    }

    @Transactional
    public EndpointImportResult discoverSpringMvcRoutes(UUID assetId, MultipartFile zipFile,
                                                        UserAccount actor, String ipAddress) {
        Asset asset = loadAssetForModify(assetId, actor);
        Path workspace = intakeService.extractUploadedZip(zipFile);
        try {
            SpringMvcRouteExtractor.ExtractionResult extracted = routeExtractor.extractFromWorkspace(workspace);
            EndpointImportResult result = upsertEndpoints(
                    asset, EndpointSourceKind.SPRING_MVC_SOURCE, extracted.endpoints(), extracted.notes());

            auditService.record(actor, "SPRING_MVC_ROUTES_DISCOVERED", "ASSET", assetId.toString(),
                    "SUCCESS", "Discovered " + result.upsertedCount() + " source-derived routes", ipAddress);
            return result;
        } catch (IOException ex) {
            throw new ApiException(HttpStatus.INTERNAL_SERVER_ERROR, "Failed to read archive for route discovery.");
        } finally {
            intakeService.deleteQuietly(workspace);
        }
    }

    @Transactional(readOnly = true)
    public PageResponse<EndpointResponse> list(UserAccount actor, UUID projectId, UUID assetId,
                                               EndpointSourceKind sourceKind, EndpointAuthStatus authStatus,
                                               String search, int page, int size) {
        int safePage = Math.max(page, 0);
        int safeSize = Math.min(Math.max(size, 1), 200);
        Pageable pageable = PageRequest.of(safePage, safeSize, Sort.by(Sort.Direction.ASC, "path"));
        boolean allVisible = actor.hasRole(RoleName.ADMIN) || actor.hasRole(RoleName.SECURITY_ANALYST);
        String trimmedSearch = (search == null || search.isBlank()) ? null : search.trim().toLowerCase(Locale.ROOT);

        Specification<EndpointEntry> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            if (!allVisible) {
                predicates.add(cb.equal(root.get("project").get("owner").get("id"), actor.getId()));
            }
            if (projectId != null) {
                predicates.add(cb.equal(root.get("project").get("id"), projectId));
            }
            if (assetId != null) {
                predicates.add(cb.equal(root.get("asset").get("id"), assetId));
            }
            if (sourceKind != null) {
                predicates.add(cb.equal(root.get("sourceKind"), sourceKind));
            }
            if (authStatus != null) {
                predicates.add(cb.equal(root.get("authStatus"), authStatus));
            }
            if (trimmedSearch != null) {
                String pattern = "%" + trimmedSearch + "%";
                predicates.add(cb.or(
                        cb.like(cb.lower(root.get("path")), pattern),
                        cb.like(cb.lower(cb.coalesce(root.get("controllerClass"), "")), pattern)
                ));
            }
            return cb.and(predicates.toArray(new Predicate[0]));
        };

        return PageResponse.from(endpointRepository.findAll(spec, pageable).map(EndpointResponse::from));
    }

    @Transactional(readOnly = true)
    public EndpointSummaryResponse summary(UserAccount actor) {
        boolean allVisible = actor.hasRole(RoleName.ADMIN) || actor.hasRole(RoleName.SECURITY_ANALYST);
        if (allVisible) {
            return new EndpointSummaryResponse(
                    endpointRepository.count(),
                    endpointRepository.countBySourceKind(EndpointSourceKind.OPENAPI_3),
                    endpointRepository.countBySourceKind(EndpointSourceKind.SPRING_MVC_SOURCE),
                    endpointRepository.countByAuthStatus(EndpointAuthStatus.MISSING),
                    endpointRepository.countByAuthStatus(EndpointAuthStatus.ANON_OR_PUBLIC),
                    endpointRepository.countBolaReview()
            );
        }
        UUID uid = actor.getId();
        return new EndpointSummaryResponse(
                endpointRepository.countOwned(uid),
                endpointRepository.countOwnedBySourceKind(uid, EndpointSourceKind.OPENAPI_3),
                endpointRepository.countOwnedBySourceKind(uid, EndpointSourceKind.SPRING_MVC_SOURCE),
                endpointRepository.countOwnedByAuthStatus(uid, EndpointAuthStatus.MISSING),
                endpointRepository.countOwnedByAuthStatus(uid, EndpointAuthStatus.ANON_OR_PUBLIC),
                endpointRepository.countOwnedBolaReview(uid)
        );
    }

    @Transactional
    public void clearAssetEndpoints(UUID assetId, UserAccount actor, String ipAddress) {
        loadAssetForModify(assetId, actor);
        endpointRepository.deleteByAssetId(assetId);
        auditService.record(actor, "ENDPOINTS_CLEARED", "ASSET", assetId.toString(),
                "SUCCESS", "Cleared endpoint inventory", ipAddress);
    }

    private EndpointImportResult upsertEndpoints(Asset asset, EndpointSourceKind kind,
                                                 List<DiscoveredEndpoint> discovered,
                                                 List<String> notes) {
        int anonOrMissing = 0;
        int bolaCount = 0;

        for (DiscoveredEndpoint de : discovered) {
            String flagsJoined = String.join(",", de.reviewFlags());
            if (de.authStatus() == EndpointAuthStatus.ANON_OR_PUBLIC
                    || de.authStatus() == EndpointAuthStatus.MISSING) {
                anonOrMissing++;
            }
            if (de.reviewFlags().contains("BOLA_MANUAL_REVIEW")) {
                bolaCount++;
            }

            Optional<EndpointEntry> existingOpt = endpointRepository.findByAssetIdAndSourceKindAndHttpMethodAndPath(
                    asset.getId(), kind, de.httpMethod(), de.path());
            if (existingOpt.isPresent()) {
                EndpointEntry existing = existingOpt.get();
                existing.setControllerClass(truncate(de.controllerClass(), 255));
                existing.setHandlerMethod(truncate(de.handlerMethod(), 255));
                existing.setResponseMode(de.responseMode());
                existing.setAuthStatus(de.authStatus());
                existing.setSecurityDetails(truncate(de.securityDetails(), 1000));
                existing.setReviewFlags(truncate(flagsJoined, 1000));
                existing.setFilePath(truncate(de.filePath(), 1000));
                existing.setLineNumber(de.lineNumber());
                endpointRepository.save(existing);
            } else {
                EndpointEntry entry = new EndpointEntry(
                        UUID.randomUUID(),
                        asset.getProject(),
                        asset,
                        kind,
                        de.httpMethod(),
                        truncate(de.path(), 1000),
                        truncate(de.controllerClass(), 255),
                        truncate(de.handlerMethod(), 255),
                        de.responseMode(),
                        de.authStatus(),
                        truncate(de.securityDetails(), 1000),
                        truncate(flagsJoined, 1000),
                        truncate(de.filePath(), 1000),
                        de.lineNumber()
                );
                endpointRepository.save(entry);
            }
        }

        return new EndpointImportResult(kind, discovered.size(), discovered.size(), anonOrMissing, bolaCount, notes);
    }

    private Asset loadAssetForModify(UUID assetId, UserAccount actor) {
        Asset asset = assetRepository.findByIdWithDetails(assetId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Asset not found."));
        if (actor.hasRole(RoleName.ADMIN) || actor.hasRole(RoleName.SECURITY_ANALYST)) {
            return asset;
        }
        if (actor.hasRole(RoleName.DEVELOPER) && asset.getProject().getOwner().getId().equals(actor.getId())) {
            return asset;
        }
        throw new ApiException(HttpStatus.FORBIDDEN, "You do not have permission to modify this asset's endpoint inventory.");
    }

    private String truncate(String val, int max) {
        if (val == null) return null;
        return val.length() <= max ? val : val.substring(0, max);
    }
}
