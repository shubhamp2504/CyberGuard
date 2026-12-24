package com.cyberguard.scan;

import com.cyberguard.asset.Asset;
import com.cyberguard.asset.AssetRepository;
import com.cyberguard.asset.AssetService;
import com.cyberguard.asset.SafetyCheckResponse;
import com.cyberguard.audit.AuditService;
import com.cyberguard.common.ApiException;
import com.cyberguard.common.PageResponse;
import com.cyberguard.finding.Finding;
import com.cyberguard.finding.FindingRepository;
import com.cyberguard.finding.FindingSeverity;
import com.cyberguard.scanner.GitSourceService;
import com.cyberguard.scanner.NormalizedFinding;
import com.cyberguard.scanner.ScannerExecutionResult;
import com.cyberguard.scanner.ScannerStatusResponse;
import com.cyberguard.scanner.SourceIntakeService;
import com.cyberguard.scanner.SourceScannerAdapter;
import com.cyberguard.user.RoleName;
import com.cyberguard.user.UserAccount;
import com.cyberguard.webscan.OwaspZapPassiveAdapter;
import com.cyberguard.webscan.PassiveWebScannerService;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.web.multipart.MultipartFile;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

@Service
public class ScanJobService {

    private static final Logger log = LoggerFactory.getLogger(ScanJobService.class);
    private static final String REDIS_QUEUE_KEY = "cyberguard:scan:queue";
    private static final Set<String> SOURCE_METHODS = Set.of("SAST", "SECRETS", "SCA", "SBOM");
    private static final List<ScanStatus> ACTIVE_STATUSES = List.of(ScanStatus.QUEUED, ScanStatus.RUNNING);

    private final ScanJobRepository scanJobRepository;
    private final ScanExecutionRepository executionRepository;
    private final FindingRepository findingRepository;
    private final AssetRepository assetRepository;
    private final AssetService assetService;
    private final SourceIntakeService intakeService;
    private final GitSourceService gitSourceService;
    private final List<SourceScannerAdapter> scannerAdapters;
    private final PassiveWebScannerService passiveWebScanner;
    private final OwaspZapPassiveAdapter zapAdapter;
    private final AuditService auditService;
    private final Optional<StringRedisTemplate> redisTemplate;
    private final ExecutorService workerPool = Executors.newFixedThreadPool(2);

    public ScanJobService(ScanJobRepository scanJobRepository,
                          ScanExecutionRepository executionRepository,
                          FindingRepository findingRepository,
                          AssetRepository assetRepository,
                          AssetService assetService,
                          SourceIntakeService intakeService,
                          GitSourceService gitSourceService,
                          List<SourceScannerAdapter> scannerAdapters,
                          PassiveWebScannerService passiveWebScanner,
                          OwaspZapPassiveAdapter zapAdapter,
                          AuditService auditService,
                          @Autowired(required = false) StringRedisTemplate redisTemplate) {
        this.scanJobRepository = scanJobRepository;
        this.executionRepository = executionRepository;
        this.findingRepository = findingRepository;
        this.assetRepository = assetRepository;
        this.assetService = assetService;
        this.intakeService = intakeService;
        this.gitSourceService = gitSourceService;
        this.scannerAdapters = scannerAdapters;
        this.passiveWebScanner = passiveWebScanner;
        this.zapAdapter = zapAdapter;
        this.auditService = auditService;
        this.redisTemplate = Optional.ofNullable(redisTemplate);
    }

    @PreDestroy
    void shutdown() {
        workerPool.shutdownNow();
    }

    public List<ScannerStatusResponse> scannerStatuses() {
        List<ScannerStatusResponse> statuses = new ArrayList<>();
        scannerAdapters.stream().map(SourceScannerAdapter::checkAvailability).forEach(statuses::add);
        statuses.add(passiveWebScanner.checkAvailability());
        statuses.add(zapAdapter.checkAvailability());
        return statuses;
    }

    @Transactional
    public ScanJobResponse launchPassiveWebScan(UUID assetId, UserAccount actor, String ipAddress) {
        Asset asset = loadAndAuthorizeAsset(assetId, actor);
        if (!asset.getAssetType().isNetworkTarget()) {
            throw new ApiException(HttpStatus.BAD_REQUEST,
                    "Passive web assessments apply only to WEBSITE or API assets.");
        }
        Set<String> methods = Set.of("PASSIVE_WEB");
        enforceSafetyGate(asset, methods, actor, ipAddress);
        ensureNoDuplicateActiveScan(assetId);

        ScanJob job = new ScanJob(
                UUID.randomUUID(),
                asset.getProject(),
                asset,
                actor,
                "PASSIVE_WEB",
                "PASSIVE_WEB",
                "NETWORK_URL",
                truncate(asset.getCanonicalTarget(), 500),
                null
        );
        ScanJob saved = scanJobRepository.save(job);
        auditService.record(actor, "PASSIVE_WEB_SCAN_QUEUED", "SCAN_JOB", saved.getId().toString(),
                "SUCCESS", "Target=" + asset.getCanonicalTarget(), ipAddress);

        UUID jobId = saved.getId();
        String targetUrl = asset.getCanonicalTarget();
        Runnable dispatch = () -> {
            notifyRedisQueue(jobId);
            workerPool.submit(() -> executePassiveWebJob(jobId, targetUrl));
        };
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    dispatch.run();
                }
            });
        } else {
            dispatch.run();
        }
        return ScanJobResponse.from(saved, List.of());
    }

    private void executePassiveWebJob(UUID jobId, String targetUrl) {
        try {
            ScanJob job = scanJobRepository.findByIdWithDetails(jobId).orElse(null);
            if (job == null) return;
            if (job.isCancelRequested()) {
                job.setStatus(ScanStatus.CANCELLED);
                job.setFinishedAt(Instant.now());
                scanJobRepository.save(job);
                return;
            }
            job.setStatus(ScanStatus.RUNNING);
            job.setStartedAt(Instant.now());
            scanJobRepository.save(job);

            List<NormalizedFinding> allFindings = new ArrayList<>();
            int completed = 0, skipped = 0, failed = 0;
            boolean cancelled = false;

            List<ScannerExecutionResult> results = List.of(
                    passiveWebScanner.assess(targetUrl, () -> isCancelRequested(jobId)),
                    zapAdapter.assess(targetUrl, () -> isCancelRequested(jobId))
            );
            for (ScannerExecutionResult r : results) {
                executionRepository.save(new ScanExecution(
                        UUID.randomUUID(), job, r.toolName(), r.toolVersion(),
                        r.status(), r.findings().size(), truncate(r.message(), 1950),
                        r.durationMs(), Instant.now()
                ));
                switch (r.status()) {
                    case COMPLETED -> {
                        completed++;
                        allFindings.addAll(r.findings());
                    }
                    case SKIPPED -> skipped++;
                    case FAILED -> failed++;
                    case CANCELLED -> cancelled = true;
                }
            }
            persistFindingsAndUpdateCounts(job, allFindings, completed, skipped, failed, cancelled);
        } catch (Exception ex) {
            log.error("Passive web scan job {} failed", jobId, ex);
            scanJobRepository.findById(jobId).ifPresent(j -> {
                j.setStatus(ScanStatus.FAILED);
                j.setErrorMessage(truncate(ex.getMessage(), 1950));
                j.setFinishedAt(Instant.now());
                scanJobRepository.save(j);
            });
        }
    }

    public List<String> listGitBranches(String repoUrl) {
        return gitSourceService.listBranches(repoUrl);
    }

    @Transactional
    public ScanJobResponse launchGitScan(UUID assetId, GitScanRequest request,
                                         UserAccount actor, String ipAddress) {
        if (request.idempotencyKey() != null && !request.idempotencyKey().isBlank()) {
            Optional<ScanJob> existing = scanJobRepository.findByIdempotencyKey(request.idempotencyKey().trim());
            if (existing.isPresent()) {
                return toResponse(existing.get());
            }
        }
        Asset asset = loadAndAuthorizeAsset(assetId, actor);
        Set<String> methods = resolveSourceMethods(asset, request.methods());
        enforceSafetyGate(asset, methods, actor, ipAddress);
        ensureNoDuplicateActiveScan(assetId);

        String cleanUrl = gitSourceService.validateRepoUrl(request.repoUrl()).toString();
        String cleanBranch = gitSourceService.validateBranch(request.branch());
        boolean keepHistory = Boolean.TRUE.equals(request.scanGitHistory());
        Path tempWorkspace = gitSourceService.cloneBranch(cleanUrl, cleanBranch, keepHistory);
        String label = cleanUrl + "@" + cleanBranch + (keepHistory ? " (history)" : "");
        return enqueueScan(asset, actor, methods, "GIT_BRANCH", label, request.idempotencyKey(),
                tempWorkspace, true, ipAddress);
    }

    @Transactional
    public ScanJobResponse launchZipScan(UUID assetId, MultipartFile file, List<String> requestedMethods,
                                         String idempotencyKey, UserAccount actor, String ipAddress) {
        if (idempotencyKey != null && !idempotencyKey.isBlank()) {
            Optional<ScanJob> existing = scanJobRepository.findByIdempotencyKey(idempotencyKey.trim());
            if (existing.isPresent()) {
                return toResponse(existing.get());
            }
        }
        Asset asset = loadAndAuthorizeAsset(assetId, actor);
        Set<String> methods = resolveSourceMethods(asset, requestedMethods);
        enforceSafetyGate(asset, methods, actor, ipAddress);
        ensureNoDuplicateActiveScan(assetId);

        Path tempWorkspace = intakeService.extractUploadedZip(file);
        String label = file.getOriginalFilename() != null ? file.getOriginalFilename() : "upload.zip";

        return enqueueScan(asset, actor, methods, "ZIP_UPLOAD", label, idempotencyKey, tempWorkspace, true, ipAddress);
    }

    @Transactional
    public ScanJobResponse launchLocalScan(CreateScanRequest request, UserAccount actor, String ipAddress) {
        if (request.idempotencyKey() != null && !request.idempotencyKey().isBlank()) {
            Optional<ScanJob> existing = scanJobRepository.findByIdempotencyKey(request.idempotencyKey().trim());
            if (existing.isPresent()) {
                return toResponse(existing.get());
            }
        }
        Asset asset = loadAndAuthorizeAsset(request.assetId(), actor);
        Set<String> methods = resolveSourceMethods(asset, request.requestedMethods());
        enforceSafetyGate(asset, methods, actor, ipAddress);
        ensureNoDuplicateActiveScan(asset.getId());

        Path validatedPath = intakeService.validateLocalSourcePath(request.localSourcePath());
        return enqueueScan(asset, actor, methods, "LOCAL_ALLOWED_ROOT", validatedPath.toString(),
                request.idempotencyKey(), validatedPath, false, ipAddress);
    }

    @Transactional(readOnly = true)
    public PageResponse<ScanJobResponse> list(UserAccount actor, int page, int size) {
        int safePage = Math.max(page, 0);
        int safeSize = Math.min(Math.max(size, 1), 100);
        boolean allVisible = actor.hasRole(RoleName.ADMIN) || actor.hasRole(RoleName.SECURITY_ANALYST);
        var pageable = PageRequest.of(safePage, safeSize);
        var pageData = allVisible
                ? scanJobRepository.findAllWithDetails(pageable)
                : scanJobRepository.findOwnedWithDetails(actor.getId(), pageable);
        return PageResponse.from(pageData.map(job -> {
            if (ACTIVE_STATUSES.contains(job.getStatus())) {
                List<ScanExecutionResponse> execs = executionRepository
                        .findByScanJobIdOrderByCreatedAtAsc(job.getId())
                        .stream()
                        .map(ScanExecutionResponse::from)
                        .toList();
                return ScanJobResponse.from(job, execs);
            }
            return ScanJobResponse.from(job, List.of());
        }));
    }

    @Transactional(readOnly = true)
    public ScanJobResponse get(UUID scanId, UserAccount actor) {
        ScanJob job = scanJobRepository.findByIdWithDetails(scanId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Scan job not found."));
        ensureCanRead(job, actor);
        return toResponse(job);
    }

    @Transactional
    public ScanJobResponse cancel(UUID scanId, UserAccount actor, String ipAddress) {
        ScanJob job = scanJobRepository.findByIdWithDetails(scanId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Scan job not found."));
        ensureCanModify(job, actor);
        if (job.getStatus().isTerminal()) {
            throw new ApiException(HttpStatus.CONFLICT, "Scan job is already " + job.getStatus() + ".");
        }
        job.setCancelRequested(true);
        if (job.getStatus() == ScanStatus.QUEUED) {
            job.setStatus(ScanStatus.CANCELLED);
            job.setFinishedAt(Instant.now());
            job.setSummary("Cancelled before execution started.");
        }
        ScanJob saved = scanJobRepository.save(job);
        auditService.record(actor, "SCAN_CANCELLED", "SCAN_JOB", saved.getId().toString(),
                "SUCCESS", "Cancel requested for scan on asset " + saved.getAsset().getName(), ipAddress);
        return toResponse(saved);
    }

    private ScanJobResponse enqueueScan(Asset asset, UserAccount actor, Set<String> methods,
                                        String sourceKind, String sourceLabel, String idempotencyKey,
                                        Path workspace, boolean deleteWorkspaceAfter, String ipAddress) {
        String cleanKey = (idempotencyKey == null || idempotencyKey.isBlank()) ? null : idempotencyKey.trim();
        ScanJob job = new ScanJob(
                UUID.randomUUID(),
                asset.getProject(),
                asset,
                actor,
                "SOURCE_BASELINE",
                String.join(",", methods),
                sourceKind,
                truncate(sourceLabel, 500),
                cleanKey
        );
        ScanJob saved = scanJobRepository.save(job);

        auditService.record(actor, "SCAN_QUEUED", "SCAN_JOB", saved.getId().toString(),
                "SUCCESS", "Asset=" + asset.getName() + " Methods=" + saved.getRequestedMethods()
                        + " Source=" + sourceKind, ipAddress);

        UUID jobId = saved.getId();
        Runnable dispatch = () -> {
            notifyRedisQueue(jobId);
            workerPool.submit(() -> executeScanJob(jobId, workspace, deleteWorkspaceAfter, methods));
        };

        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(new TransactionSynchronization() {
                @Override
                public void afterCommit() {
                    dispatch.run();
                }
            });
        } else {
            dispatch.run();
        }

        return ScanJobResponse.from(saved, List.of());
    }

    private void notifyRedisQueue(UUID jobId) {
        redisTemplate.ifPresent(rt -> {
            try {
                rt.opsForList().leftPush(REDIS_QUEUE_KEY, jobId.toString());
            } catch (Exception ex) {
                log.warn("Unable to push scan job {} to Redis queue (proceeding via local worker pool): {}",
                        jobId, ex.getMessage());
            }
        });
    }

    private void executeScanJob(UUID jobId, Path workspace, boolean deleteWorkspaceAfter, Set<String> methods) {
        try {
            ScanJob job = scanJobRepository.findByIdWithDetails(jobId).orElse(null);
            if (job == null) return;
            if (job.isCancelRequested()) {
                job.setStatus(ScanStatus.CANCELLED);
                job.setFinishedAt(Instant.now());
                job.setSummary("Cancelled prior to start.");
                scanJobRepository.save(job);
                return;
            }

            job.setStatus(ScanStatus.RUNNING);
            job.setStartedAt(Instant.now());
            scanJobRepository.save(job);

            List<NormalizedFinding> allFindings = new ArrayList<>();
            int completedTools = 0;
            int skippedTools = 0;
            int failedTools = 0;
            boolean cancelled = false;

            for (SourceScannerAdapter adapter : scannerAdapters) {
                boolean matchesMethod = adapter.supportedMethods().stream().anyMatch(methods::contains);
                if (!matchesMethod) {
                    continue;
                }
                if (isCancelRequested(jobId)) {
                    cancelled = true;
                    break;
                }

                ScannerExecutionResult result = adapter.scan(workspace, () -> isCancelRequested(jobId));
                if ("GITLEAKS".equals(result.toolName())) {
                    gitSourceService.stripGitMetadata(workspace);
                }
                ScanExecution exec = new ScanExecution(
                        UUID.randomUUID(),
                        job,
                        result.toolName(),
                        result.toolVersion(),
                        result.status(),
                        result.findings().size(),
                        truncate(result.message(), 1950),
                        result.durationMs(),
                        Instant.now()
                );
                executionRepository.save(exec);

                switch (result.status()) {
                    case COMPLETED -> {
                        completedTools++;
                        allFindings.addAll(result.findings());
                    }
                    case SKIPPED -> skippedTools++;
                    case FAILED -> failedTools++;
                    case CANCELLED -> cancelled = true;
                }
            }

            persistFindingsAndUpdateCounts(job, allFindings, completedTools, skippedTools, failedTools, cancelled);
        } catch (Exception ex) {
            log.error("Scan job {} failed unexpectedly", jobId, ex);
            scanJobRepository.findById(jobId).ifPresent(j -> {
                j.setStatus(ScanStatus.FAILED);
                j.setErrorMessage(truncate(ex.getMessage(), 1950));
                j.setFinishedAt(Instant.now());
                scanJobRepository.save(j);
            });
        } finally {
            if (deleteWorkspaceAfter) {
                intakeService.deleteQuietly(workspace);
            }
        }
    }

    protected void persistFindingsAndUpdateCounts(ScanJob job, List<NormalizedFinding> normalizedFindings,
                                                  int completedTools, int skippedTools,
                                                  int failedTools, boolean cancelled) {
        Instant now = Instant.now();
        int critical = 0, high = 0, medium = 0, low = 0, info = 0;

        for (NormalizedFinding nf : normalizedFindings) {
            String fp = fingerprint(job.getAsset().getId(), nf);
            Optional<Finding> existingOpt = findingRepository.findByAssetIdAndFingerprint(job.getAsset().getId(), fp);
            if (existingOpt.isPresent()) {
                Finding existing = existingOpt.get();
                existing.setScanJob(job);
                existing.setLastSeenAt(now);
                existing.setRedactedEvidence(truncate(nf.redactedEvidence(), 1950));
                findingRepository.save(existing);
            } else {
                Finding finding = new Finding(
                        UUID.randomUUID(),
                        job.getProject(),
                        job.getAsset(),
                        job,
                        nf.toolName(),
                        truncate(nf.ruleId(), 255),
                        fp,
                        truncate(nf.title(), 300),
                        truncate(nf.description(), 1950),
                        truncate(nf.category(), 64),
                        nf.severity(),
                        nf.confidence(),
                        truncate(nf.filePath(), 1000),
                        nf.lineNumber(),
                        truncate(nf.redactedEvidence(), 1950),
                        truncate(nf.impact(), 1950),
                        truncate(nf.remediation(), 1950),
                        truncate(nf.referenceUrl(), 1000),
                        now
                );
                findingRepository.save(finding);
            }

            FindingSeverity sev = nf.severity();
            switch (sev) {
                case CRITICAL -> critical++;
                case HIGH -> high++;
                case MEDIUM -> medium++;
                case LOW -> low++;
                case INFORMATIONAL -> info++;
            }
        }

        job.setTotalFindings(normalizedFindings.size());
        job.setCriticalCount(critical);
        job.setHighCount(high);
        job.setMediumCount(medium);
        job.setLowCount(low);
        job.setInfoCount(info);
        job.setFinishedAt(now);

        if (cancelled) {
            job.setStatus(ScanStatus.CANCELLED);
        } else if (completedTools == 0 && failedTools > 0) {
            job.setStatus(ScanStatus.FAILED);
        } else if (skippedTools > 0 || failedTools > 0) {
            job.setStatus(ScanStatus.PARTIAL);
        } else {
            job.setStatus(ScanStatus.COMPLETED);
        }
        job.setSummary(String.format(
                "Tools completed=%d, skipped=%d, failed=%d. Findings: %d (C=%d, H=%d, M=%d, L=%d, I=%d).",
                completedTools, skippedTools, failedTools,
                normalizedFindings.size(), critical, high, medium, low, info
        ));
        scanJobRepository.save(job);
    }

    private boolean isCancelRequested(UUID jobId) {
        return scanJobRepository.findById(jobId).map(ScanJob::isCancelRequested).orElse(true);
    }

    private void enforceSafetyGate(Asset asset, Set<String> methods, UserAccount actor, String ipAddress) {
        for (String method : methods) {
            SafetyCheckResponse gate = assetService.evaluateSafetyGate(asset.getId(), method, actor, ipAddress, true);
            if (!gate.allowed()) {
                throw new ApiException(HttpStatus.FORBIDDEN,
                        "Scan blocked by safety gate (" + method + "): " + String.join(" ", gate.reasons()));
            }
        }
    }

    private void ensureNoDuplicateActiveScan(UUID assetId) {
        if (scanJobRepository.existsByAssetIdAndStatusIn(assetId, ACTIVE_STATUSES)) {
            throw new ApiException(HttpStatus.CONFLICT,
                    "A scan is already queued or running for this asset. Wait for completion or cancel it first.");
        }
    }

    private Set<String> resolveSourceMethods(Asset asset, List<String> requested) {
        List<String> source = (requested == null || requested.isEmpty())
                ? List.of(asset.getAllowedTestMethods().split(","))
                : requested;
        Set<String> result = new LinkedHashSet<>();
        for (String raw : source) {
            if (raw == null || raw.isBlank()) continue;
            String m = raw.trim().toUpperCase(Locale.ROOT);
            if (SOURCE_METHODS.contains(m)) {
                result.add(m);
            }
        }
        if (result.isEmpty()) {
            throw new ApiException(HttpStatus.BAD_REQUEST,
                    "No source-code scan methods selected/allowed for this asset. Allowed source methods: " + SOURCE_METHODS);
        }
        return result;
    }

    private Asset loadAndAuthorizeAsset(UUID assetId, UserAccount actor) {
        Asset asset = assetRepository.findByIdWithDetails(assetId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Asset not found."));
        if (!actor.hasRole(RoleName.ADMIN) && !actor.hasRole(RoleName.SECURITY_ANALYST)) {
            if (!actor.hasRole(RoleName.DEVELOPER) || !asset.getProject().getOwner().getId().equals(actor.getId())) {
                throw new ApiException(HttpStatus.FORBIDDEN, "You do not have permission to scan this asset.");
            }
        }
        return asset;
    }

    private void ensureCanRead(ScanJob job, UserAccount actor) {
        if (actor.hasRole(RoleName.ADMIN) || actor.hasRole(RoleName.SECURITY_ANALYST)
                || job.getProject().getOwner().getId().equals(actor.getId())) {
            return;
        }
        throw new ApiException(HttpStatus.FORBIDDEN, "You do not have access to this scan job.");
    }

    private void ensureCanModify(ScanJob job, UserAccount actor) {
        if (actor.hasRole(RoleName.ADMIN) || actor.hasRole(RoleName.SECURITY_ANALYST)) {
            return;
        }
        if (actor.hasRole(RoleName.DEVELOPER) && job.getProject().getOwner().getId().equals(actor.getId())) {
            return;
        }
        throw new ApiException(HttpStatus.FORBIDDEN, "You do not have permission to modify this scan job.");
    }

    private ScanJobResponse toResponse(ScanJob job) {
        List<ScanExecutionResponse> executions = executionRepository.findByScanJobIdOrderByCreatedAtAsc(job.getId())
                .stream()
                .map(ScanExecutionResponse::from)
                .toList();
        return ScanJobResponse.from(job, executions);
    }

    private String fingerprint(UUID assetId, NormalizedFinding nf) {
        String raw = assetId + "|" + nf.toolName() + "|" + nf.ruleId()
                + "|" + (nf.filePath() == null ? "" : nf.filePath())
                + "|" + (nf.lineNumber() == null ? "" : nf.lineNumber());
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(md.digest(raw.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception ex) {
            return Integer.toHexString(raw.hashCode());
        }
    }

    private String truncate(String s, int max) {
        if (s == null) return null;
        return s.length() <= max ? s : s.substring(0, max);
    }
}
