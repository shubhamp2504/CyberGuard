package com.cyberguard.dashboard;

import com.cyberguard.asset.AssetRepository;
import com.cyberguard.asset.AuthorisationStatus;
import com.cyberguard.auth.AuthService;
import com.cyberguard.endpoint.EndpointAuthStatus;
import com.cyberguard.endpoint.EndpointEntryRepository;
import com.cyberguard.finding.Finding;
import com.cyberguard.finding.FindingGuidanceCatalog;
import com.cyberguard.finding.FindingRepository;
import com.cyberguard.finding.FindingSeverity;
import com.cyberguard.finding.FindingStatus;
import com.cyberguard.project.ProjectRepository;
import com.cyberguard.remediation.RemediationTaskRepository;
import com.cyberguard.scan.ScanJob;
import com.cyberguard.scan.ScanJobRepository;
import com.cyberguard.scan.ScanStatus;
import com.cyberguard.user.RoleName;
import com.cyberguard.user.UserAccount;
import org.springframework.data.domain.PageRequest;
import org.springframework.security.core.Authentication;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/dashboard")
public class DashboardController {

    private static final List<FindingStatus> OPEN_STATUSES = List.of(
            FindingStatus.OPEN, FindingStatus.IN_PROGRESS, FindingStatus.REOPENED
    );
    private static final List<ScanStatus> DONE_SCAN_STATUSES = List.of(
            ScanStatus.COMPLETED, ScanStatus.PARTIAL
    );

    private final ProjectRepository projectRepository;
    private final AssetRepository assetRepository;
    private final ScanJobRepository scanJobRepository;
    private final FindingRepository findingRepository;
    private final EndpointEntryRepository endpointEntryRepository;
    private final RemediationTaskRepository remediationTaskRepository;
    private final AuthService authService;

    public DashboardController(ProjectRepository projectRepository,
                               AssetRepository assetRepository,
                               ScanJobRepository scanJobRepository,
                               FindingRepository findingRepository,
                               EndpointEntryRepository endpointEntryRepository,
                               RemediationTaskRepository remediationTaskRepository,
                               AuthService authService) {
        this.projectRepository = projectRepository;
        this.assetRepository = assetRepository;
        this.scanJobRepository = scanJobRepository;
        this.findingRepository = findingRepository;
        this.endpointEntryRepository = endpointEntryRepository;
        this.remediationTaskRepository = remediationTaskRepository;
        this.authService = authService;
    }

    @GetMapping("/summary")
    @Transactional(readOnly = true)
    public DashboardSummaryResponse summary(Authentication authentication) {
        UserAccount actor = authService.getCurrentUser(authentication);
        boolean allVisible = actor.hasRole(RoleName.ADMIN) || actor.hasRole(RoleName.SECURITY_ANALYST);
        UUID ownerId = actor.getId();

        long projectCount = allVisible
                ? projectRepository.count()
                : projectRepository.countByOwnerId(ownerId);
        long totalAssets = allVisible
                ? assetRepository.count()
                : assetRepository.countByProjectOwnerId(ownerId);
        long authorisedAssets = allVisible
                ? assetRepository.countByAuthorisationStatus(AuthorisationStatus.AUTHORISED)
                : assetRepository.countByProjectOwnerIdAndAuthorisationStatus(ownerId, AuthorisationStatus.AUTHORISED);
        long completedScans = allVisible
                ? scanJobRepository.countByStatusIn(DONE_SCAN_STATUSES)
                : scanJobRepository.countOwnedByStatusIn(ownerId, DONE_SCAN_STATUSES);

        long totalFindings = allVisible
                ? findingRepository.count()
                : findingRepository.countOwned(ownerId);
        long openFindings = allVisible
                ? findingRepository.countByStatusIn(OPEN_STATUSES)
                : findingRepository.countOwnedByStatusIn(ownerId, OPEN_STATUSES);

        Map<FindingStatus, Long> statusMap = new EnumMap<>(FindingStatus.class);
        for (FindingStatus s : FindingStatus.values()) {
            statusMap.put(s, 0L);
        }
        List<Object[]> statusRows = allVisible
                ? findingRepository.countGroupedByStatus()
                : findingRepository.countOwnedGroupedByStatus(ownerId);
        for (Object[] row : statusRows) {
            statusMap.put((FindingStatus) row[0], (Long) row[1]);
        }
        long fixedFindings = statusMap.getOrDefault(FindingStatus.FIXED, 0L);
        long dismissedFindings = statusMap.getOrDefault(FindingStatus.FALSE_POSITIVE, 0L)
                + statusMap.getOrDefault(FindingStatus.ACCEPTED_RISK, 0L);

        Map<FindingSeverity, Long> severityMap = new EnumMap<>(FindingSeverity.class);
        for (FindingSeverity sev : FindingSeverity.values()) {
            severityMap.put(sev, 0L);
        }
        List<Object[]> severityRows = allVisible
                ? findingRepository.countOpenGroupedBySeverity(OPEN_STATUSES)
                : findingRepository.countOwnedOpenGroupedBySeverity(ownerId, OPEN_STATUSES);
        for (Object[] row : severityRows) {
            severityMap.put((FindingSeverity) row[0], (Long) row[1]);
        }

        List<DashboardSummaryResponse.SeverityMetric> findingsBySeverity = List.of(
                FindingSeverity.CRITICAL,
                FindingSeverity.HIGH,
                FindingSeverity.MEDIUM,
                FindingSeverity.LOW,
                FindingSeverity.INFORMATIONAL
        ).stream()
                .map(sev -> new DashboardSummaryResponse.SeverityMetric(sev.name(), severityMap.getOrDefault(sev, 0L)))
                .toList();

        List<DashboardSummaryResponse.StatusMetric> findingsByStatus = List.of(
                FindingStatus.OPEN,
                FindingStatus.IN_PROGRESS,
                FindingStatus.REOPENED,
                FindingStatus.FIXED,
                FindingStatus.FALSE_POSITIVE,
                FindingStatus.ACCEPTED_RISK
        ).stream()
                .map(st -> new DashboardSummaryResponse.StatusMetric(st.name(), statusMap.getOrDefault(st, 0L)))
                .toList();

        List<Object[]> categoryRows = allVisible
                ? findingRepository.countOpenGroupedByCategory(OPEN_STATUSES)
                : findingRepository.countOwnedOpenGroupedByCategory(ownerId, OPEN_STATUSES);
        List<DashboardSummaryResponse.CategoryMetric> findingsByCategory = categoryRows.stream()
                .limit(6)
                .map(row -> new DashboardSummaryResponse.CategoryMetric((String) row[0], (Long) row[1]))
                .toList();

        long totalEndpoints = allVisible
                ? endpointEntryRepository.count()
                : endpointEntryRepository.countOwned(ownerId);
        long declaredEndpoints = allVisible
                ? endpointEntryRepository.countByAuthStatus(EndpointAuthStatus.DECLARED)
                : endpointEntryRepository.countOwnedByAuthStatus(ownerId, EndpointAuthStatus.DECLARED);
        long anonEndpoints = allVisible
                ? endpointEntryRepository.countByAuthStatus(EndpointAuthStatus.ANON_OR_PUBLIC)
                : endpointEntryRepository.countOwnedByAuthStatus(ownerId, EndpointAuthStatus.ANON_OR_PUBLIC);
        long missingEndpoints = allVisible
                ? endpointEntryRepository.countByAuthStatus(EndpointAuthStatus.MISSING)
                : endpointEntryRepository.countOwnedByAuthStatus(ownerId, EndpointAuthStatus.MISSING);
        long bolaEndpoints = allVisible
                ? endpointEntryRepository.countBolaReview()
                : endpointEntryRepository.countOwnedBolaReview(ownerId);
        long hdivEndpoints = allVisible
                ? endpointEntryRepository.countHdivExemption()
                : endpointEntryRepository.countOwnedHdivExemption(ownerId);
        long accessReviewEndpoints = allVisible
                ? endpointEntryRepository.countAccessReview()
                : endpointEntryRepository.countOwnedAccessReview(ownerId);

        List<Finding> priorityRows = allVisible
                ? findingRepository.findTopOpenPriority(OPEN_STATUSES, PageRequest.of(0, 6))
                : findingRepository.findOwnedTopOpenPriority(ownerId, OPEN_STATUSES, PageRequest.of(0, 6));
        List<DashboardSummaryResponse.PriorityFindingItem> priorityFindings = priorityRows.stream()
                .map(f -> new DashboardSummaryResponse.PriorityFindingItem(
                        f.getId(),
                        f.getTitle(),
                        f.getRuleId(),
                        f.getCategory(),
                        f.getSeverity().name(),
                        f.getStatus().name(),
                        f.getProject().getName(),
                        f.getAsset().getName(),
                        f.getFilePath(),
                        f.getLineNumber(),
                        f.getLastSeenAt()
                ))
                .toList();

        List<ScanJob> recentScanJobs = (allVisible
                ? scanJobRepository.findAllWithDetails(PageRequest.of(0, 5))
                : scanJobRepository.findOwnedWithDetails(ownerId, PageRequest.of(0, 5)))
                .getContent();
        List<DashboardSummaryResponse.RecentScanItem> recentScans = recentScanJobs.stream()
                .map(s -> new DashboardSummaryResponse.RecentScanItem(
                        s.getId(),
                        s.getProject().getName(),
                        s.getAsset().getName(),
                        s.getScanProfile(),
                        s.getStatus().name(),
                        s.getTotalFindings(),
                        s.getCriticalCount(),
                        s.getHighCount(),
                        s.getCreatedAt(),
                        s.getFinishedAt()
                ))
                .toList();

        List<Object[]> ruleRows = allVisible
                ? findingRepository.countOpenGroupedByRuleId(OPEN_STATUSES)
                : findingRepository.countOwnedOpenGroupedByRuleId(ownerId, OPEN_STATUSES);
        Map<String, Long> ruleCounts = new HashMap<>();
        for (Object[] row : ruleRows) {
            ruleCounts.put((String) row[0], (Long) row[1]);
        }

        List<DashboardSummaryResponse.AttackVectorItem> attackVectors = buildAttackVectors(
                ruleCounts, missingEndpoints, accessReviewEndpoints, hdivEndpoints);

        Instant now = Instant.now();
        LocalDate todayUtc = LocalDate.ofInstant(now, ZoneOffset.UTC);

        // Overdue SLA findings (age exceeds severity SLA target OR linked remediation task dueDate < today)
        Map<UUID, LocalDate> dueDatesByFinding = new HashMap<>();
        for (Object[] row : remediationTaskRepository.findDueDatesForStatuses(OPEN_STATUSES)) {
            dueDatesByFinding.put((UUID) row[0], (LocalDate) row[1]);
        }
        List<Object[]> openSlaRows = allVisible
                ? findingRepository.findOpenSlaSnapshot(OPEN_STATUSES)
                : findingRepository.findOwnedOpenSlaSnapshot(ownerId, OPEN_STATUSES);
        long overdueSlaFindings = 0;
        for (Object[] row : openSlaRows) {
            UUID fid = (UUID) row[0];
            FindingSeverity sev = (FindingSeverity) row[1];
            Instant firstSeen = (Instant) row[2];
            int slaDays = FindingGuidanceCatalog.slaDaysFor(sev);
            boolean slaAgeExceeded = slaDays > 0 && firstSeen != null
                    && Duration.between(firstSeen, now).compareTo(Duration.ofDays(slaDays)) > 0;
            LocalDate dueDate = dueDatesByFinding.get(fid);
            boolean taskOverdue = dueDate != null && dueDate.isBefore(todayUtc);
            if (slaAgeExceeded || taskOverdue) {
                overdueSlaFindings++;
            }
        }

        // Mean Time To Remediate (days) across FIXED findings; null when 0 fixed (never fabricate)
        List<Object[]> fixedTimings = allVisible
                ? findingRepository.findTimingSnapshotByStatus(FindingStatus.FIXED)
                : findingRepository.findOwnedTimingSnapshotByStatus(ownerId, FindingStatus.FIXED);
        Double avgMttrDays = null;
        if (!fixedTimings.isEmpty()) {
            double totalDays = 0.0;
            int counted = 0;
            for (Object[] row : fixedTimings) {
                Instant firstSeen = (Instant) row[0];
                Instant updatedAt = (Instant) row[1];
                if (firstSeen != null && updatedAt != null) {
                    long seconds = Math.max(0L, Duration.between(firstSeen, updatedAt).toSeconds());
                    totalDays += seconds / 86400.0;
                    counted++;
                }
            }
            if (counted > 0) {
                avgMttrDays = Math.round((totalDays / counted) * 10.0) / 10.0;
            }
        }

        // 30-day daily UTC trend: detected (firstSeenAt) vs fixed (updatedAt on FIXED findings)
        LocalDate startDayUtc = todayUtc.minusDays(29);
        Instant sinceInstant = startDayUtc.atStartOfDay(ZoneOffset.UTC).toInstant();
        Map<LocalDate, Long> detectedByDay = new HashMap<>();
        List<Instant> detectedInstants = allVisible
                ? findingRepository.findFirstSeenSince(sinceInstant)
                : findingRepository.findOwnedFirstSeenSince(ownerId, sinceInstant);
        for (Instant ts : detectedInstants) {
            if (ts != null) {
                LocalDate day = LocalDate.ofInstant(ts, ZoneOffset.UTC);
                detectedByDay.merge(day, 1L, Long::sum);
            }
        }
        Map<LocalDate, Long> fixedByDay = new HashMap<>();
        List<Instant> fixedInstants = allVisible
                ? findingRepository.findUpdatedSinceByStatus(FindingStatus.FIXED, sinceInstant)
                : findingRepository.findOwnedUpdatedSinceByStatus(ownerId, FindingStatus.FIXED, sinceInstant);
        for (Instant ts : fixedInstants) {
            if (ts != null) {
                LocalDate day = LocalDate.ofInstant(ts, ZoneOffset.UTC);
                fixedByDay.merge(day, 1L, Long::sum);
            }
        }
        List<DashboardSummaryResponse.TrendPoint> trend30Days = new ArrayList<>(30);
        for (int i = 0; i < 30; i++) {
            LocalDate day = startDayUtc.plusDays(i);
            trend30Days.add(new DashboardSummaryResponse.TrendPoint(
                    day.toString(),
                    detectedByDay.getOrDefault(day, 0L),
                    fixedByDay.getOrDefault(day, 0L)
            ));
        }

        return new DashboardSummaryResponse(
                projectCount,
                totalAssets,
                authorisedAssets,
                completedScans,
                totalFindings,
                openFindings,
                fixedFindings,
                dismissedFindings,
                totalEndpoints,
                declaredEndpoints,
                anonEndpoints,
                missingEndpoints,
                bolaEndpoints,
                hdivEndpoints,
                allVisible ? "All projects visible" : "Owned projects only",
                List.of(
                        "Source & secret scanning active with strict redaction and zip-slip protection.",
                        "Spring MVC + OpenAPI 3.x endpoint inventory cross-referenced with Shiro & HDIV.",
                        "SSRF-guarded passive web assessment ready for authorised staging targets.",
                        "CISA KEV Threat Watchlist & Attack-Vector Readiness Matrix active."
                ),
                findingsBySeverity,
                findingsByStatus,
                findingsByCategory,
                priorityFindings,
                recentScans,
                attackVectors,
                overdueSlaFindings,
                avgMttrDays,
                trend30Days
        );
    }

    private List<DashboardSummaryResponse.AttackVectorItem> buildAttackVectors(
            Map<String, Long> ruleCounts,
            long missingEndpoints,
            long accessReviewEndpoints,
            long hdivEndpoints
    ) {
        long secretsCount = countRules(ruleCounts, "CG-SECRET-TOKEN", "CG-SECRET-PROPERTY", "CG-KEYSTORE-EMBEDDED");
        long sqlCount = countRulesMatching(ruleCounts, "SQL");
        long xssCount = countRulesMatching(ruleCounts, "DOM", "XSS");
        long hdivFindings = countRulesMatching(ruleCounts, "HDIV");
        long sessionCount = countRulesMatching(ruleCounts, "COOKIE", "TLS", "HSTS", "CORS");
        long eolDepCount = countRules(ruleCounts, "CG-POM-LEGACY-DUPLICATE");
        long licenseCount = countRules(ruleCounts, "CG-POM-AGPL-LICENSE");
        long riskyApiCount = countRules(ruleCounts, "CG-JAVA-RISKY-API");
        long devProfileCount = countRules(ruleCounts, "CG-WEBXML-DEV-PROFILE");

        return List.of(
                new DashboardSummaryResponse.AttackVectorItem(
                        "CREDENTIAL_THEFT",
                        "Credential & Token Theft",
                        "Hardcoded tokens, credential properties, and embedded keystores.",
                        secretsCount > 0 ? "EXPOSED" : "CLEAR",
                        secretsCount,
                        0,
                        "/findings?category=SECRETS"
                ),
                new DashboardSummaryResponse.AttackVectorItem(
                        "SQL_INJECTION",
                        "SQL Injection",
                        "Dynamic SQL string concatenation patterns awaiting parameterization.",
                        sqlCount > 0 ? "EXPOSED" : "CLEAR",
                        sqlCount,
                        0,
                        "/findings?rule=SQL"
                ),
                new DashboardSummaryResponse.AttackVectorItem(
                        "XSS_DOM",
                        "XSS & DOM Injection",
                        "Unsafe browser DOM sinks (innerHTML/eval/document.write).",
                        xssCount > 0 ? "EXPOSED" : "CLEAR",
                        xssCount,
                        0,
                        "/findings?rule=DOM"
                ),
                new DashboardSummaryResponse.AttackVectorItem(
                        "BROKEN_ACCESS",
                        "Broken Access / BOLA",
                        "Distinct missing-auth, anonymous public, and ID-based BOLA review routes.",
                        missingEndpoints > 0 ? "EXPOSED" : (accessReviewEndpoints > 0 ? "REVIEW" : "CLEAR"),
                        0,
                        accessReviewEndpoints,
                        "/endpoints"
                ),
                new DashboardSummaryResponse.AttackVectorItem(
                        "PARAMETER_TAMPERING",
                        "Parameter Tampering",
                        "HDIV validation bypasses, weak configs, and wildcard exemptions.",
                        hdivFindings > 0 ? "EXPOSED" : (hdivEndpoints > 0 ? "REVIEW" : "CLEAR"),
                        hdivFindings,
                        hdivEndpoints,
                        hdivFindings > 0 ? "/findings?rule=HDIV" : "/endpoints"
                ),
                new DashboardSummaryResponse.AttackVectorItem(
                        "SESSION_HIJACKING",
                        "Session & Transport",
                        "Disabled Secure cookie flags, TLS issues, or permissive CORS.",
                        sessionCount > 0 ? "EXPOSED" : "CLEAR",
                        sessionCount,
                        0,
                        "/findings?rule=COOKIE"
                ),
                new DashboardSummaryResponse.AttackVectorItem(
                        "SUPPLY_CHAIN",
                        "EOL & Legacy Libraries",
                        "Duplicate/EOL Maven dependencies and copyleft license flags.",
                        eolDepCount > 0 ? "EXPOSED" : (licenseCount > 0 ? "REVIEW" : "CLEAR"),
                        eolDepCount + licenseCount,
                        0,
                        "/findings?category=SCA_DEPENDENCY"
                ),
                new DashboardSummaryResponse.AttackVectorItem(
                        "UNSAFE_EXECUTION",
                        "Unsafe APIs & Debug Config",
                        "Risky Java execution/deserialization APIs and dev profile flags.",
                        riskyApiCount > 0 ? "EXPOSED" : (devProfileCount > 0 ? "REVIEW" : "CLEAR"),
                        riskyApiCount + devProfileCount,
                        0,
                        "/findings?rule=RISKY-API"
                )
        );
    }

    private long countRules(Map<String, Long> counts, String... rules) {
        long sum = 0;
        for (String rule : rules) {
            sum += counts.getOrDefault(rule, 0L);
        }
        return sum;
    }

    private long countRulesMatching(Map<String, Long> counts, String... tokens) {
        long sum = 0;
        for (Map.Entry<String, Long> entry : counts.entrySet()) {
            String upper = entry.getKey() == null ? "" : entry.getKey().toUpperCase();
            for (String token : tokens) {
                if (upper.contains(token)) {
                    sum += entry.getValue();
                    break;
                }
            }
        }
        return sum;
    }
}
