package com.cyberguard.releasegate;

import com.cyberguard.audit.AuditService;
import com.cyberguard.common.ApiException;
import com.cyberguard.endpoint.EndpointAuthStatus;
import com.cyberguard.endpoint.EndpointEntryRepository;
import com.cyberguard.finding.Finding;
import com.cyberguard.finding.FindingGuidanceCatalog;
import com.cyberguard.finding.FindingRepository;
import com.cyberguard.finding.FindingSeverity;
import com.cyberguard.finding.FindingStatus;
import com.cyberguard.project.Project;
import com.cyberguard.project.ProjectRepository;
import com.cyberguard.remediation.RemediationTaskRepository;
import com.cyberguard.threat.ThreatAdvisory;
import com.cyberguard.threat.ThreatAdvisoryRepository;
import com.cyberguard.user.RoleName;
import com.cyberguard.user.UserAccount;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class ReleaseGateService {

    private static final List<FindingStatus> OPEN_STATUSES = List.of(
            FindingStatus.OPEN, FindingStatus.IN_PROGRESS, FindingStatus.REOPENED
    );
    private static final Pattern CVE_PATTERN = Pattern.compile("CVE-\\d{4}-\\d{4,7}", Pattern.CASE_INSENSITIVE);
    private static final double MIN_COVERAGE_PCT = 70.0;

    private final ProjectRepository projectRepository;
    private final FindingRepository findingRepository;
    private final EndpointEntryRepository endpointRepository;
    private final RemediationTaskRepository remediationTaskRepository;
    private final ThreatAdvisoryRepository threatAdvisoryRepository;
    private final SonarQubeSnapshotRepository snapshotRepository;
    private final SonarQubeClientService sonarClient;
    private final AuditService auditService;
    private final ObjectMapper objectMapper;

    public ReleaseGateService(ProjectRepository projectRepository,
                              FindingRepository findingRepository,
                              EndpointEntryRepository endpointRepository,
                              RemediationTaskRepository remediationTaskRepository,
                              ThreatAdvisoryRepository threatAdvisoryRepository,
                              SonarQubeSnapshotRepository snapshotRepository,
                              SonarQubeClientService sonarClient,
                              AuditService auditService,
                              ObjectMapper objectMapper) {
        this.projectRepository = projectRepository;
        this.findingRepository = findingRepository;
        this.endpointRepository = endpointRepository;
        this.remediationTaskRepository = remediationTaskRepository;
        this.threatAdvisoryRepository = threatAdvisoryRepository;
        this.snapshotRepository = snapshotRepository;
        this.sonarClient = sonarClient;
        this.auditService = auditService;
        this.objectMapper = objectMapper;
    }

    public record GateCheck(
            String id,
            String category,
            String title,
            String status,       // PASS | WARN | FAIL
            String actualValue,
            String threshold,
            String detail,
            String linkTo
    ) {}

    public record SonarSnapshotDto(
            UUID id,
            String sonarProjectKey,
            String sonarBaseUrl,
            String dashboardUrl,
            String qualityGateStatus,
            List<SonarQubeClientService.SonarCondition> conditions,
            Integer bugs,
            Integer vulnerabilities,
            Integer securityHotspots,
            Integer codeSmells,
            Double coverage,
            Double duplicatedLinesDensity,
            Integer ncloc,
            String reliabilityRating,
            String securityRating,
            String sqaleRating,
            boolean measuresAvailable,
            String message,
            Instant syncedAt
    ) {}

    public record ReleaseGateReport(
            UUID projectId,
            String projectName,
            String verdict,        // GO | CONDITIONAL_GO | NO_GO
            int passCount,
            int warnCount,
            int failCount,
            String sonarDefaultBaseUrl,
            boolean sonarServerTokenConfigured,
            SonarSnapshotDto sonarSnapshot,
            List<GateCheck> checks,
            Instant evaluatedAt
    ) {}

    @Transactional(readOnly = true)
    public ReleaseGateReport evaluate(UUID projectId, UserAccount actor) {
        Project project = loadAuthorizedProject(projectId, actor, false);
        Instant now = Instant.now();
        LocalDate todayUtc = LocalDate.ofInstant(now, ZoneOffset.UTC);

        List<Finding> openFindings = findingRepository.findByProjectIdAndStatusIn(project.getId(), OPEN_STATUSES);

        long critical = 0;
        long high = 0;
        long secrets = 0;
        long licenseRisk = 0;
        long overdueSla = 0;

        Map<UUID, LocalDate> dueDates = new HashMap<>();
        for (Object[] row : remediationTaskRepository.findDueDatesForStatuses(OPEN_STATUSES)) {
            dueDates.put((UUID) row[0], (LocalDate) row[1]);
        }

        Set<String> cveCandidates = new HashSet<>();
        for (Finding f : openFindings) {
            if (f.getSeverity() == FindingSeverity.CRITICAL) critical++;
            if (f.getSeverity() == FindingSeverity.HIGH) high++;
            if ("SECRETS".equalsIgnoreCase(f.getCategory())) secrets++;
            if ("LICENSE_RISK".equalsIgnoreCase(f.getCategory())) licenseRisk++;

            int slaDays = FindingGuidanceCatalog.slaDaysFor(f.getSeverity());
            boolean ageOver = slaDays > 0 && f.getFirstSeenAt() != null
                    && Duration.between(f.getFirstSeenAt(), now).compareTo(Duration.ofDays(slaDays)) > 0;
            LocalDate due = dueDates.get(f.getId());
            if (ageOver || (due != null && due.isBefore(todayUtc))) {
                overdueSla++;
            }

            if (f.getRuleId() != null) {
                Matcher m = CVE_PATTERN.matcher(f.getRuleId());
                if (m.find()) cveCandidates.add(m.group().toUpperCase());
            }
        }

        long kevMatches = 0;
        if (!cveCandidates.isEmpty()) {
            List<ThreatAdvisory> matched = threatAdvisoryRepository.findAllById(cveCandidates);
            Set<String> kevIds = new HashSet<>();
            for (ThreatAdvisory adv : matched) kevIds.add(adv.getCveId().toUpperCase());
            for (Finding f : openFindings) {
                if (f.getRuleId() != null) {
                    Matcher m = CVE_PATTERN.matcher(f.getRuleId());
                    if (m.find() && kevIds.contains(m.group().toUpperCase())) {
                        kevMatches++;
                    }
                }
            }
        }

        long missingAuth = endpointRepository.countByProjectIdAndAuthStatus(project.getId(), EndpointAuthStatus.MISSING);
        long anonAuth = endpointRepository.countByProjectIdAndAuthStatus(project.getId(), EndpointAuthStatus.ANON_OR_PUBLIC);
        long bolaEndpoints = endpointRepository.countBolaReviewByProjectId(project.getId());

        SonarSnapshotDto sonarDto = snapshotRepository.findTopByProjectIdOrderBySyncedAtDesc(project.getId())
                .map(this::toDto)
                .orElse(null);

        String pLink = "/findings?projectId=" + project.getId();
        List<GateCheck> checks = new ArrayList<>();

        checks.add(new GateCheck(
                "CRITICAL_FINDINGS", "Security", "Critical Open Findings",
                critical == 0 ? "PASS" : "FAIL",
                String.valueOf(critical), "0 allowed",
                critical == 0 ? "No critical open findings." : "Resolve or mitigate all CRITICAL findings before production release.",
                pLink + "&severity=CRITICAL"
        ));
        checks.add(new GateCheck(
                "CISA_KEV", "Threat Intel", "CISA KEV Active Exploits",
                kevMatches == 0 ? "PASS" : "FAIL",
                String.valueOf(kevMatches), "0 allowed",
                kevMatches == 0 ? "No open CVE findings match the cached CISA KEV catalog." : "Actively exploited CVE(s) detected in open findings.",
                "/threat-intel"
        ));
        checks.add(new GateCheck(
                "SECRETS", "Secrets", "Exposed Secrets & Keystores",
                secrets == 0 ? "PASS" : "FAIL",
                String.valueOf(secrets), "0 allowed",
                secrets == 0 ? "No open secret/keystore findings." : "Rotate exposed credentials and move keystores out of source control.",
                pLink + "&category=SECRETS"
        ));
        checks.add(new GateCheck(
                "MISSING_AUTH_ENDPOINTS", "API AuthZ", "Endpoints Missing Auth Rule",
                missingAuth == 0 ? "PASS" : "FAIL",
                String.valueOf(missingAuth), "0 missing",
                missingAuth == 0
                        ? "No routes missing declared auth (" + anonAuth + " anon/public, " + bolaEndpoints + " BOLA review)."
                        : "Add explicit authentication/authorization rules before exposing routes.",
                "/endpoints"
        ));
        checks.add(new GateCheck(
                "HIGH_FINDINGS", "Security", "High Severity Open Findings",
                high == 0 ? "PASS" : "WARN",
                String.valueOf(high), "0 preferred",
                high == 0 ? "No open high-severity findings." : "Review and schedule remediation or record risk acceptance.",
                pLink + "&severity=HIGH"
        ));
        checks.add(new GateCheck(
                "SLA_OVERDUE", "Governance", "Overdue SLA Findings",
                overdueSla == 0 ? "PASS" : "WARN",
                String.valueOf(overdueSla), "0 overdue",
                overdueSla == 0 ? "All open findings are within SLA targets." : "One or more findings exceed severity SLA (7d/30d/90d/180d).",
                pLink + "&status=OPEN"
        ));
        checks.add(new GateCheck(
                "LICENSE_RISK", "Compliance", "Copyleft / AGPL License Flags",
                licenseRisk == 0 ? "PASS" : "WARN",
                String.valueOf(licenseRisk), "0 unreviewed",
                licenseRisk == 0 ? "No unreviewed AGPL/copyleft license findings." : "Verify commercial license or migrate to Apache/MIT/LGPL alternative.",
                pLink + "&category=LICENSE_RISK"
        ));

        // SonarQube Quality Gate & Coverage
        if (sonarDto == null) {
            checks.add(new GateCheck(
                    "SONARQUBE_QG", "Code Quality", "SonarQube Quality Gate",
                    "WARN", "NOT SYNCED", "OK (Passed)",
                    "Sync your SonarQube project key above to include the Quality Gate in the release verdict.",
                    "/release-gate"
            ));
        } else {
            String qg = sonarDto.qualityGateStatus();
            String status = "OK".equalsIgnoreCase(qg) ? "PASS" : ("ERROR".equalsIgnoreCase(qg) ? "FAIL" : "WARN");
            checks.add(new GateCheck(
                    "SONARQUBE_QG", "Code Quality", "SonarQube Quality Gate",
                    status, qg, "OK (Passed)",
                    sonarDto.message() != null ? sonarDto.message() : "Latest synced Quality Gate: " + qg,
                    sonarDto.dashboardUrl()
            ));
            if (sonarDto.coverage() != null) {
                checks.add(new GateCheck(
                        "SONARQUBE_COVERAGE", "Testing", "Unit Test Coverage (SonarQube)",
                        sonarDto.coverage() >= MIN_COVERAGE_PCT ? "PASS" : "WARN",
                        sonarDto.coverage() + "%", ">= " + (int) MIN_COVERAGE_PCT + "%",
                        sonarDto.coverage() >= MIN_COVERAGE_PCT
                                ? "Coverage meets recommended release threshold."
                                : "Consider adding unit tests before release (configure JaCoCo XML for SonarQube).",
                        sonarDto.dashboardUrl()
                ));
            }
        }

        int pass = 0, warn = 0, fail = 0;
        for (GateCheck c : checks) {
            switch (c.status()) {
                case "PASS" -> pass++;
                case "WARN" -> warn++;
                default -> fail++;
            }
        }
        String verdict = fail > 0 ? "NO_GO" : (warn > 0 ? "CONDITIONAL_GO" : "GO");

        return new ReleaseGateReport(
                project.getId(),
                project.getName(),
                verdict,
                pass,
                warn,
                fail,
                sonarClient.getDefaultBaseUrl(),
                sonarClient.hasServerToken(),
                sonarDto,
                checks,
                now
        );
    }

    @Transactional
    public ReleaseGateReport syncSonarQube(UUID projectId, String sonarProjectKey, String oneTimeToken,
                                           UserAccount actor, String ipAddress) {
        Project project = loadAuthorizedProject(projectId, actor, true);
        SonarQubeClientService.SonarFetchResult fetched = sonarClient.fetch(sonarProjectKey, oneTimeToken);

        SonarQubeSnapshot snapshot = new SonarQubeSnapshot(
                UUID.randomUUID(),
                project,
                fetched.projectKey(),
                fetched.baseUrl(),
                fetched.qualityGateStatus(),
                fetched.conditionsJson(),
                fetched.bugs(),
                fetched.vulnerabilities(),
                fetched.securityHotspots(),
                fetched.codeSmells(),
                fetched.coverage(),
                fetched.duplicatedLinesDensity(),
                fetched.ncloc(),
                fetched.reliabilityRating(),
                fetched.securityRating(),
                fetched.sqaleRating(),
                fetched.measuresAvailable(),
                fetched.message(),
                actor,
                Instant.now()
        );
        snapshotRepository.save(snapshot);

        auditService.record(
                actor,
                "SONARQUBE_SYNCED",
                "PROJECT",
                project.getId().toString(),
                "SUCCESS",
                "Synced SonarQube projectKey=" + fetched.projectKey()
                        + " qualityGate=" + fetched.qualityGateStatus()
                        + " measuresAvailable=" + fetched.measuresAvailable(),
                ipAddress
        );
        return evaluate(projectId, actor);
    }

    private Project loadAuthorizedProject(UUID projectId, UserAccount actor, boolean mutate) {
        Project project = projectRepository.findById(projectId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Project not found."));
        boolean allVisible = actor.hasRole(RoleName.ADMIN) || actor.hasRole(RoleName.SECURITY_ANALYST);
        boolean isOwner = project.getOwner().getId().equals(actor.getId());
        if (!allVisible && !isOwner) {
            throw new ApiException(HttpStatus.FORBIDDEN, "Access denied to project.");
        }
        if (mutate && actor.hasRole(RoleName.READ_ONLY) && !allVisible && !isOwner) {
            throw new ApiException(HttpStatus.FORBIDDEN, "Read-only accounts cannot sync SonarQube.");
        }
        return project;
    }

    private SonarSnapshotDto toDto(SonarQubeSnapshot s) {
        List<SonarQubeClientService.SonarCondition> conditions = List.of();
        if (s.getConditionsJson() != null && !s.getConditionsJson().isBlank()) {
            try {
                conditions = objectMapper.readValue(
                        s.getConditionsJson(),
                        new TypeReference<List<SonarQubeClientService.SonarCondition>>() {}
                );
            } catch (Exception ignored) {
                conditions = List.of();
            }
        }
        String dashUrl = s.getSonarBaseUrl() + "/dashboard?id=" + s.getSonarProjectKey();
        return new SonarSnapshotDto(
                s.getId(),
                s.getSonarProjectKey(),
                s.getSonarBaseUrl(),
                dashUrl,
                s.getQualityGateStatus(),
                conditions,
                s.getBugs(),
                s.getVulnerabilities(),
                s.getSecurityHotspots(),
                s.getCodeSmells(),
                s.getCoverage(),
                s.getDuplicatedLinesDensity(),
                s.getNcloc(),
                s.getReliabilityRating(),
                s.getSecurityRating(),
                s.getSqaleRating(),
                s.isMeasuresAvailable(),
                s.getMessage(),
                s.getSyncedAt()
        );
    }
}
