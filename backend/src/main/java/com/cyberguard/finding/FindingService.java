package com.cyberguard.finding;

import com.cyberguard.audit.AuditService;
import com.cyberguard.common.ApiException;
import com.cyberguard.common.PageResponse;
import com.cyberguard.remediation.RemediationTask;
import com.cyberguard.remediation.RemediationTaskRepository;
import com.cyberguard.threat.ThreatAdvisory;
import com.cyberguard.threat.ThreatAdvisoryRepository;
import com.cyberguard.user.RoleName;
import com.cyberguard.user.UserAccount;
import jakarta.persistence.criteria.Predicate;
import jakarta.persistence.criteria.Root;
import jakarta.persistence.criteria.Subquery;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

@Service
public class FindingService {

    private static final Pattern CVE_PATTERN = Pattern.compile("(CVE-\\d{4}-\\d{4,7})", Pattern.CASE_INSENSITIVE);

    private final FindingRepository findingRepository;
    private final RemediationTaskRepository taskRepository;
    private final ThreatAdvisoryRepository threatAdvisoryRepository;
    private final AuditService auditService;

    public FindingService(FindingRepository findingRepository,
                          RemediationTaskRepository taskRepository,
                          ThreatAdvisoryRepository threatAdvisoryRepository,
                          AuditService auditService) {
        this.findingRepository = findingRepository;
        this.taskRepository = taskRepository;
        this.threatAdvisoryRepository = threatAdvisoryRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public PageResponse<FindingResponse> list(UserAccount actor, UUID projectId, UUID assetId, UUID scanJobId,
                                              FindingSeverity severity, FindingStatus status,
                                              String category, String toolName, String rule, String path,
                                              Boolean assignedToMe, Boolean unassignedOnly,
                                              int page, int size) {
        int safePage = Math.max(page, 0);
        int safeSize = Math.min(Math.max(size, 1), 200);
        Pageable pageable = PageRequest.of(safePage, safeSize, Sort.by(Sort.Direction.DESC, "lastSeenAt"));
        boolean allVisible = canViewAll(actor);

        Specification<Finding> spec = (root, query, cb) -> {
            List<Predicate> predicates = new ArrayList<>();
            if (!allVisible) {
                Subquery<UUID> assignedSub = query.subquery(UUID.class);
                Root<RemediationTask> taskRoot = assignedSub.from(RemediationTask.class);
                assignedSub.select(taskRoot.get("id"))
                        .where(
                                cb.equal(taskRoot.get("finding").get("id"), root.get("id")),
                                cb.equal(cb.lower(taskRoot.get("assigneeEmail")), actor.getEmail().toLowerCase())
                        );
                predicates.add(cb.or(
                        cb.equal(root.get("project").get("owner").get("id"), actor.getId()),
                        cb.exists(assignedSub)
                ));
            }
            if (Boolean.TRUE.equals(assignedToMe)) {
                Subquery<UUID> meSub = query.subquery(UUID.class);
                Root<RemediationTask> taskRoot = meSub.from(RemediationTask.class);
                meSub.select(taskRoot.get("id"))
                        .where(
                                cb.equal(taskRoot.get("finding").get("id"), root.get("id")),
                                cb.equal(cb.lower(taskRoot.get("assigneeEmail")), actor.getEmail().toLowerCase())
                        );
                predicates.add(cb.exists(meSub));
            }
            if (Boolean.TRUE.equals(unassignedOnly)) {
                Subquery<UUID> anyAssigned = query.subquery(UUID.class);
                Root<RemediationTask> taskRoot = anyAssigned.from(RemediationTask.class);
                anyAssigned.select(taskRoot.get("id"))
                        .where(
                                cb.equal(taskRoot.get("finding").get("id"), root.get("id")),
                                cb.isNotNull(taskRoot.get("assigneeEmail"))
                        );
                predicates.add(cb.not(cb.exists(anyAssigned)));
            }
            if (projectId != null) {
                predicates.add(cb.equal(root.get("project").get("id"), projectId));
            }
            if (assetId != null) {
                predicates.add(cb.equal(root.get("asset").get("id"), assetId));
            }
            if (scanJobId != null) {
                predicates.add(cb.equal(root.get("scanJob").get("id"), scanJobId));
            }
            if (severity != null) {
                predicates.add(cb.equal(root.get("severity"), severity));
            }
            if (status != null) {
                predicates.add(cb.equal(root.get("status"), status));
            }
            if (category != null && !category.isBlank()) {
                predicates.add(cb.equal(cb.upper(root.get("category")), category.trim().toUpperCase()));
            }
            if (toolName != null && !toolName.isBlank()) {
                predicates.add(cb.equal(cb.upper(root.get("toolName")), toolName.trim().toUpperCase()));
            }
            if (rule != null && !rule.isBlank()) {
                String trimmed = rule.trim();
                if (trimmed.length() > 100) {
                    trimmed = trimmed.substring(0, 100);
                }
                String escaped = trimmed.toUpperCase()
                        .replace("\\", "\\\\")
                        .replace("%", "\\%")
                        .replace("_", "\\_");
                predicates.add(cb.like(cb.upper(root.get("ruleId")), "%" + escaped + "%", '\\'));
            }
            if (path != null && !path.isBlank()) {
                String trimmed = path.trim();
                if (trimmed.length() > 200) {
                    trimmed = trimmed.substring(0, 200);
                }
                String escaped = trimmed.toLowerCase()
                        .replace("\\", "/")
                        .replace("%", "\\%")
                        .replace("_", "\\_");
                predicates.add(cb.like(cb.lower(root.get("filePath")), "%" + escaped + "%", '\\'));
            }
            return cb.and(predicates.toArray(new Predicate[0]));
        };

        Page<Finding> findingPage = findingRepository.findAll(spec, pageable);
        List<Finding> items = findingPage.getContent();
        List<UUID> ids = items.stream().map(Finding::getId).toList();
        Map<UUID, RemediationTask> taskMap = new HashMap<>();
        if (!ids.isEmpty()) {
            for (RemediationTask t : taskRepository.findByFindingIdIn(ids)) {
                taskMap.put(t.getFinding().getId(), t);
            }
        }
        Map<String, ThreatAdvisory> kevMap = loadKevMap(items);
        return PageResponse.from(findingPage.map(f ->
                FindingResponse.from(f, taskMap.get(f.getId()), findKevMatch(f, kevMap))));
    }

    @Transactional(readOnly = true)
    public FindingResponse get(UUID findingId, UserAccount actor) {
        Finding finding = findingRepository.findByIdWithDetails(findingId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Finding not found."));
        ensureCanRead(finding, actor);
        RemediationTask task = taskRepository.findByFindingIdWithDetails(findingId).orElse(null);
        ThreatAdvisory kev = findKevMatch(finding, loadKevMap(List.of(finding)));
        return FindingResponse.from(finding, task, kev);
    }

    @Transactional
    public FindingResponse updateStatus(UUID findingId, UpdateFindingRequest request,
                                        UserAccount actor, String ipAddress) {
        Finding finding = findingRepository.findByIdWithDetails(findingId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Finding not found."));
        ensureCanModify(finding, actor);

        FindingStatus previous = finding.getStatus();
        finding.setStatus(request.status());
        Finding saved = findingRepository.save(finding);

        auditService.record(actor, "FINDING_STATUS_CHANGED", "FINDING", saved.getId().toString(),
                "SUCCESS", previous + " -> " + saved.getStatus() + " (" + saved.getRuleId() + ")", ipAddress);
        RemediationTask task = taskRepository.findByFindingIdWithDetails(findingId).orElse(null);
        ThreatAdvisory kev = findKevMatch(saved, loadKevMap(List.of(saved)));
        return FindingResponse.from(saved, task, kev);
    }

    @Transactional
    public Map<String, Object> bulkUpdateStatus(BulkFindingStatusRequest request,
                                                UserAccount actor, String ipAddress) {
        Set<UUID> uniqueIds = new LinkedHashSet<>(request.findingIds());
        List<Finding> toSave = new ArrayList<>(uniqueIds.size());
        for (UUID id : uniqueIds) {
            Finding finding = findingRepository.findByIdWithDetails(id)
                    .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Finding not found: " + id));
            ensureCanModify(finding, actor);
            finding.setStatus(request.status());
            toSave.add(finding);
        }
        findingRepository.saveAll(toSave);
        auditService.record(actor, "FINDING_BULK_STATUS_CHANGED", "FINDING", null,
                "SUCCESS", "Count=" + toSave.size() + " Status=" + request.status(), ipAddress);
        return Map.of("updatedCount", toSave.size(), "status", request.status().name());
    }

    private Map<String, ThreatAdvisory> loadKevMap(List<Finding> findings) {
        Set<String> cves = new HashSet<>();
        for (Finding f : findings) {
            extractCves(f, cves);
        }
        if (cves.isEmpty()) {
            return Map.of();
        }
        Map<String, ThreatAdvisory> map = new HashMap<>();
        for (ThreatAdvisory adv : threatAdvisoryRepository.findAllById(cves)) {
            map.put(adv.getCveId().toUpperCase(Locale.ROOT), adv);
        }
        return map;
    }

    private ThreatAdvisory findKevMatch(Finding f, Map<String, ThreatAdvisory> kevMap) {
        if (kevMap.isEmpty()) return null;
        Set<String> cves = new HashSet<>();
        extractCves(f, cves);
        for (String cve : cves) {
            ThreatAdvisory adv = kevMap.get(cve);
            if (adv != null) return adv;
        }
        return null;
    }

    private void extractCves(Finding f, Set<String> out) {
        scanTextForCve(f.getRuleId(), out);
        scanTextForCve(f.getTitle(), out);
        scanTextForCve(f.getDescription(), out);
    }

    private void scanTextForCve(String text, Set<String> out) {
        if (text == null || text.isBlank() || !text.toUpperCase(Locale.ROOT).contains("CVE-")) return;
        Matcher m = CVE_PATTERN.matcher(text);
        while (m.find()) {
            out.add(m.group(1).toUpperCase(Locale.ROOT));
        }
    }

    private boolean canViewAll(UserAccount actor) {
        return actor.hasRole(RoleName.ADMIN) || actor.hasRole(RoleName.SECURITY_ANALYST);
    }

    private void ensureCanRead(Finding finding, UserAccount actor) {
        if (canViewAll(actor)
                || finding.getProject().getOwner().getId().equals(actor.getId())
                || taskRepository.isAssignedTo(finding.getId(), actor.getEmail())) {
            return;
        }
        throw new ApiException(HttpStatus.FORBIDDEN, "You do not have access to this finding.");
    }

    private void ensureCanModify(Finding finding, UserAccount actor) {
        if (actor.hasRole(RoleName.ADMIN) || actor.hasRole(RoleName.SECURITY_ANALYST)) {
            return;
        }
        if (actor.hasRole(RoleName.DEVELOPER)
                && (finding.getProject().getOwner().getId().equals(actor.getId())
                || taskRepository.isAssignedTo(finding.getId(), actor.getEmail()))) {
            return;
        }
        throw new ApiException(HttpStatus.FORBIDDEN, "You do not have permission to update this finding.");
    }
}
