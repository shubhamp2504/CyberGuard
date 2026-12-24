package com.cyberguard.finding;

import com.cyberguard.audit.AuditService;
import com.cyberguard.common.ApiException;
import com.cyberguard.common.PageResponse;
import com.cyberguard.remediation.RemediationTask;
import com.cyberguard.remediation.RemediationTaskRepository;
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
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

@Service
public class FindingService {

    private final FindingRepository findingRepository;
    private final RemediationTaskRepository taskRepository;
    private final AuditService auditService;

    public FindingService(FindingRepository findingRepository,
                          RemediationTaskRepository taskRepository,
                          AuditService auditService) {
        this.findingRepository = findingRepository;
        this.taskRepository = taskRepository;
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
        List<UUID> ids = findingPage.getContent().stream().map(Finding::getId).toList();
        Map<UUID, RemediationTask> taskMap = new HashMap<>();
        if (!ids.isEmpty()) {
            for (RemediationTask t : taskRepository.findByFindingIdIn(ids)) {
                taskMap.put(t.getFinding().getId(), t);
            }
        }
        return PageResponse.from(findingPage.map(f -> FindingResponse.from(f, taskMap.get(f.getId()))));
    }

    @Transactional(readOnly = true)
    public FindingResponse get(UUID findingId, UserAccount actor) {
        Finding finding = findingRepository.findByIdWithDetails(findingId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Finding not found."));
        ensureCanRead(finding, actor);
        RemediationTask task = taskRepository.findByFindingIdWithDetails(findingId).orElse(null);
        return FindingResponse.from(finding, task);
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
        return FindingResponse.from(saved, task);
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
