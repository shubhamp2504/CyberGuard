package com.cyberguard.finding;

import com.cyberguard.audit.AuditService;
import com.cyberguard.common.ApiException;
import com.cyberguard.common.PageResponse;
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

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

@Service
public class FindingService {

    private final FindingRepository findingRepository;
    private final AuditService auditService;

    public FindingService(FindingRepository findingRepository, AuditService auditService) {
        this.findingRepository = findingRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public PageResponse<FindingResponse> list(UserAccount actor, UUID projectId, UUID assetId, UUID scanJobId,
                                              FindingSeverity severity, FindingStatus status,
                                              String category, String toolName, int page, int size) {
        int safePage = Math.max(page, 0);
        int safeSize = Math.min(Math.max(size, 1), 100);
        Pageable pageable = PageRequest.of(safePage, safeSize, Sort.by(Sort.Direction.DESC, "lastSeenAt"));
        boolean allVisible = canViewAll(actor);

        Specification<Finding> spec = (root, query, cb) -> {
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
            return cb.and(predicates.toArray(new Predicate[0]));
        };

        return PageResponse.from(findingRepository.findAll(spec, pageable).map(FindingResponse::from));
    }

    @Transactional(readOnly = true)
    public FindingResponse get(UUID findingId, UserAccount actor) {
        Finding finding = findingRepository.findByIdWithDetails(findingId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Finding not found."));
        ensureCanRead(finding, actor);
        return FindingResponse.from(finding);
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
        return FindingResponse.from(saved);
    }

    private boolean canViewAll(UserAccount actor) {
        return actor.hasRole(RoleName.ADMIN) || actor.hasRole(RoleName.SECURITY_ANALYST);
    }

    private void ensureCanRead(Finding finding, UserAccount actor) {
        if (canViewAll(actor) || finding.getProject().getOwner().getId().equals(actor.getId())) {
            return;
        }
        throw new ApiException(HttpStatus.FORBIDDEN, "You do not have access to this finding.");
    }

    private void ensureCanModify(Finding finding, UserAccount actor) {
        if (actor.hasRole(RoleName.ADMIN) || actor.hasRole(RoleName.SECURITY_ANALYST)) {
            return;
        }
        if (actor.hasRole(RoleName.DEVELOPER) && finding.getProject().getOwner().getId().equals(actor.getId())) {
            return;
        }
        throw new ApiException(HttpStatus.FORBIDDEN, "You do not have permission to update this finding.");
    }
}
