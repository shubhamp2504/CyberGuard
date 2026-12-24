package com.cyberguard.remediation;

import com.cyberguard.audit.AuditService;
import com.cyberguard.common.ApiException;
import com.cyberguard.finding.Finding;
import com.cyberguard.finding.FindingRepository;
import com.cyberguard.user.RoleName;
import com.cyberguard.user.UserAccount;
import com.cyberguard.user.UserRepository;
import com.cyberguard.user.UserResponse;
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
public class RemediationService {

    private final FindingRepository findingRepository;
    private final FindingCommentRepository commentRepository;
    private final RemediationTaskRepository taskRepository;
    private final UserRepository userRepository;
    private final AuditService auditService;

    public RemediationService(FindingRepository findingRepository,
                              FindingCommentRepository commentRepository,
                              RemediationTaskRepository taskRepository,
                              UserRepository userRepository,
                              AuditService auditService) {
        this.findingRepository = findingRepository;
        this.commentRepository = commentRepository;
        this.taskRepository = taskRepository;
        this.userRepository = userRepository;
        this.auditService = auditService;
    }

    @Transactional(readOnly = true)
    public List<UserResponse> assignableUsers() {
        return userRepository.findAllByEnabledTrueOrderByFullNameAscEmailAsc().stream()
                .map(UserResponse::from)
                .toList();
    }

    @Transactional(readOnly = true)
    public List<CommentResponse> listComments(UUID findingId, UserAccount actor) {
        Finding finding = loadFinding(findingId);
        ensureCanRead(finding, actor);
        return commentRepository.findByFindingIdWithAuthor(findingId).stream()
                .map(CommentResponse::from)
                .toList();
    }

    @Transactional
    public CommentResponse addComment(UUID findingId, CommentRequest request, UserAccount actor, String ipAddress) {
        Finding finding = loadFinding(findingId);
        ensureCanModify(finding, actor);
        FindingComment saved = commentRepository.save(
                new FindingComment(UUID.randomUUID(), finding, actor, request.body().trim())
        );
        auditService.record(actor, "FINDING_COMMENT_ADDED", "FINDING", findingId.toString(),
                "SUCCESS", "Added remediation comment", ipAddress);
        return CommentResponse.from(saved);
    }

    @Transactional(readOnly = true)
    public RemediationTaskResponse getTask(UUID findingId, UserAccount actor) {
        Finding finding = loadFinding(findingId);
        ensureCanRead(finding, actor);
        return taskRepository.findByFindingIdWithDetails(findingId)
                .map(RemediationTaskResponse::from)
                .orElse(null);
    }

    @Transactional
    public RemediationTaskResponse upsertTask(UUID findingId, UpsertRemediationRequest request,
                                              UserAccount actor, String ipAddress) {
        Finding finding = loadFinding(findingId);
        ensureCanModify(finding, actor);

        String assignee = normalizeAndValidateAssignee(request.assigneeEmail());
        String notes = (request.notes() == null || request.notes().isBlank())
                ? null : request.notes().trim();

        RemediationTask task = taskRepository.findByFindingIdWithDetails(findingId)
                .map(existing -> {
                    existing.setAssigneeEmail(assignee);
                    existing.setPriority(request.priority());
                    existing.setDueDate(request.dueDate());
                    existing.setNotes(notes);
                    existing.setUpdatedBy(actor);
                    return existing;
                })
                .orElseGet(() -> new RemediationTask(
                        UUID.randomUUID(), finding, assignee, request.priority(), request.dueDate(), notes, actor
                ));
        RemediationTask saved = taskRepository.save(task);
        auditService.record(actor, "REMEDIATION_UPDATED", "FINDING", findingId.toString(),
                "SUCCESS", "Priority=" + saved.getPriority() + " Assignee=" + saved.getAssigneeEmail(), ipAddress);
        return RemediationTaskResponse.from(saved);
    }

    @Transactional
    public BulkAssignResponse bulkAssign(BulkAssignRequest request, UserAccount actor, String ipAddress) {
        String assignee = normalizeAndValidateAssignee(request.assigneeEmail());
        String notes = (request.notes() == null || request.notes().isBlank())
                ? null : request.notes().trim();

        Set<UUID> uniqueIds = new LinkedHashSet<>(request.findingIds());
        List<Finding> findings = new ArrayList<>();
        for (UUID id : uniqueIds) {
            Finding finding = loadFinding(id);
            ensureCanModify(finding, actor);
            findings.add(finding);
        }

        Map<UUID, RemediationTask> existingMap = new HashMap<>();
        for (RemediationTask t : taskRepository.findByFindingIdIn(uniqueIds)) {
            existingMap.put(t.getFinding().getId(), t);
        }

        List<RemediationTask> toSave = new ArrayList<>(findings.size());
        for (Finding finding : findings) {
            RemediationTask existing = existingMap.get(finding.getId());
            if (existing != null) {
                existing.setAssigneeEmail(assignee);
                existing.setPriority(request.priority());
                existing.setDueDate(request.dueDate());
                if (notes != null) {
                    existing.setNotes(notes);
                }
                existing.setUpdatedBy(actor);
                toSave.add(existing);
            } else {
                toSave.add(new RemediationTask(
                        UUID.randomUUID(), finding, assignee, request.priority(), request.dueDate(), notes, actor
                ));
            }
        }
        taskRepository.saveAll(toSave);

        auditService.record(actor, "REMEDIATION_BULK_ASSIGNED", "FINDING", null,
                "SUCCESS", "Count=" + toSave.size() + " Priority=" + request.priority()
                        + " Assignee=" + assignee, ipAddress);
        return new BulkAssignResponse(toSave.size(), assignee, request.priority());
    }

    @Transactional(readOnly = true)
    public List<RemediationTaskResponse> board(UserAccount actor, boolean assignedToMeOnly) {
        boolean allVisible = actor.hasRole(RoleName.ADMIN) || actor.hasRole(RoleName.SECURITY_ANALYST);
        List<RemediationTask> tasks = allVisible
                ? taskRepository.findAllWithDetails()
                : taskRepository.findVisibleWithDetails(actor.getId(), actor.getEmail());

        if (assignedToMeOnly) {
            String email = actor.getEmail().toLowerCase();
            tasks = tasks.stream()
                    .filter(t -> t.getAssigneeEmail() != null && t.getAssigneeEmail().toLowerCase().equals(email))
                    .toList();
        }
        return tasks.stream().map(RemediationTaskResponse::from).toList();
    }

    private String normalizeAndValidateAssignee(String rawEmail) {
        if (rawEmail == null || rawEmail.isBlank()) {
            return null;
        }
        String trimmed = rawEmail.trim();
        UserAccount target = userRepository.findByEmailIgnoreCase(trimmed)
                .orElseThrow(() -> new ApiException(HttpStatus.BAD_REQUEST,
                        "Assignee '" + trimmed + "' is not a registered CyberGuard user. Select a user from the dropdown."));
        if (!target.isEnabled()) {
            throw new ApiException(HttpStatus.BAD_REQUEST,
                    "Assignee '" + target.getEmail() + "' is disabled.");
        }
        return target.getEmail();
    }

    private Finding loadFinding(UUID findingId) {
        return findingRepository.findByIdWithDetails(findingId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Finding not found."));
    }

    private void ensureCanRead(Finding finding, UserAccount actor) {
        if (actor.hasRole(RoleName.ADMIN) || actor.hasRole(RoleName.SECURITY_ANALYST)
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
        throw new ApiException(HttpStatus.FORBIDDEN, "You do not have permission to modify this finding.");
    }
}
