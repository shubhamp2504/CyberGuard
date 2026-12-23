package com.cyberguard.remediation;

import com.cyberguard.audit.AuditService;
import com.cyberguard.common.ApiException;
import com.cyberguard.finding.Finding;
import com.cyberguard.finding.FindingRepository;
import com.cyberguard.user.RoleName;
import com.cyberguard.user.UserAccount;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;
import java.util.UUID;

@Service
public class RemediationService {

    private final FindingRepository findingRepository;
    private final FindingCommentRepository commentRepository;
    private final RemediationTaskRepository taskRepository;
    private final AuditService auditService;

    public RemediationService(FindingRepository findingRepository,
                              FindingCommentRepository commentRepository,
                              RemediationTaskRepository taskRepository,
                              AuditService auditService) {
        this.findingRepository = findingRepository;
        this.commentRepository = commentRepository;
        this.taskRepository = taskRepository;
        this.auditService = auditService;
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

        String assignee = (request.assigneeEmail() == null || request.assigneeEmail().isBlank())
                ? null : request.assigneeEmail().trim();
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

    @Transactional(readOnly = true)
    public List<RemediationTaskResponse> board(UserAccount actor) {
        boolean allVisible = actor.hasRole(RoleName.ADMIN) || actor.hasRole(RoleName.SECURITY_ANALYST);
        List<RemediationTask> tasks = allVisible
                ? taskRepository.findAllWithDetails()
                : taskRepository.findOwnedWithDetails(actor.getId());
        return tasks.stream().map(RemediationTaskResponse::from).toList();
    }

    private Finding loadFinding(UUID findingId) {
        return findingRepository.findByIdWithDetails(findingId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Finding not found."));
    }

    private void ensureCanRead(Finding finding, UserAccount actor) {
        if (actor.hasRole(RoleName.ADMIN) || actor.hasRole(RoleName.SECURITY_ANALYST)
                || finding.getProject().getOwner().getId().equals(actor.getId())) {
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
        throw new ApiException(HttpStatus.FORBIDDEN, "You do not have permission to modify this finding.");
    }
}
