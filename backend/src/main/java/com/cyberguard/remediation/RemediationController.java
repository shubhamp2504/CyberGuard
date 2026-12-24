package com.cyberguard.remediation;

import com.cyberguard.auth.AuthService;
import com.cyberguard.user.UserAccount;
import com.cyberguard.user.UserResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1")
public class RemediationController {

    private final RemediationService service;
    private final AuthService authService;

    public RemediationController(RemediationService service, AuthService authService) {
        this.service = service;
        this.authService = authService;
    }

    @GetMapping("/users/assignable")
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public List<UserResponse> assignableUsers() {
        return service.assignableUsers();
    }

    @GetMapping("/findings/{findingId}/comments")
    public List<CommentResponse> listComments(@PathVariable UUID findingId, Authentication authentication) {
        return service.listComments(findingId, authService.getCurrentUser(authentication));
    }

    @PostMapping("/findings/{findingId}/comments")
    @ResponseStatus(HttpStatus.CREATED)
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public CommentResponse addComment(@PathVariable UUID findingId,
                                      @Valid @RequestBody CommentRequest request,
                                      Authentication authentication,
                                      HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return service.addComment(findingId, request, actor, httpRequest.getRemoteAddr());
    }

    @GetMapping("/findings/{findingId}/remediation")
    public ResponseEntity<RemediationTaskResponse> getTask(@PathVariable UUID findingId,
                                                           Authentication authentication) {
        RemediationTaskResponse task = service.getTask(findingId, authService.getCurrentUser(authentication));
        return task == null ? ResponseEntity.noContent().build() : ResponseEntity.ok(task);
    }

    @PostMapping("/findings/{findingId}/remediation")
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public RemediationTaskResponse upsertTask(@PathVariable UUID findingId,
                                              @Valid @RequestBody UpsertRemediationRequest request,
                                              Authentication authentication,
                                              HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return service.upsertTask(findingId, request, actor, httpRequest.getRemoteAddr());
    }

    @PostMapping("/remediation/bulk-assign")
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public BulkAssignResponse bulkAssign(@Valid @RequestBody BulkAssignRequest request,
                                         Authentication authentication,
                                         HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return service.bulkAssign(request, actor, httpRequest.getRemoteAddr());
    }

    @GetMapping("/remediation/board")
    public List<RemediationTaskResponse> board(
            @RequestParam(defaultValue = "false") boolean assignedToMe,
            Authentication authentication
    ) {
        return service.board(authService.getCurrentUser(authentication), assignedToMe);
    }
}
