package com.cyberguard.finding;

import com.cyberguard.auth.AuthService;
import com.cyberguard.common.PageResponse;
import com.cyberguard.user.UserAccount;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/findings")
public class FindingController {

    private final FindingService findingService;
    private final AuthService authService;

    public FindingController(FindingService findingService, AuthService authService) {
        this.findingService = findingService;
        this.authService = authService;
    }

    @GetMapping
    public PageResponse<FindingResponse> list(
            @RequestParam(required = false) UUID projectId,
            @RequestParam(required = false) UUID assetId,
            @RequestParam(required = false) UUID scanJobId,
            @RequestParam(required = false) FindingSeverity severity,
            @RequestParam(required = false) FindingStatus status,
            @RequestParam(required = false) String category,
            @RequestParam(required = false) String toolName,
            @RequestParam(required = false) String rule,
            @RequestParam(required = false) String path,
            @RequestParam(required = false) Boolean assignedToMe,
            @RequestParam(required = false) Boolean unassignedOnly,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "25") int size,
            Authentication authentication
    ) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return findingService.list(actor, projectId, assetId, scanJobId, severity, status,
                category, toolName, rule, path, assignedToMe, unassignedOnly, page, size);
    }

    @GetMapping("/{findingId}")
    public FindingResponse get(@PathVariable UUID findingId, Authentication authentication) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return findingService.get(findingId, actor);
    }

    @PatchMapping("/bulk-status")
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public Map<String, Object> bulkUpdateStatus(@Valid @RequestBody BulkFindingStatusRequest request,
                                                Authentication authentication,
                                                HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return findingService.bulkUpdateStatus(request, actor, httpRequest.getRemoteAddr());
    }

    @PatchMapping("/{findingId}")
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public FindingResponse updateStatus(@PathVariable UUID findingId,
                                        @Valid @RequestBody UpdateFindingRequest request,
                                        Authentication authentication,
                                        HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return findingService.updateStatus(findingId, request, actor, httpRequest.getRemoteAddr());
    }
}
