package com.cyberguard.releasegate;

import com.cyberguard.auth.AuthService;
import com.cyberguard.user.UserAccount;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.constraints.NotBlank;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

@RestController
@RequestMapping("/api/v1/release-gate")
public class ReleaseGateController {

    private final ReleaseGateService releaseGateService;
    private final AuthService authService;

    public ReleaseGateController(ReleaseGateService releaseGateService, AuthService authService) {
        this.releaseGateService = releaseGateService;
        this.authService = authService;
    }

    @GetMapping("/projects/{projectId}")
    public ReleaseGateService.ReleaseGateReport evaluate(
            @PathVariable UUID projectId,
            Authentication authentication
    ) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return releaseGateService.evaluate(projectId, actor);
    }

    @PostMapping("/projects/{projectId}/sonarqube-sync")
    @PreAuthorize("hasAnyRole('ADMIN','SECURITY_ANALYST','DEVELOPER')")
    public ReleaseGateService.ReleaseGateReport syncSonarQube(
            @PathVariable UUID projectId,
            @RequestBody SonarSyncRequest body,
            Authentication authentication,
            HttpServletRequest request
    ) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return releaseGateService.syncSonarQube(
                projectId,
                body.sonarProjectKey(),
                body.token(),
                actor,
                request.getRemoteAddr()
        );
    }

    public record SonarSyncRequest(
            @NotBlank String sonarProjectKey,
            String token
    ) {}
}
