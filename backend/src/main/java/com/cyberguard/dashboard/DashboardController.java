package com.cyberguard.dashboard;

import com.cyberguard.asset.AssetRepository;
import com.cyberguard.asset.AuthorisationStatus;
import com.cyberguard.auth.AuthService;
import com.cyberguard.project.ProjectRepository;
import com.cyberguard.user.RoleName;
import com.cyberguard.user.UserAccount;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/v1/dashboard")
public class DashboardController {

    private final ProjectRepository projectRepository;
    private final AssetRepository assetRepository;
    private final AuthService authService;

    public DashboardController(ProjectRepository projectRepository,
                               AssetRepository assetRepository,
                               AuthService authService) {
        this.projectRepository = projectRepository;
        this.assetRepository = assetRepository;
        this.authService = authService;
    }

    @GetMapping("/summary")
    public DashboardSummaryResponse summary(Authentication authentication) {
        UserAccount actor = authService.getCurrentUser(authentication);
        boolean allVisible = actor.hasRole(RoleName.ADMIN) || actor.hasRole(RoleName.SECURITY_ANALYST);
        long projectCount = allVisible
                ? projectRepository.count()
                : projectRepository.countByOwnerId(actor.getId());
        long authorisedAssets = allVisible
                ? assetRepository.countByAuthorisationStatus(AuthorisationStatus.AUTHORISED)
                : assetRepository.countByProjectOwnerIdAndAuthorisationStatus(
                        actor.getId(), AuthorisationStatus.AUTHORISED);

        return new DashboardSummaryResponse(
                projectCount,
                authorisedAssets,
                0L,
                0L,
                allVisible ? "All projects visible" : "Owned projects only",
                List.of(
                        "Phase 1 active: Authentication, RBAC, CSRF, audit events, and project management.",
                        "Phase 2 active: Assets, multi-module hierarchy, authorisation records, SSRF guard, and staging allowlist.",
                        "Phase 3 upcoming: Source-code, secrets (Gitleaks), SCA/SBOM (Trivy), and Semgrep scanning."
                )
        );
    }
}
