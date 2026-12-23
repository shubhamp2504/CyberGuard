package com.cyberguard.dashboard;

import com.cyberguard.asset.AssetRepository;
import com.cyberguard.asset.AuthorisationStatus;
import com.cyberguard.auth.AuthService;
import com.cyberguard.finding.FindingRepository;
import com.cyberguard.finding.FindingStatus;
import com.cyberguard.project.ProjectRepository;
import com.cyberguard.scan.ScanJobRepository;
import com.cyberguard.scan.ScanStatus;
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
    private final ScanJobRepository scanJobRepository;
    private final FindingRepository findingRepository;
    private final AuthService authService;

    public DashboardController(ProjectRepository projectRepository,
                               AssetRepository assetRepository,
                               ScanJobRepository scanJobRepository,
                               FindingRepository findingRepository,
                               AuthService authService) {
        this.projectRepository = projectRepository;
        this.assetRepository = assetRepository;
        this.scanJobRepository = scanJobRepository;
        this.findingRepository = findingRepository;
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
        List<ScanStatus> doneStatuses = List.of(ScanStatus.COMPLETED, ScanStatus.PARTIAL);
        long completedScans = allVisible
                ? scanJobRepository.countByStatusIn(doneStatuses)
                : scanJobRepository.countOwnedByStatusIn(actor.getId(), doneStatuses);
        List<FindingStatus> openStatuses = List.of(FindingStatus.OPEN, FindingStatus.IN_PROGRESS, FindingStatus.REOPENED);
        long openFindings = allVisible
                ? findingRepository.countByStatusIn(openStatuses)
                : findingRepository.countOwnedByStatusIn(actor.getId(), openStatuses);

        return new DashboardSummaryResponse(
                projectCount,
                authorisedAssets,
                completedScans,
                openFindings,
                allVisible ? "All projects visible" : "Owned projects only",
                List.of(
                        "Phase 1 active: Auth, RBAC, CSRF, audit events, and project management.",
                        "Phase 2 active: Assets, monorepo hierarchy, authorisation records, SSRF guard & allowlist.",
                        "Phase 3 active: Source hygiene scanner + isolated Gitleaks/Trivy/Semgrep Docker adapters & findings.",
                        "Phase 4 upcoming: OpenAPI 3.x & Spring MVC endpoint discovery."
                )
        );
    }
}
