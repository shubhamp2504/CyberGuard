package com.cyberguard.asset;

import com.cyberguard.auth.AuthService;
import com.cyberguard.user.UserAccount;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1")
public class AssetController {

    private final AssetService assetService;
    private final AuthService authService;

    public AssetController(AssetService assetService, AuthService authService) {
        this.assetService = assetService;
        this.authService = authService;
    }

    @PostMapping("/projects/{projectId}/assets")
    @ResponseStatus(HttpStatus.CREATED)
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public AssetResponse create(@PathVariable UUID projectId,
                                @Valid @RequestBody CreateAssetRequest request,
                                Authentication authentication,
                                HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return assetService.create(projectId, request, actor, httpRequest.getRemoteAddr());
    }

    @GetMapping("/projects/{projectId}/assets")
    public List<AssetResponse> listByProject(@PathVariable UUID projectId, Authentication authentication) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return assetService.listByProject(projectId, actor);
    }

    @GetMapping("/assets/{assetId}")
    public AssetResponse get(@PathVariable UUID assetId, Authentication authentication) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return assetService.get(assetId, actor);
    }

    @PatchMapping("/assets/{assetId}")
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public AssetResponse update(@PathVariable UUID assetId,
                                @Valid @RequestBody UpdateAssetRequest request,
                                Authentication authentication,
                                HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return assetService.update(assetId, request, actor, httpRequest.getRemoteAddr());
    }

    @DeleteMapping("/assets/{assetId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public void delete(@PathVariable UUID assetId,
                       Authentication authentication,
                       HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        assetService.delete(assetId, actor, httpRequest.getRemoteAddr());
    }

    @PostMapping("/assets/{assetId}/authorisation")
    @ResponseStatus(HttpStatus.CREATED)
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public AuthorisationRecordResponse recordAuthorisation(@PathVariable UUID assetId,
                                                           @Valid @RequestBody CreateAuthorisationRequest request,
                                                           Authentication authentication,
                                                           HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return assetService.recordAuthorisation(assetId, request, actor, httpRequest.getRemoteAddr());
    }

    @GetMapping("/assets/{assetId}/authorisation")
    public List<AuthorisationRecordResponse> history(@PathVariable UUID assetId, Authentication authentication) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return assetService.listAuthorisationHistory(assetId, actor);
    }

    @PostMapping("/assets/{assetId}/safety-check")
    public SafetyCheckResponse safetyCheck(@PathVariable UUID assetId,
                                           @RequestBody(required = false) SafetyCheckRequest request,
                                           Authentication authentication,
                                           HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        String method = request != null ? request.requestedMethod() : null;
        return assetService.evaluateSafetyGate(assetId, method, actor, httpRequest.getRemoteAddr(), true);
    }
}
