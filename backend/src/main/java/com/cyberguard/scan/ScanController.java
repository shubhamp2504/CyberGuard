package com.cyberguard.scan;

import com.cyberguard.auth.AuthService;
import com.cyberguard.common.PageResponse;
import com.cyberguard.scanner.ScannerStatusResponse;
import com.cyberguard.user.UserAccount;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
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
import org.springframework.web.multipart.MultipartFile;

import java.util.Arrays;
import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1")
public class ScanController {

    private final ScanJobService scanJobService;
    private final AuthService authService;
    private final ScanRateLimiter scanRateLimiter;

    public ScanController(ScanJobService scanJobService,
                          AuthService authService,
                          ScanRateLimiter scanRateLimiter) {
        this.scanJobService = scanJobService;
        this.authService = authService;
        this.scanRateLimiter = scanRateLimiter;
    }

    @GetMapping("/scanners/status")
    public List<ScannerStatusResponse> scannerStatuses() {
        return scanJobService.scannerStatuses();
    }

    @GetMapping("/git/branches")
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public List<String> listGitBranches(@RequestParam("repoUrl") String repoUrl) {
        return scanJobService.listGitBranches(repoUrl);
    }

    @PostMapping("/assets/{assetId}/scans/git")
    @ResponseStatus(HttpStatus.ACCEPTED)
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public ScanJobResponse gitBranchScan(@PathVariable UUID assetId,
                                         @Valid @RequestBody GitScanRequest request,
                                         Authentication authentication,
                                         HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        scanRateLimiter.checkAndRecord("scan:" + actor.getId());
        return scanJobService.launchGitScan(assetId, request, actor, httpRequest.getRemoteAddr());
    }

    @PostMapping("/assets/{assetId}/scans/upload")
    @ResponseStatus(HttpStatus.ACCEPTED)
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public ScanJobResponse uploadZipScan(@PathVariable UUID assetId,
                                         @RequestParam("file") MultipartFile file,
                                         @RequestParam(required = false) String methods,
                                         @RequestParam(required = false) String idempotencyKey,
                                         Authentication authentication,
                                         HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        scanRateLimiter.checkAndRecord("scan:" + actor.getId());
        List<String> parsedMethods = (methods == null || methods.isBlank())
                ? List.of()
                : Arrays.stream(methods.split(",")).map(String::trim).toList();
        return scanJobService.launchZipScan(assetId, file, parsedMethods, idempotencyKey, actor,
                httpRequest.getRemoteAddr());
    }

    @PostMapping("/assets/{assetId}/scans/passive-web")
    @ResponseStatus(HttpStatus.ACCEPTED)
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public ScanJobResponse passiveWebScan(@PathVariable UUID assetId,
                                          Authentication authentication,
                                          HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        scanRateLimiter.checkAndRecord("scan:" + actor.getId());
        return scanJobService.launchPassiveWebScan(assetId, actor, httpRequest.getRemoteAddr());
    }

    @PostMapping("/scans")
    @ResponseStatus(HttpStatus.ACCEPTED)
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public ScanJobResponse createLocalScan(@Valid @RequestBody CreateScanRequest request,
                                           Authentication authentication,
                                           HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        scanRateLimiter.checkAndRecord("scan:" + actor.getId());
        return scanJobService.launchLocalScan(request, actor, httpRequest.getRemoteAddr());
    }

    @GetMapping("/scans")
    public PageResponse<ScanJobResponse> list(@RequestParam(defaultValue = "0") int page,
                                              @RequestParam(defaultValue = "20") int size,
                                              Authentication authentication) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return scanJobService.list(actor, page, size);
    }

    @GetMapping("/scans/{scanId}")
    public ScanJobResponse get(@PathVariable UUID scanId, Authentication authentication) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return scanJobService.get(scanId, actor);
    }

    @PostMapping("/scans/{scanId}/cancel")
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public ScanJobResponse cancel(@PathVariable UUID scanId,
                                  Authentication authentication,
                                  HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return scanJobService.cancel(scanId, actor, httpRequest.getRemoteAddr());
    }
}
