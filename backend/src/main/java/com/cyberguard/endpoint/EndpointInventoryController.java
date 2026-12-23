package com.cyberguard.endpoint;

import com.cyberguard.auth.AuthService;
import com.cyberguard.common.PageResponse;
import com.cyberguard.user.UserAccount;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import java.util.UUID;

@RestController
@RequestMapping("/api/v1")
public class EndpointInventoryController {

    private final EndpointInventoryService service;
    private final AuthService authService;

    public EndpointInventoryController(EndpointInventoryService service, AuthService authService) {
        this.service = service;
        this.authService = authService;
    }

    @PostMapping("/assets/{assetId}/openapi/import")
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public EndpointImportResult importOpenApi(@PathVariable UUID assetId,
                                              @Valid @RequestBody OpenApiImportRequest request,
                                              Authentication authentication,
                                              HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return service.importOpenApi(assetId, request, actor, httpRequest.getRemoteAddr());
    }

    @PostMapping("/assets/{assetId}/routes/discover")
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public EndpointImportResult discoverRoutes(@PathVariable UUID assetId,
                                               @RequestParam("file") MultipartFile file,
                                               Authentication authentication,
                                               HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return service.discoverSpringMvcRoutes(assetId, file, actor, httpRequest.getRemoteAddr());
    }

    @GetMapping("/assets/{assetId}/endpoints")
    public PageResponse<EndpointResponse> listByAsset(
            @PathVariable UUID assetId,
            @RequestParam(required = false) EndpointSourceKind sourceKind,
            @RequestParam(required = false) EndpointAuthStatus authStatus,
            @RequestParam(required = false) String search,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size,
            Authentication authentication
    ) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return service.list(actor, null, assetId, sourceKind, authStatus, search, page, size);
    }

    @GetMapping("/endpoints")
    public PageResponse<EndpointResponse> listAll(
            @RequestParam(required = false) UUID projectId,
            @RequestParam(required = false) UUID assetId,
            @RequestParam(required = false) EndpointSourceKind sourceKind,
            @RequestParam(required = false) EndpointAuthStatus authStatus,
            @RequestParam(required = false) String search,
            @RequestParam(defaultValue = "0") int page,
            @RequestParam(defaultValue = "50") int size,
            Authentication authentication
    ) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return service.list(actor, projectId, assetId, sourceKind, authStatus, search, page, size);
    }

    @GetMapping("/endpoints/summary")
    public EndpointSummaryResponse summary(Authentication authentication) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return service.summary(actor);
    }

    @DeleteMapping("/assets/{assetId}/endpoints")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public void clear(@PathVariable UUID assetId,
                      Authentication authentication,
                      HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        service.clearAssetEndpoints(assetId, actor, httpRequest.getRemoteAddr());
    }
}
