package com.cyberguard.allowlist;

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
@RequestMapping("/api/v1/admin/allowlist")
public class AllowlistController {

    private final AllowlistService allowlistService;
    private final AuthService authService;

    public AllowlistController(AllowlistService allowlistService, AuthService authService) {
        this.allowlistService = allowlistService;
        this.authService = authService;
    }

    @GetMapping
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST')")
    public List<AllowlistEntryResponse> list() {
        return allowlistService.list();
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    @PreAuthorize("hasRole('ADMIN')")
    public AllowlistEntryResponse create(@Valid @RequestBody CreateAllowlistEntryRequest request,
                                         Authentication authentication,
                                         HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return allowlistService.create(request, actor, httpRequest.getRemoteAddr());
    }

    @PatchMapping("/{entryId}")
    @PreAuthorize("hasRole('ADMIN')")
    public AllowlistEntryResponse update(@PathVariable UUID entryId,
                                         @Valid @RequestBody UpdateAllowlistEntryRequest request,
                                         Authentication authentication,
                                         HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return allowlistService.update(entryId, request, actor, httpRequest.getRemoteAddr());
    }

    @DeleteMapping("/{entryId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @PreAuthorize("hasRole('ADMIN')")
    public void delete(@PathVariable UUID entryId,
                       Authentication authentication,
                       HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        allowlistService.delete(entryId, actor, httpRequest.getRemoteAddr());
    }
}
