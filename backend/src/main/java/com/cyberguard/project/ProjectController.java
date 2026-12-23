package com.cyberguard.project;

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
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

@RestController
@RequestMapping("/api/v1/projects")
public class ProjectController {

    private final ProjectService projectService;
    private final AuthService authService;

    public ProjectController(ProjectService projectService, AuthService authService) {
        this.projectService = projectService;
        this.authService = authService;
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public ProjectResponse create(@Valid @RequestBody CreateProjectRequest request,
                                  Authentication authentication,
                                  HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return projectService.create(request, actor, httpRequest.getRemoteAddr());
    }

    @GetMapping
    public PageResponse<ProjectResponse> list(@RequestParam(required = false) String search,
                                              @RequestParam(defaultValue = "0") int page,
                                              @RequestParam(defaultValue = "20") int size,
                                              Authentication authentication) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return projectService.list(actor, search, page, size);
    }

    @GetMapping("/{projectId}")
    public ProjectResponse get(@PathVariable UUID projectId, Authentication authentication) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return projectService.get(projectId, actor);
    }

    @PatchMapping("/{projectId}")
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public ProjectResponse update(@PathVariable UUID projectId,
                                  @Valid @RequestBody UpdateProjectRequest request,
                                  Authentication authentication,
                                  HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        return projectService.update(projectId, request, actor, httpRequest.getRemoteAddr());
    }

    @DeleteMapping("/{projectId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @PreAuthorize("hasAnyRole('ADMIN', 'SECURITY_ANALYST', 'DEVELOPER')")
    public void delete(@PathVariable UUID projectId,
                       Authentication authentication,
                       HttpServletRequest httpRequest) {
        UserAccount actor = authService.getCurrentUser(authentication);
        projectService.delete(projectId, actor, httpRequest.getRemoteAddr());
    }
}
