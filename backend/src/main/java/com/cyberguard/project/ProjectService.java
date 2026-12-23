package com.cyberguard.project;

import com.cyberguard.audit.AuditService;
import com.cyberguard.common.ApiException;
import com.cyberguard.common.PageResponse;
import com.cyberguard.user.RoleName;
import com.cyberguard.user.UserAccount;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Locale;
import java.util.UUID;

@Service
public class ProjectService {

    private final ProjectRepository projectRepository;
    private final AuditService auditService;

    public ProjectService(ProjectRepository projectRepository, AuditService auditService) {
        this.projectRepository = projectRepository;
        this.auditService = auditService;
    }

    @Transactional
    public ProjectResponse create(CreateProjectRequest request, UserAccount actor, String ipAddress) {
        if (actor.hasRole(RoleName.READ_ONLY) && !canMutateAnyRole(actor)) {
            throw new ApiException(HttpStatus.FORBIDDEN, "Read-only users cannot create projects.");
        }
        String trimmedName = request.name().trim();
        if (projectRepository.existsByOwnerIdAndNameIgnoreCase(actor.getId(), trimmedName)) {
            throw new ApiException(HttpStatus.CONFLICT, "You already have a project with this name.");
        }

        Project project = new Project(
                UUID.randomUUID(),
                trimmedName,
                normalizeOptional(request.description()),
                actor,
                normalizeOptional(request.repositoryReference()),
                request.environmentType()
        );
        Project saved = projectRepository.save(project);

        auditService.record(actor, "PROJECT_CREATED", "PROJECT", saved.getId().toString(),
                "SUCCESS", "Created project '" + saved.getName() + "' (" + saved.getEnvironmentType() + ")", ipAddress);
        return ProjectResponse.from(saved);
    }

    @Transactional(readOnly = true)
    public PageResponse<ProjectResponse> list(UserAccount actor, String search, int page, int size) {
        int safePage = Math.max(page, 0);
        int safeSize = Math.min(Math.max(size, 1), 100);
        Pageable pageable = PageRequest.of(safePage, safeSize, Sort.by(Sort.Direction.DESC, "createdAt"));
        String normalizedSearch = normalizeOptional(search);

        Page<Project> results;
        if (normalizedSearch == null) {
            results = canViewAllProjects(actor)
                    ? projectRepository.findAllWithOwner(pageable)
                    : projectRepository.findOwnedWithOwner(actor.getId(), pageable);
        } else {
            String pattern = "%" + normalizedSearch.toLowerCase(Locale.ROOT) + "%";
            results = canViewAllProjects(actor)
                    ? projectRepository.findAllMatching(pattern, pageable)
                    : projectRepository.findOwnedMatching(actor.getId(), pattern, pageable);
        }

        return PageResponse.from(results.map(ProjectResponse::from));
    }

    @Transactional(readOnly = true)
    public ProjectResponse get(UUID projectId, UserAccount actor) {
        Project project = findByIdOrThrow(projectId);
        ensureCanRead(project, actor);
        return ProjectResponse.from(project);
    }

    @Transactional
    public ProjectResponse update(UUID projectId, UpdateProjectRequest request, UserAccount actor, String ipAddress) {
        Project project = findByIdOrThrow(projectId);
        ensureCanModify(project, actor);

        if (request.name() != null) {
            String trimmedName = request.name().trim();
            if (trimmedName.length() < 2) {
                throw new ApiException(HttpStatus.BAD_REQUEST, "Project name must be at least 2 characters.");
            }
            if (projectRepository.existsByOwnerIdAndNameIgnoreCaseAndIdNot(
                    project.getOwner().getId(), trimmedName, project.getId())) {
                throw new ApiException(HttpStatus.CONFLICT, "A project with this name already exists for this owner.");
            }
            project.setName(trimmedName);
        }
        if (request.description() != null) {
            project.setDescription(normalizeOptional(request.description()));
        }
        if (request.repositoryReference() != null) {
            project.setRepositoryReference(normalizeOptional(request.repositoryReference()));
        }
        if (request.environmentType() != null) {
            project.setEnvironmentType(request.environmentType());
        }
        if (request.archived() != null) {
            project.setArchived(request.archived());
        }

        Project saved = projectRepository.save(project);
        auditService.record(actor, "PROJECT_UPDATED", "PROJECT", saved.getId().toString(),
                "SUCCESS", "Updated project '" + saved.getName() + "'", ipAddress);
        return ProjectResponse.from(saved);
    }

    @Transactional
    public void delete(UUID projectId, UserAccount actor, String ipAddress) {
        Project project = findByIdOrThrow(projectId);
        ensureCanModify(project, actor);

        String name = project.getName();
        projectRepository.delete(project);
        auditService.record(actor, "PROJECT_DELETED", "PROJECT", projectId.toString(),
                "SUCCESS", "Deleted project '" + name + "'", ipAddress);
    }

    private Project findByIdOrThrow(UUID projectId) {
        return projectRepository.findByIdWithOwner(projectId)
                .orElseThrow(() -> new ApiException(HttpStatus.NOT_FOUND, "Project not found."));
    }

    private boolean canViewAllProjects(UserAccount actor) {
        return actor.hasRole(RoleName.ADMIN) || actor.hasRole(RoleName.SECURITY_ANALYST);
    }

    private boolean canMutateAnyRole(UserAccount actor) {
        return actor.hasRole(RoleName.ADMIN)
                || actor.hasRole(RoleName.SECURITY_ANALYST)
                || actor.hasRole(RoleName.DEVELOPER);
    }

    private void ensureCanRead(Project project, UserAccount actor) {
        if (canViewAllProjects(actor) || project.getOwner().getId().equals(actor.getId())) {
            return;
        }
        throw new ApiException(HttpStatus.FORBIDDEN, "You do not have access to this project.");
    }

    private void ensureCanModify(Project project, UserAccount actor) {
        if (actor.hasRole(RoleName.ADMIN)) {
            return;
        }
        if (canMutateAnyRole(actor) && project.getOwner().getId().equals(actor.getId())) {
            return;
        }
        throw new ApiException(HttpStatus.FORBIDDEN, "Only the project owner or an admin can modify this project.");
    }

    private String normalizeOptional(String value) {
        if (value == null) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.isEmpty() ? null : trimmed;
    }
}
