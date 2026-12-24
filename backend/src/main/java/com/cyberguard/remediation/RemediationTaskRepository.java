package com.cyberguard.remediation;

import com.cyberguard.finding.FindingStatus;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface RemediationTaskRepository extends JpaRepository<RemediationTask, UUID> {

    @Query("SELECT t FROM RemediationTask t JOIN FETCH t.finding f JOIN FETCH f.project p JOIN FETCH f.asset JOIN FETCH t.updatedBy WHERE f.id = :findingId")
    Optional<RemediationTask> findByFindingIdWithDetails(@Param("findingId") UUID findingId);

    @Query("SELECT t FROM RemediationTask t JOIN FETCH t.finding f WHERE f.id IN :findingIds")
    List<RemediationTask> findByFindingIdIn(@Param("findingIds") Collection<UUID> findingIds);

    @Query("SELECT CASE WHEN COUNT(t) > 0 THEN true ELSE false END FROM RemediationTask t WHERE t.finding.id = :findingId AND LOWER(t.assigneeEmail) = LOWER(:email)")
    boolean isAssignedTo(@Param("findingId") UUID findingId, @Param("email") String email);

    @Query("SELECT t FROM RemediationTask t JOIN FETCH t.finding f JOIN FETCH f.project p JOIN FETCH f.asset JOIN FETCH t.updatedBy ORDER BY t.priority ASC, t.dueDate ASC")
    List<RemediationTask> findAllWithDetails();

    @Query("SELECT t FROM RemediationTask t JOIN FETCH t.finding f JOIN FETCH f.project p JOIN FETCH p.owner JOIN FETCH f.asset JOIN FETCH t.updatedBy WHERE p.owner.id = :ownerId OR LOWER(t.assigneeEmail) = LOWER(:email) ORDER BY t.priority ASC, t.dueDate ASC")
    List<RemediationTask> findVisibleWithDetails(@Param("ownerId") UUID ownerId, @Param("email") String email);

    @Query("SELECT t.finding.id, t.dueDate FROM RemediationTask t WHERE t.dueDate IS NOT NULL AND t.finding.status IN :statuses")
    List<Object[]> findDueDatesForStatuses(@Param("statuses") Collection<FindingStatus> statuses);
}
