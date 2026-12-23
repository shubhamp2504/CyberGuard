package com.cyberguard.remediation;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface RemediationTaskRepository extends JpaRepository<RemediationTask, UUID> {

    @Query("SELECT t FROM RemediationTask t JOIN FETCH t.finding f JOIN FETCH f.project p JOIN FETCH f.asset JOIN FETCH t.updatedBy WHERE f.id = :findingId")
    Optional<RemediationTask> findByFindingIdWithDetails(@Param("findingId") UUID findingId);

    @Query("SELECT t FROM RemediationTask t JOIN FETCH t.finding f JOIN FETCH f.project p JOIN FETCH f.asset JOIN FETCH t.updatedBy ORDER BY t.priority ASC, t.dueDate ASC")
    List<RemediationTask> findAllWithDetails();

    @Query("SELECT t FROM RemediationTask t JOIN FETCH t.finding f JOIN FETCH f.project p JOIN FETCH p.owner JOIN FETCH f.asset JOIN FETCH t.updatedBy WHERE p.owner.id = :ownerId ORDER BY t.priority ASC, t.dueDate ASC")
    List<RemediationTask> findOwnedWithDetails(@Param("ownerId") UUID ownerId);
}
