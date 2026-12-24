package com.cyberguard.finding;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface FindingRepository extends JpaRepository<Finding, UUID>, JpaSpecificationExecutor<Finding> {

    Optional<Finding> findByAssetIdAndFingerprint(UUID assetId, String fingerprint);

    @Query("SELECT f FROM Finding f JOIN FETCH f.project p JOIN FETCH p.owner JOIN FETCH f.asset WHERE f.id = :id")
    Optional<Finding> findByIdWithDetails(@Param("id") UUID id);

    Page<Finding> findByScanJobIdOrderByCreatedAtDesc(UUID scanJobId, Pageable pageable);

    List<Finding> findByScanJobId(UUID scanJobId);

    List<Finding> findByAssetId(UUID assetId);

    List<Finding> findByProjectIdAndStatusIn(UUID projectId, Collection<FindingStatus> statuses);

    long countByStatusIn(Collection<FindingStatus> statuses);

    @Query("SELECT COUNT(f) FROM Finding f WHERE f.project.owner.id = :ownerId")
    long countOwned(@Param("ownerId") UUID ownerId);

    @Query("SELECT COUNT(f) FROM Finding f WHERE f.project.owner.id = :ownerId AND f.status IN :statuses")
    long countOwnedByStatusIn(@Param("ownerId") UUID ownerId, @Param("statuses") Collection<FindingStatus> statuses);

    @Query("SELECT f.severity, COUNT(f) FROM Finding f WHERE f.status IN :statuses GROUP BY f.severity")
    List<Object[]> countOpenGroupedBySeverity(@Param("statuses") Collection<FindingStatus> statuses);

    @Query("SELECT f.severity, COUNT(f) FROM Finding f WHERE f.project.owner.id = :ownerId AND f.status IN :statuses GROUP BY f.severity")
    List<Object[]> countOwnedOpenGroupedBySeverity(@Param("ownerId") UUID ownerId, @Param("statuses") Collection<FindingStatus> statuses);

    @Query("SELECT f.status, COUNT(f) FROM Finding f GROUP BY f.status")
    List<Object[]> countGroupedByStatus();

    @Query("SELECT f.status, COUNT(f) FROM Finding f WHERE f.project.owner.id = :ownerId GROUP BY f.status")
    List<Object[]> countOwnedGroupedByStatus(@Param("ownerId") UUID ownerId);

    @Query("SELECT f.category, COUNT(f) FROM Finding f WHERE f.status IN :statuses GROUP BY f.category ORDER BY COUNT(f) DESC")
    List<Object[]> countOpenGroupedByCategory(@Param("statuses") Collection<FindingStatus> statuses);

    @Query("SELECT f.category, COUNT(f) FROM Finding f WHERE f.project.owner.id = :ownerId AND f.status IN :statuses GROUP BY f.category ORDER BY COUNT(f) DESC")
    List<Object[]> countOwnedOpenGroupedByCategory(@Param("ownerId") UUID ownerId, @Param("statuses") Collection<FindingStatus> statuses);

    @Query("SELECT f.ruleId, COUNT(f) FROM Finding f WHERE f.status IN :statuses GROUP BY f.ruleId")
    List<Object[]> countOpenGroupedByRuleId(@Param("statuses") Collection<FindingStatus> statuses);

    @Query("SELECT f.ruleId, COUNT(f) FROM Finding f WHERE f.project.owner.id = :ownerId AND f.status IN :statuses GROUP BY f.ruleId")
    List<Object[]> countOwnedOpenGroupedByRuleId(@Param("ownerId") UUID ownerId, @Param("statuses") Collection<FindingStatus> statuses);

    @Query("SELECT f FROM Finding f JOIN FETCH f.project JOIN FETCH f.asset WHERE f.status IN :statuses ORDER BY CASE f.severity WHEN com.cyberguard.finding.FindingSeverity.CRITICAL THEN 0 WHEN com.cyberguard.finding.FindingSeverity.HIGH THEN 1 WHEN com.cyberguard.finding.FindingSeverity.MEDIUM THEN 2 WHEN com.cyberguard.finding.FindingSeverity.LOW THEN 3 ELSE 4 END ASC, f.lastSeenAt DESC")
    List<Finding> findTopOpenPriority(@Param("statuses") Collection<FindingStatus> statuses, Pageable pageable);

    @Query("SELECT f FROM Finding f JOIN FETCH f.project p JOIN FETCH f.asset WHERE p.owner.id = :ownerId AND f.status IN :statuses ORDER BY CASE f.severity WHEN com.cyberguard.finding.FindingSeverity.CRITICAL THEN 0 WHEN com.cyberguard.finding.FindingSeverity.HIGH THEN 1 WHEN com.cyberguard.finding.FindingSeverity.MEDIUM THEN 2 WHEN com.cyberguard.finding.FindingSeverity.LOW THEN 3 ELSE 4 END ASC, f.lastSeenAt DESC")
    List<Finding> findOwnedTopOpenPriority(@Param("ownerId") UUID ownerId, @Param("statuses") Collection<FindingStatus> statuses, Pageable pageable);

    @Query("SELECT f.scanJob.id, COUNT(f) FROM Finding f WHERE f.scanJob.id IN :scanIds GROUP BY f.scanJob.id")
    List<Object[]> countByScanJobIds(@Param("scanIds") Collection<UUID> scanIds);

    @Query("SELECT f.id, f.severity, f.firstSeenAt FROM Finding f WHERE f.status IN :statuses")
    List<Object[]> findOpenSlaSnapshot(@Param("statuses") Collection<FindingStatus> statuses);

    @Query("SELECT f.id, f.severity, f.firstSeenAt FROM Finding f WHERE f.project.owner.id = :ownerId AND f.status IN :statuses")
    List<Object[]> findOwnedOpenSlaSnapshot(@Param("ownerId") UUID ownerId, @Param("statuses") Collection<FindingStatus> statuses);

    @Query("SELECT f.firstSeenAt, f.updatedAt FROM Finding f WHERE f.status = :status")
    List<Object[]> findTimingSnapshotByStatus(@Param("status") FindingStatus status);

    @Query("SELECT f.firstSeenAt, f.updatedAt FROM Finding f WHERE f.project.owner.id = :ownerId AND f.status = :status")
    List<Object[]> findOwnedTimingSnapshotByStatus(@Param("ownerId") UUID ownerId, @Param("status") FindingStatus status);

    @Query("SELECT f.firstSeenAt FROM Finding f WHERE f.firstSeenAt >= :since")
    List<Instant> findFirstSeenSince(@Param("since") Instant since);

    @Query("SELECT f.firstSeenAt FROM Finding f WHERE f.project.owner.id = :ownerId AND f.firstSeenAt >= :since")
    List<Instant> findOwnedFirstSeenSince(@Param("ownerId") UUID ownerId, @Param("since") Instant since);

    @Query("SELECT f.updatedAt FROM Finding f WHERE f.status = :status AND f.updatedAt >= :since")
    List<Instant> findUpdatedSinceByStatus(@Param("status") FindingStatus status, @Param("since") Instant since);

    @Query("SELECT f.updatedAt FROM Finding f WHERE f.project.owner.id = :ownerId AND f.status = :status AND f.updatedAt >= :since")
    List<Instant> findOwnedUpdatedSinceByStatus(@Param("ownerId") UUID ownerId, @Param("status") FindingStatus status, @Param("since") Instant since);
}
