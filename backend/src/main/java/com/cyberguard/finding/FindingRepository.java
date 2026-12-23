package com.cyberguard.finding;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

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

    long countByStatusIn(Collection<FindingStatus> statuses);

    @Query("SELECT COUNT(f) FROM Finding f WHERE f.project.owner.id = :ownerId AND f.status IN :statuses")
    long countOwnedByStatusIn(@Param("ownerId") UUID ownerId, @Param("statuses") Collection<FindingStatus> statuses);
}
