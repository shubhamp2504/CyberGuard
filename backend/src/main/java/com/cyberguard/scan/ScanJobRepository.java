package com.cyberguard.scan;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface ScanJobRepository extends JpaRepository<ScanJob, UUID> {

    Optional<ScanJob> findByIdempotencyKey(String idempotencyKey);

    boolean existsByAssetIdAndStatusIn(UUID assetId, Collection<ScanStatus> statuses);

    @Query("SELECT s FROM ScanJob s JOIN FETCH s.project p JOIN FETCH p.owner JOIN FETCH s.asset JOIN FETCH s.requestedBy WHERE s.id = :id")
    Optional<ScanJob> findByIdWithDetails(@Param("id") UUID id);

    @Query(value = "SELECT s FROM ScanJob s JOIN FETCH s.project JOIN FETCH s.asset JOIN FETCH s.requestedBy ORDER BY s.createdAt DESC",
            countQuery = "SELECT COUNT(s) FROM ScanJob s")
    Page<ScanJob> findAllWithDetails(Pageable pageable);

    @Query(value = "SELECT s FROM ScanJob s JOIN FETCH s.project p JOIN FETCH s.asset JOIN FETCH s.requestedBy WHERE p.owner.id = :ownerId ORDER BY s.createdAt DESC",
            countQuery = "SELECT COUNT(s) FROM ScanJob s WHERE s.project.owner.id = :ownerId")
    Page<ScanJob> findOwnedWithDetails(@Param("ownerId") UUID ownerId, Pageable pageable);

    long countByStatusIn(Collection<ScanStatus> statuses);

    @Query("SELECT COUNT(s) FROM ScanJob s WHERE s.project.owner.id = :ownerId AND s.status IN :statuses")
    long countOwnedByStatusIn(@Param("ownerId") UUID ownerId, @Param("statuses") Collection<ScanStatus> statuses);

    List<ScanJob> findByAssetIdAndStatusInOrderByCreatedAtDesc(UUID assetId, Collection<ScanStatus> statuses);
}
