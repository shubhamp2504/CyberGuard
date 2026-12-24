package com.cyberguard.asset;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface AssetRepository extends JpaRepository<Asset, UUID> {

    boolean existsByProjectIdAndNameIgnoreCase(UUID projectId, String name);

    boolean existsByProjectIdAndNameIgnoreCaseAndIdNot(UUID projectId, String name, UUID id);

    @Query("SELECT a FROM Asset a JOIN FETCH a.project p JOIN FETCH p.owner LEFT JOIN FETCH a.parentAsset WHERE p.id = :projectId ORDER BY a.createdAt ASC")
    List<Asset> findByProjectIdWithDetails(@Param("projectId") UUID projectId);

    @Query("SELECT a FROM Asset a JOIN FETCH a.project p JOIN FETCH p.owner LEFT JOIN FETCH a.parentAsset WHERE a.id = :assetId")
    Optional<Asset> findByIdWithDetails(@Param("assetId") UUID assetId);

    long countByAuthorisationStatus(AuthorisationStatus status);

    @Query("SELECT COUNT(a) FROM Asset a WHERE a.project.owner.id = :ownerId")
    long countByProjectOwnerId(@Param("ownerId") UUID ownerId);

    @Query("SELECT COUNT(a) FROM Asset a WHERE a.project.owner.id = :ownerId AND a.authorisationStatus = :status")
    long countByProjectOwnerIdAndAuthorisationStatus(@Param("ownerId") UUID ownerId,
                                                     @Param("status") AuthorisationStatus status);
}
