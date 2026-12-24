package com.cyberguard.endpoint;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;
import java.util.UUID;

public interface EndpointEntryRepository extends JpaRepository<EndpointEntry, UUID>,
        JpaSpecificationExecutor<EndpointEntry> {

    Optional<EndpointEntry> findByAssetIdAndSourceKindAndHttpMethodAndPath(
            UUID assetId, EndpointSourceKind sourceKind, String httpMethod, String path);

    @Modifying
    @Query("DELETE FROM EndpointEntry e WHERE e.asset.id = :assetId")
    void deleteByAssetId(@Param("assetId") UUID assetId);

    long countBySourceKind(EndpointSourceKind sourceKind);
    long countByAuthStatus(EndpointAuthStatus authStatus);

    @Query("SELECT COUNT(e) FROM EndpointEntry e WHERE e.reviewFlags LIKE '%BOLA_MANUAL_REVIEW%'")
    long countBolaReview();

    @Query("SELECT COUNT(e) FROM EndpointEntry e WHERE e.authStatus IN (com.cyberguard.endpoint.EndpointAuthStatus.MISSING, com.cyberguard.endpoint.EndpointAuthStatus.ANON_OR_PUBLIC) OR e.reviewFlags LIKE '%BOLA_MANUAL_REVIEW%'")
    long countAccessReview();

    @Query("SELECT COUNT(e) FROM EndpointEntry e WHERE e.project.owner.id = :ownerId AND (e.authStatus IN (com.cyberguard.endpoint.EndpointAuthStatus.MISSING, com.cyberguard.endpoint.EndpointAuthStatus.ANON_OR_PUBLIC) OR e.reviewFlags LIKE '%BOLA_MANUAL_REVIEW%')")
    long countOwnedAccessReview(@Param("ownerId") UUID ownerId);

    @Query("SELECT COUNT(e) FROM EndpointEntry e WHERE e.reviewFlags LIKE '%HDIV_EXEMPTION%'")
    long countHdivExemption();

    @Query("SELECT COUNT(e) FROM EndpointEntry e WHERE e.project.owner.id = :ownerId")
    long countOwned(@Param("ownerId") UUID ownerId);

    @Query("SELECT COUNT(e) FROM EndpointEntry e WHERE e.project.owner.id = :ownerId AND e.sourceKind = :kind")
    long countOwnedBySourceKind(@Param("ownerId") UUID ownerId, @Param("kind") EndpointSourceKind kind);

    @Query("SELECT COUNT(e) FROM EndpointEntry e WHERE e.project.owner.id = :ownerId AND e.authStatus = :status")
    long countOwnedByAuthStatus(@Param("ownerId") UUID ownerId, @Param("status") EndpointAuthStatus status);

    @Query("SELECT COUNT(e) FROM EndpointEntry e WHERE e.project.owner.id = :ownerId AND e.reviewFlags LIKE '%BOLA_MANUAL_REVIEW%'")
    long countOwnedBolaReview(@Param("ownerId") UUID ownerId);

    @Query("SELECT COUNT(e) FROM EndpointEntry e WHERE e.project.owner.id = :ownerId AND e.reviewFlags LIKE '%HDIV_EXEMPTION%'")
    long countOwnedHdivExemption(@Param("ownerId") UUID ownerId);

    long countByProjectId(UUID projectId);

    long countByProjectIdAndAuthStatus(UUID projectId, EndpointAuthStatus status);

    @Query("SELECT COUNT(e) FROM EndpointEntry e WHERE e.project.id = :projectId AND e.reviewFlags LIKE '%BOLA_MANUAL_REVIEW%'")
    long countBolaReviewByProjectId(@Param("projectId") UUID projectId);
}
