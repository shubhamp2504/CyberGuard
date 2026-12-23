package com.cyberguard.asset;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.UUID;

public interface AuthorisationRecordRepository extends JpaRepository<AuthorisationRecord, UUID> {

    @Query("SELECT r FROM AuthorisationRecord r JOIN FETCH r.recordedBy WHERE r.asset.id = :assetId ORDER BY r.createdAt DESC")
    List<AuthorisationRecord> findByAssetIdOrderByCreatedAtDesc(@Param("assetId") UUID assetId);
}
