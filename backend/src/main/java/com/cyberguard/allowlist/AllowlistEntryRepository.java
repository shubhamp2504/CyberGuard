package com.cyberguard.allowlist;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface AllowlistEntryRepository extends JpaRepository<AllowlistEntry, UUID> {

    @Query("SELECT COUNT(e) > 0 FROM AllowlistEntry e WHERE LOWER(e.hostOrCidr) = LOWER(:hostOrCidr)")
    boolean existsByHostOrCidrIgnoreCase(@Param("hostOrCidr") String hostOrCidr);

    @Query("SELECT e FROM AllowlistEntry e JOIN FETCH e.createdBy ORDER BY e.createdAt DESC")
    List<AllowlistEntry> findAllWithCreator();

    @Query("SELECT e FROM AllowlistEntry e JOIN FETCH e.createdBy WHERE e.id = :id")
    Optional<AllowlistEntry> findByIdWithCreator(@Param("id") UUID id);

    @Query("SELECT e FROM AllowlistEntry e WHERE e.active = true AND e.expiresAt > :now")
    List<AllowlistEntry> findActiveEntries(@Param("now") Instant now);
}
