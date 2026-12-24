package com.cyberguard.threat;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface ThreatFeedSyncRepository extends JpaRepository<ThreatFeedSync, UUID> {

    Optional<ThreatFeedSync> findTopByOrderBySyncedAtDesc();
}
