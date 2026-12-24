package com.cyberguard.releasegate;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface SonarQubeSnapshotRepository extends JpaRepository<SonarQubeSnapshot, UUID> {
    Optional<SonarQubeSnapshot> findTopByProjectIdOrderBySyncedAtDesc(UUID projectId);
}
