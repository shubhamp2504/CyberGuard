package com.cyberguard.scan;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.UUID;

public interface ScanExecutionRepository extends JpaRepository<ScanExecution, UUID> {
    List<ScanExecution> findByScanJobIdOrderByCreatedAtAsc(UUID scanJobId);
}
