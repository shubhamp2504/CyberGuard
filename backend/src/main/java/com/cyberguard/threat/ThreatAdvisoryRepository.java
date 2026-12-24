package com.cyberguard.threat;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;

import java.time.LocalDate;
import java.util.List;

public interface ThreatAdvisoryRepository extends JpaRepository<ThreatAdvisory, String>,
        JpaSpecificationExecutor<ThreatAdvisory> {

    long countByStackMatchedTrue();

    long countByKnownRansomwareUseTrue();

    long countByDateAddedGreaterThanEqual(LocalDate since);

    List<ThreatAdvisory> findTop6ByStackMatchedTrueOrderByDateAddedDescCveIdDesc();

    Page<ThreatAdvisory> findAllByOrderByDateAddedDescCveIdDesc(Pageable pageable);
}
