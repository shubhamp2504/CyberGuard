package com.cyberguard.remediation;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.UUID;

public interface FindingCommentRepository extends JpaRepository<FindingComment, UUID> {

    @Query("SELECT c FROM FindingComment c JOIN FETCH c.author WHERE c.finding.id = :findingId ORDER BY c.createdAt ASC")
    List<FindingComment> findByFindingIdWithAuthor(@Param("findingId") UUID findingId);
}
