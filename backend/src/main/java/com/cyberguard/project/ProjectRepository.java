package com.cyberguard.project;

import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.UUID;

public interface ProjectRepository extends JpaRepository<Project, UUID> {

    boolean existsByOwnerIdAndNameIgnoreCase(UUID ownerId, String name);

    boolean existsByOwnerIdAndNameIgnoreCaseAndIdNot(UUID ownerId, String name, UUID id);

    long countByOwnerId(UUID ownerId);

    @Query(value = "SELECT p FROM Project p JOIN FETCH p.owner",
            countQuery = "SELECT COUNT(p) FROM Project p")
    Page<Project> findAllWithOwner(Pageable pageable);

    @Query(value = "SELECT p FROM Project p JOIN FETCH p.owner WHERE p.owner.id = :ownerId",
            countQuery = "SELECT COUNT(p) FROM Project p WHERE p.owner.id = :ownerId")
    Page<Project> findOwnedWithOwner(@Param("ownerId") UUID ownerId, Pageable pageable);

    @Query(value = """
            SELECT p FROM Project p
            JOIN FETCH p.owner
            WHERE LOWER(p.name) LIKE :pattern
               OR LOWER(COALESCE(p.description, '')) LIKE :pattern
            """,
            countQuery = """
            SELECT COUNT(p) FROM Project p
            WHERE LOWER(p.name) LIKE :pattern
               OR LOWER(COALESCE(p.description, '')) LIKE :pattern
            """)
    Page<Project> findAllMatching(@Param("pattern") String pattern, Pageable pageable);

    @Query(value = """
            SELECT p FROM Project p
            JOIN FETCH p.owner
            WHERE p.owner.id = :ownerId
              AND (LOWER(p.name) LIKE :pattern
                   OR LOWER(COALESCE(p.description, '')) LIKE :pattern)
            """,
            countQuery = """
            SELECT COUNT(p) FROM Project p
            WHERE p.owner.id = :ownerId
              AND (LOWER(p.name) LIKE :pattern
                   OR LOWER(COALESCE(p.description, '')) LIKE :pattern)
            """)
    Page<Project> findOwnedMatching(@Param("ownerId") UUID ownerId,
                                    @Param("pattern") String pattern,
                                    Pageable pageable);

    @Query("SELECT p FROM Project p JOIN FETCH p.owner WHERE p.id = :id")
    java.util.Optional<Project> findByIdWithOwner(@Param("id") UUID id);
}
