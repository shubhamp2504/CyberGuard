package com.cyberguard.user;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface UserRepository extends JpaRepository<UserAccount, UUID> {
    Optional<UserAccount> findByEmailIgnoreCase(String email);

    boolean existsByEmailIgnoreCase(String email);

    List<UserAccount> findAllByEnabledTrueOrderByFullNameAscEmailAsc();

    List<UserAccount> findAllByOrderByFullNameAscEmailAsc();
}
