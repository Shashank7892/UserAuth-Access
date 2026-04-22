package com.userSecurityandAuthorization.Security.repository;

import com.userSecurityandAuthorization.Security.user.USerEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;

@Repository
public interface UserRepository extends JpaRepository<USerEntity,Long> {

    Optional<USerEntity> findByEmail(String email);
}
