package com.bmk.smarthome.repository;

import com.bmk.smarthome.model.User;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface UserRepository extends JpaRepository<User, Long> {
    Optional<User> findByEmailHash(String emailHash);
    Optional<User> findByGoogleId(String googleId);
    Optional<User> findBySessionToken(String sessionToken);
}