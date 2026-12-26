package com.bmk.smarthome.repository;

import com.bmk.smarthome.model.Home;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;

public interface HomeRepository extends JpaRepository<Home, Long> {
    Optional<Home> findByJoinCode(String joinCode);
}