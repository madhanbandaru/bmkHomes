package com.bmk.smarthome.repository;


import com.bmk.smarthome.model.HomeMember;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface HomeMemberRepository extends JpaRepository<HomeMember, Long> {
    List<HomeMember> findByHomeId(Long homeId);
    List<HomeMember> findAllByUserIdOrderByIdDesc(Long userId);
    Optional<HomeMember> findByHomeIdAndUserId(Long homeId, Long userId);
    long countByHomeIdAndStatus(Long homeId, String status);
}