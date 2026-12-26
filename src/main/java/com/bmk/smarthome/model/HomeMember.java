package com.bmk.smarthome.model;



import jakarta.persistence.*;
import lombok.Data;

@Data
@Entity
@Table(name = "home_members")
public class HomeMember {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private Long homeId;
    private Long userId;
    private String role;   // ADMIN, MEMBER
    private String status; // PENDING, APPROVED, REVOKED
}