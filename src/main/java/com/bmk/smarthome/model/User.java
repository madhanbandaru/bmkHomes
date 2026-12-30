package com.bmk.smarthome.model;
import jakarta.persistence.*;
import lombok.Data;
import java.time.LocalDateTime;

@Data
@Entity
@Table(name = "users")
public class User {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String encryptedName;
    private String encryptedEmail;

    @Column(unique = true, nullable = false)
    private String emailHash;

    @Column(nullable = false)
    private String passwordHash;

    @Column(nullable = false)
    private String gender; // MALE, FEMALE, OTHER

    private String sessionToken;
    private LocalDateTime lastActiveAt;

    private String resetOtpHash;
    private LocalDateTime resetOtpExpiresAt;
}