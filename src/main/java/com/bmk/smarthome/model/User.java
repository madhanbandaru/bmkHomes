package com.bmk.smarthome.model;
import jakarta.persistence.*;
import lombok.Data;
import java.time.LocalDateTime;

@Data
@Entity
@Table(
        name = "users",
        indexes = @Index(name = "idx_users_email_hash", columnList = "emailHash", unique = true)
)
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, columnDefinition = "TEXT")
    private String encryptedName;

    @Column(nullable = false, columnDefinition = "TEXT")
    private String encryptedEmail;

    @Column(nullable = false, unique = true)
    private String emailHash;

    @Column(name = "google_id", unique = true)
    private String googleId;

    @Column(name = "password_hash")
    private String passwordHash;

    @Column(nullable = false)
    private String gender = "OTHER";

    @Column(name = "auth_provider", nullable = false)
    private String authProvider = "LOCAL"; // LOCAL, GOOGLE, LOCAL_AND_GOOGLE

    private String sessionToken;
    private LocalDateTime lastActiveAt;

    private String resetOtpHash;
    private LocalDateTime resetOtpExpiresAt;
}