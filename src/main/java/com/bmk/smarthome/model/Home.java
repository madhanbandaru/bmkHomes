package com.bmk.smarthome.model;

import jakarta.persistence.*;
import lombok.Data;

@Data
@Entity
@Table(name = "homes")
public class Home {
    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    private String homeName;

    @Column(unique = true, nullable = false)
    private String joinCode;

    private Long adminId;

    @Column(columnDefinition = "TEXT")
    private String layoutJson;
}