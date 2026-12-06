package com.avinash.auth.service.domain;

import com.avinash.auth.service.domain.Enums.UserStatus;
import jakarta.persistence.CollectionTable;
import jakarta.persistence.Column;
import jakarta.persistence.ElementCollection;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.Table;

import java.time.Instant;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

@Entity
@Table(name = "users")
public class User {

    public static final String ROLE_USER = "USER";

    @Id
    private UUID id;
    private String username;
    private String email;
    private String phone;
    private boolean emailVerified;
    private boolean phoneVerified;

    @Enumerated(EnumType.STRING)
    private UserStatus status;

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "user_roles", joinColumns = @JoinColumn(name = "user_id"))
    @Column(name = "role")
    private Set<String> roles = new HashSet<>();

    private Instant createdAt;
    private Instant updatedAt;

    protected User() {}

    public static User create(String email, String username, boolean emailVerified, Instant now) {
        User u = new User();
        u.id = UUID.randomUUID();
        u.email = email;
        u.username = username;
        u.emailVerified = emailVerified;
        u.status = UserStatus.ACTIVE;
        u.roles.add(ROLE_USER);
        u.createdAt = now;
        u.updatedAt = now;
        return u;
    }

    public void markEmailVerified(Instant now) {
        if (!emailVerified) {
            emailVerified = true;
            updatedAt = now;
        }
    }

    public boolean isActive() {
        return status == UserStatus.ACTIVE;
    }

    public UUID getId() { return id; }
    public String getUsername() { return username; }
    public String getEmail() { return email; }
    public String getPhone() { return phone; }
    public boolean isEmailVerified() { return emailVerified; }
    public boolean isPhoneVerified() { return phoneVerified; }
    public UserStatus getStatus() { return status; }
    public Set<String> getRoles() { return Collections.unmodifiableSet(roles); }
    public Instant getCreatedAt() { return createdAt; }
}
