package com.avinash.auth.service.web.dto;

import com.avinash.auth.service.domain.User;

import java.time.Instant;
import java.util.Set;
import java.util.UUID;

public record UserResponse(UUID id, String username, String email, boolean emailVerified,
                           String phone, boolean phoneVerified, Set<String> roles, Instant createdAt) {

    public static UserResponse from(User u) {
        return new UserResponse(u.getId(), u.getUsername(), u.getEmail(), u.isEmailVerified(),
                u.getPhone(), u.isPhoneVerified(), Set.copyOf(u.getRoles()), u.getCreatedAt());
    }
}
