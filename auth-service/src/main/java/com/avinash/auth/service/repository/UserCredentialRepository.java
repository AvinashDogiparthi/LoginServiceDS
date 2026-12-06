package com.avinash.auth.service.repository;

import com.avinash.auth.service.domain.UserCredential;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.UUID;

public interface UserCredentialRepository extends JpaRepository<UserCredential, UUID> {}
