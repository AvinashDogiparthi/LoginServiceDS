package com.avinash.auth.service.repository;

import com.avinash.auth.service.domain.Enums.CodeType;
import com.avinash.auth.service.domain.VerificationCode;
import org.springframework.data.jpa.repository.JpaRepository;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

public interface VerificationCodeRepository extends JpaRepository<VerificationCode, UUID> {

    long countByTargetAndTypeAndCreatedAtAfter(String target, CodeType type, Instant after);

    Optional<VerificationCode> findFirstByTargetAndTypeAndConsumedAtIsNullOrderByCreatedAtDesc(String target, CodeType type);
}
