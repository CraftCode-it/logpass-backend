-- Migration 002: Add field-level constraints to verification_requests
-- These prevent unbounded input and enforce valid ranges.

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.check_constraints
        WHERE constraint_name = 'verification_requests_min_age_check'
    ) THEN
        ALTER TABLE verification_requests
            ADD CONSTRAINT verification_requests_min_age_check
            CHECK (min_age >= 1 AND min_age <= 120);
    END IF;
END $$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.check_constraints
        WHERE constraint_name = 'verification_requests_verifier_name_len'
    ) THEN
        ALTER TABLE verification_requests
            ADD CONSTRAINT verification_requests_verifier_name_len
            CHECK (length(verifier_name) <= 64);
    END IF;
END $$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.check_constraints
        WHERE constraint_name = 'verification_requests_request_type_len'
    ) THEN
        ALTER TABLE verification_requests
            ADD CONSTRAINT verification_requests_request_type_len
            CHECK (length(request_type) <= 32);
    END IF;
END $$;
