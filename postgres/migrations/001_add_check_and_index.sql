-- Migration 001: Add CHECK constraint and expires_at index to verification_requests
-- Run on existing databases that were created before these constraints were added.

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.check_constraints
        WHERE constraint_name = 'verification_requests_status_check'
    ) THEN
        ALTER TABLE verification_requests
            ADD CONSTRAINT verification_requests_status_check
            CHECK (status IN ('pending', 'fulfilled', 'rejected', 'expired'));
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS idx_vreq_expires
    ON verification_requests(expires_at)
    WHERE status = 'pending';
