-- LogPass MVP: verification_records schema
-- ZERO PII — only user_hash + boolean result + validity

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS verification_records (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    user_hash BYTEA NOT NULL,
    verification_type TEXT NOT NULL DEFAULT 'age_18',
    result BOOLEAN NOT NULL,

    valid_until TIMESTAMPTZ NOT NULL,

    issuer TEXT NOT NULL DEFAULT 'mock',
    issuer_signature BYTEA NOT NULL,

    commitment_hash BYTEA NOT NULL UNIQUE,
    commitment_hash_zk BYTEA NOT NULL UNIQUE,

    on_chain_tx_id TEXT,

    revoked BOOLEAN NOT NULL DEFAULT FALSE,
    revoked_at TIMESTAMPTZ,

    issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_vr_user_hash
    ON verification_records(user_hash);

CREATE INDEX IF NOT EXISTS idx_vr_user_type
    ON verification_records(user_hash, verification_type)
    WHERE revoked = FALSE;

CREATE INDEX IF NOT EXISTS idx_vr_valid
    ON verification_records(valid_until)
    WHERE revoked = FALSE;

CREATE TABLE IF NOT EXISTS api_keys (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    key_hash BYTEA NOT NULL UNIQUE,
    label TEXT NOT NULL,
    scopes TEXT[] NOT NULL DEFAULT '{}',
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Verifier requests: a verifier creates a request, wallet user fulfills it with a ZK proof
CREATE TABLE IF NOT EXISTS verification_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),

    verifier_name TEXT NOT NULL DEFAULT 'anonymous',
    request_type TEXT NOT NULL DEFAULT 'age_18',
    min_age INT NOT NULL DEFAULT 18,

    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'fulfilled', 'rejected', 'expired')),

    zk_proof TEXT,
    zk_public_inputs JSONB,
    proof_valid BOOLEAN,

    fulfilled_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() + INTERVAL '10 minutes'),

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_vreq_status
    ON verification_requests(status)
    WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS idx_vreq_expires
    ON verification_requests(expires_at)
    WHERE status = 'pending';
