-- Code Doctor PostgreSQL Initialization Schema
-- Parameterized queries are used by all services; this schema defines tables and indexes.

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    github_user_id BIGINT UNIQUE NOT NULL,
    username VARCHAR(100) NOT NULL,
    avatar_url TEXT,
    encrypted_github_token TEXT NOT NULL,
    token_scopes VARCHAR(255) DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_token_hash VARCHAR(128) UNIQUE NOT NULL,
    csrf_token VARCHAR(128) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(session_token_hash);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS scans (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    github_user_id BIGINT NOT NULL,
    repo_full_name VARCHAR(255) NOT NULL,
    repo_url TEXT NOT NULL,
    commit_sha VARCHAR(64),
    status VARCHAR(32) NOT NULL DEFAULT 'queued',
    error_message TEXT,
    dependency_scan_status VARCHAR(32) NOT NULL DEFAULT 'ok',
    dependency_scan_error TEXT,
    has_security_access BOOLEAN NOT NULL DEFAULT FALSE,
    is_cached_hit BOOLEAN NOT NULL DEFAULT FALSE,
    rules_version VARCHAR(32) NOT NULL DEFAULT 'v1',
    profile_health_batch_id UUID,
    summary_counts JSONB NOT NULL DEFAULT '{"critical":0,"high":0,"medium":0,"low":0}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_scans_user_created ON scans(user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_scans_cache ON scans(repo_full_name, commit_sha, rules_version, status);
CREATE INDEX IF NOT EXISTS idx_scans_batch ON scans(profile_health_batch_id);

CREATE TABLE IF NOT EXISTS findings (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    fingerprint VARCHAR(128) NOT NULL,
    scanners JSONB NOT NULL DEFAULT '[]'::jsonb,
    category VARCHAR(64) NOT NULL,
    is_security BOOLEAN NOT NULL DEFAULT FALSE,
    rule_id VARCHAR(255) NOT NULL,
    severity VARCHAR(16) NOT NULL,
    file_path TEXT NOT NULL,
    start_line INT NOT NULL,
    end_line INT NOT NULL,
    snippet TEXT NOT NULL,
    redacted_secret_preview TEXT,
    cwe VARCHAR(64),
    title VARCHAR(255) NOT NULL,
    scanner_message TEXT NOT NULL,
    -- AI verification fields
    ai_status VARCHAR(32) NOT NULL DEFAULT 'pending',
    is_real_bug BOOLEAN,
    confidence DOUBLE PRECISION,
    ai_severity VARCHAR(16),
    explanation TEXT,
    impact TEXT,
    hint TEXT,
    suggested_fix TEXT,
    -- Learning & feedback fields
    not_a_bug BOOLEAN NOT NULL DEFAULT FALSE,
    not_a_bug_reason TEXT,
    recheck_count INT NOT NULL DEFAULT 0,
    last_recheck_still_detected BOOLEAN,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_fingerprint ON findings(fingerprint);

CREATE TABLE IF NOT EXISTS profile_health_reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    github_user_id BIGINT NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'queued',
    repo_list JSONB NOT NULL DEFAULT '[]'::jsonb,
    completed_repos INT NOT NULL DEFAULT 0,
    total_repos INT NOT NULL DEFAULT 0,
    aggregate_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    completed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_health_user_created ON profile_health_reports(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_user_id UUID,
    actor_github_id BIGINT,
    service_name VARCHAR(64) NOT NULL,
    action VARCHAR(100) NOT NULL,
    target_resource TEXT,
    outcome VARCHAR(32) NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_logs(created_at DESC);
