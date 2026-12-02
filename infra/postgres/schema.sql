-- Ironcrest AI Operations Portfolio: Postgres 16 + pgvector parity schema.
-- 100% SYNTHETIC data only (fictional Ironcrest Athletic).
--
-- PARITY TEMPLATE - NOT EXECUTED. Slice E1 runs on SQLite (packages/trace_ledger).
-- These tables mirror the SQLite ledger; sop_chunks is the pgvector target for
-- Project 3. Validate against a real Postgres before relying on this file.
-- Upper bounds on telemetry numbers are enforced by the application (contracts.models and
-- packages/trace_ledger), not by this DDL.

CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS runs (
    run_id          TEXT PRIMARY KEY CHECK (run_id ~ '^(cheap|mid|frontier|routed)-[0-9a-f]{12}$'),
    tier            TEXT NOT NULL CHECK (tier IN ('cheap', 'mid', 'frontier', 'routed')),
    git_sha         TEXT NOT NULL CHECK (git_sha ~ '^([0-9a-f]{40}|unknown)$'),
    dataset_version TEXT NOT NULL CHECK (dataset_version ~ '^[0-9]{1,4}[.][0-9]{1,4}[.][0-9]{1,4}$'),
    dataset_sha256  TEXT NOT NULL CHECK (dataset_sha256 ~ '^[0-9a-f]{64}$'),
    calibration_sha256 TEXT NOT NULL CHECK (calibration_sha256 ~ '^[0-9a-f]{64}$'),
    config_hash     TEXT NOT NULL CHECK (config_hash ~ '^[0-9a-f]{64}$'),
    synthetic       BOOLEAN NOT NULL DEFAULT TRUE CHECK (synthetic),
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS spans (
    span_id                TEXT PRIMARY KEY,
    run_id                 TEXT NOT NULL REFERENCES runs (run_id),
    case_id                TEXT NOT NULL,
    name                   TEXT NOT NULL,
    kind                   TEXT NOT NULL CHECK (kind IN ('router', 'tool', 'context', 'llm', 'resilience')),
    start_ms               DOUBLE PRECISION NOT NULL,
    total_latency_ms       DOUBLE PRECISION NOT NULL,
    ttft_ms                DOUBLE PRECISION,
    tokens_per_sec         DOUBLE PRECISION,
    prompt_cache_hit       BOOLEAN,
    cached_tokens          INTEGER NOT NULL DEFAULT 0,
    cache_cost_savings_usd NUMERIC(14, 10) NOT NULL DEFAULT 0,
    input_tokens           INTEGER NOT NULL DEFAULT 0,
    output_tokens          INTEGER NOT NULL DEFAULT 0,
    cost_usd               NUMERIC(14, 10) NOT NULL DEFAULT 0,
    attributes             JSONB NOT NULL DEFAULT '{}'::jsonb,
    -- Mirrors trace_ledger.SPAN_ATTRIBUTE_ALLOWLIST (fail closed): only allowlisted keys may
    -- appear. Attribute and metadata values, span ids, case ids and span names are checked by
    -- the application layer (packages/trace_ledger), not by this schema.
    CONSTRAINT spans_attribute_allowlist CHECK (
        jsonb_typeof(attributes) = 'object'
        AND (attributes - ARRAY['ok', 'dedup', 'error_code', 'served_by', 'total_tokens', 'truncated', 'visible_output_tokens']) = '{}'::jsonb
    )
);
CREATE INDEX IF NOT EXISTS spans_run_case ON spans (run_id, case_id);

CREATE TABLE IF NOT EXISTS outcomes (
    run_id  TEXT NOT NULL REFERENCES runs (run_id),
    case_id TEXT NOT NULL,
    success BOOLEAN NOT NULL,
    PRIMARY KEY (run_id, case_id)
);

-- Project 3 target: ACL-aware retrieval over SOP chunks.
CREATE TABLE IF NOT EXISTS sop_chunks (
    chunk_id      TEXT PRIMARY KEY,
    doc_id        TEXT NOT NULL,
    family_id     TEXT NOT NULL,
    version       INTEGER NOT NULL,
    status        TEXT NOT NULL CHECK (status IN ('active', 'superseded')),
    allowed_roles TEXT[] NOT NULL,
    restricted    BOOLEAN NOT NULL DEFAULT FALSE,
    body          TEXT NOT NULL,
    embedding     vector(384),
    synthetic     BOOLEAN NOT NULL DEFAULT TRUE CHECK (synthetic)
);
CREATE INDEX IF NOT EXISTS sop_chunks_embedding
    ON sop_chunks USING hnsw (embedding vector_cosine_ops);
CREATE INDEX IF NOT EXISTS sop_chunks_roles ON sop_chunks USING gin (allowed_roles);
