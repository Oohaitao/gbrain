/**
 * Phase 2 Cognitive Sidecar Schema for the Internal Native Direct API.
 *
 * Strictly additive & idempotent (`CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF NOT EXISTS`):
 *   - Never ALTERs or directly mutates GBrain's managed-writer-guarded tables
 *     (`facts`, `pages`, `takes`, `timeline_entries`, `sources`).
 *   - Safe on both live PostgreSQL 15+ production databases and fresh PGLite brains.
 *   - Every table is strictly scoped by `(source_id, scope_tag)`.
 */

import type { BrainEngine } from '../core/engine.ts';

const INTERNAL_COGNITIVE_DDL: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS internal_memory_meta (
    source_id TEXT NOT NULL,
    fact_id BIGINT NOT NULL,
    scope_tag TEXT NOT NULL,
    domain TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    account_id TEXT,
    peer_id TEXT,
    visibility TEXT NOT NULL,
    entity_slug TEXT,
    trigger_cue TEXT,
    lesson_summary TEXT,
    evidence_strength TEXT NOT NULL DEFAULT 'standard',
    is_counterexample BOOLEAN NOT NULL DEFAULT false,
    authority_tier TEXT NOT NULL DEFAULT 'standard',
    authority_category TEXT,
    parent_fact_ids TEXT[] NOT NULL DEFAULT '{}'::text[],
    parent_slugs TEXT[] NOT NULL DEFAULT '{}'::text[],
    reconcile_action TEXT,
    superseded_ids TEXT[] NOT NULL DEFAULT '{}'::text[],
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    valid_from TIMESTAMPTZ,
    invalid_at TIMESTAMPTZ,
    invalidated_by TEXT,
    meta_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (source_id, fact_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_internal_memory_meta_scope ON internal_memory_meta (source_id, scope_tag, invalid_at)`,
  `CREATE INDEX IF NOT EXISTS idx_internal_memory_meta_entity ON internal_memory_meta (source_id, entity_slug)`,

  `CREATE TABLE IF NOT EXISTS internal_temporal_edges (
    id UUID PRIMARY KEY,
    source_id TEXT NOT NULL,
    scope_tag TEXT NOT NULL,
    domain TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    account_id TEXT,
    visibility TEXT NOT NULL,
    from_ref TEXT NOT NULL,
    to_ref TEXT NOT NULL,
    edge_type TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    provenance TEXT NOT NULL DEFAULT '',
    fact_id BIGINT,
    valid_from TIMESTAMPTZ NOT NULL DEFAULT now(),
    invalid_at TIMESTAMPTZ,
    ingested_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    superseded_by UUID,
    meta_json JSONB NOT NULL DEFAULT '{}'::jsonb
  )`,
  `CREATE INDEX IF NOT EXISTS idx_internal_temporal_edges_scope ON internal_temporal_edges (source_id, scope_tag, from_ref, invalid_at)`,
  `CREATE INDEX IF NOT EXISTS idx_internal_temporal_edges_fact ON internal_temporal_edges (source_id, fact_id)`,

  `CREATE TABLE IF NOT EXISTS internal_mental_models (
    id UUID PRIMARY KEY,
    source_id TEXT NOT NULL,
    scope_tag TEXT NOT NULL,
    domain TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    account_id TEXT,
    peer_id TEXT,
    visibility TEXT NOT NULL,
    topic TEXT NOT NULL,
    prior_view TEXT NOT NULL DEFAULT '',
    current_view TEXT NOT NULL DEFAULT '',
    causal_links JSONB NOT NULL DEFAULT '[]'::jsonb,
    supporting_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    counterexample_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    validity_boundary TEXT NOT NULL DEFAULT '',
    invalidation_conditions JSONB NOT NULL DEFAULT '[]'::jsonb,
    version INTEGER NOT NULL DEFAULT 1,
    stale BOOLEAN NOT NULL DEFAULT false,
    stale_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source_id, scope_tag, topic)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_internal_mental_models_scope ON internal_mental_models (source_id, scope_tag, updated_at DESC)`,

  `CREATE TABLE IF NOT EXISTS internal_mental_model_versions (
    id BIGSERIAL PRIMARY KEY,
    model_id UUID NOT NULL REFERENCES internal_mental_models(id) ON DELETE CASCADE,
    source_id TEXT NOT NULL,
    scope_tag TEXT NOT NULL,
    topic TEXT NOT NULL,
    version INTEGER NOT NULL,
    prior_view TEXT NOT NULL DEFAULT '',
    current_view TEXT NOT NULL DEFAULT '',
    causal_links JSONB NOT NULL DEFAULT '[]'::jsonb,
    supporting_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    counterexample_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    validity_boundary TEXT NOT NULL DEFAULT '',
    invalidation_conditions JSONB NOT NULL DEFAULT '[]'::jsonb,
    trigger_event TEXT NOT NULL DEFAULT '',
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`,
  `CREATE INDEX IF NOT EXISTS idx_internal_mental_model_versions_model ON internal_mental_model_versions (model_id, version DESC)`,

  `CREATE TABLE IF NOT EXISTS internal_consolidation_watermarks (
    source_id TEXT NOT NULL,
    scope_tag TEXT NOT NULL,
    scale TEXT NOT NULL CHECK (scale IN ('day','week','month','quarter','year')),
    timezone TEXT NOT NULL DEFAULT 'Asia/Shanghai',
    last_window_key TEXT,
    last_fact_id BIGINT NOT NULL DEFAULT 0,
    last_fact_created_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (source_id, scope_tag, scale)
  )`,

  `CREATE TABLE IF NOT EXISTS internal_consolidation_segments (
    id UUID PRIMARY KEY,
    source_id TEXT NOT NULL,
    scope_tag TEXT NOT NULL,
    domain TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    account_id TEXT,
    peer_id TEXT,
    visibility TEXT NOT NULL,
    scale TEXT NOT NULL CHECK (scale IN ('day','week','month','quarter','year')),
    window_key TEXT NOT NULL,
    window_start_utc TIMESTAMPTZ NOT NULL,
    window_end_utc TIMESTAMPTZ NOT NULL,
    timezone TEXT NOT NULL DEFAULT 'Asia/Shanghai',
    segment_key TEXT NOT NULL,
    summary_text TEXT NOT NULL,
    primary_fact_ids TEXT[] NOT NULL DEFAULT '{}'::text[],
    primary_slugs TEXT[] NOT NULL DEFAULT '{}'::text[],
    child_segment_ids TEXT[] NOT NULL DEFAULT '{}'::text[],
    child_versions JSONB NOT NULL DEFAULT '[]'::jsonb,
    independent_evidence_count INTEGER NOT NULL DEFAULT 0,
    authority_preserved BOOLEAN NOT NULL DEFAULT false,
    version INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','invalidated','stale')),
    invalidated_at TIMESTAMPTZ,
    invalidated_by_ref TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source_id, scope_tag, scale, window_key, segment_key)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_internal_consolidation_segments_scope ON internal_consolidation_segments (source_id, scope_tag, scale, window_key, status)`,

  `CREATE TABLE IF NOT EXISTS internal_withdrawn_pages (
    source_id TEXT NOT NULL,
    slug TEXT NOT NULL,
    scope_tag TEXT NOT NULL,
    withdrawn_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    request_id TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT 'withdrawn',
    PRIMARY KEY (source_id, slug)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_internal_withdrawn_pages_scope ON internal_withdrawn_pages (source_id, scope_tag)`,

  `CREATE TABLE IF NOT EXISTS internal_noop_receipts (
    source_id TEXT NOT NULL,
    request_id UUID NOT NULL,
    scope_tag TEXT NOT NULL,
    fact_id BIGINT NOT NULL,
    entity_slug TEXT,
    visibility TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (source_id, request_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_internal_noop_receipts_scope ON internal_noop_receipts (source_id, scope_tag)`,

  // Phase 3: Retrieval utility closed-loop & lifecycle state
  `CREATE TABLE IF NOT EXISTS internal_utility_events (
    source_id TEXT NOT NULL,
    scope_tag TEXT NOT NULL,
    task_id TEXT NOT NULL,
    fact_id BIGINT NOT NULL,
    event_type TEXT NOT NULL CHECK (event_type IN ('shown','cited','refuted','independent_verified')),
    work_id TEXT,
    window_start TIMESTAMPTZ,
    window_end TIMESTAMPTZ,
    evidence_ref TEXT,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (source_id, scope_tag, task_id, fact_id, event_type)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_internal_utility_events_fact ON internal_utility_events (source_id, scope_tag, fact_id, event_type)`,

  `CREATE TABLE IF NOT EXISTS internal_memory_utility (
    source_id TEXT NOT NULL,
    scope_tag TEXT NOT NULL,
    fact_id BIGINT NOT NULL,
    shown_count INTEGER NOT NULL DEFAULT 0,
    cited_count INTEGER NOT NULL DEFAULT 0,
    refuted_count INTEGER NOT NULL DEFAULT 0,
    independent_verified_count INTEGER NOT NULL DEFAULT 0,
    last_shown_at TIMESTAMPTZ,
    last_cited_at TIMESTAMPTZ,
    last_refuted_at TIMESTAMPTZ,
    lifecycle_state TEXT NOT NULL DEFAULT 'active' CHECK (lifecycle_state IN ('active','cold_archived')),
    cold_reason TEXT,
    cold_archived_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (source_id, scope_tag, fact_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_internal_memory_utility_scope ON internal_memory_utility (source_id, scope_tag, lifecycle_state)`,

  // Phase 3: Deterministic pre-consolidation triage log
  `CREATE TABLE IF NOT EXISTS internal_triage_log (
    source_id TEXT NOT NULL,
    scope_tag TEXT NOT NULL,
    fact_id BIGINT NOT NULL,
    triage_decision TEXT NOT NULL CHECK (triage_decision IN ('keep','whitelist_bypass','cold_archived','skipped')),
    reason TEXT NOT NULL,
    triaged_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (source_id, scope_tag, fact_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_internal_triage_log_scope ON internal_triage_log (source_id, scope_tag, triage_decision)`,

  // Phase 3: Symmetric peer / owner / self representation
  `CREATE TABLE IF NOT EXISTS internal_peer_profiles (
    id UUID PRIMARY KEY,
    source_id TEXT NOT NULL,
    scope_tag TEXT NOT NULL,
    domain TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    peer_id TEXT NOT NULL,
    peer_role TEXT NOT NULL CHECK (peer_role IN ('owner','self','peer')),
    visibility TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    preferences JSONB NOT NULL DEFAULT '[]'::jsonb,
    red_lines JSONB NOT NULL DEFAULT '[]'::jsonb,
    capabilities JSONB NOT NULL DEFAULT '[]'::jsonb,
    weaknesses JSONB NOT NULL DEFAULT '[]'::jsonb,
    collaboration_agreements JSONB NOT NULL DEFAULT '[]'::jsonb,
    reliability_evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    invalidation_conditions JSONB NOT NULL DEFAULT '[]'::jsonb,
    supporting_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    counterexample_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    version INTEGER NOT NULL DEFAULT 1,
    stale BOOLEAN NOT NULL DEFAULT false,
    stale_reason TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (source_id, scope_tag, peer_role, peer_id)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_internal_peer_profiles_scope ON internal_peer_profiles (source_id, scope_tag, peer_role, updated_at DESC)`,

  `CREATE TABLE IF NOT EXISTS internal_peer_profile_versions (
    id BIGSERIAL PRIMARY KEY,
    profile_id UUID NOT NULL REFERENCES internal_peer_profiles(id) ON DELETE CASCADE,
    source_id TEXT NOT NULL,
    scope_tag TEXT NOT NULL,
    subject_id TEXT NOT NULL,
    peer_id TEXT NOT NULL,
    peer_role TEXT NOT NULL,
    version INTEGER NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    preferences JSONB NOT NULL DEFAULT '[]'::jsonb,
    red_lines JSONB NOT NULL DEFAULT '[]'::jsonb,
    capabilities JSONB NOT NULL DEFAULT '[]'::jsonb,
    weaknesses JSONB NOT NULL DEFAULT '[]'::jsonb,
    collaboration_agreements JSONB NOT NULL DEFAULT '[]'::jsonb,
    reliability_evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    invalidation_conditions JSONB NOT NULL DEFAULT '[]'::jsonb,
    supporting_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    counterexample_refs JSONB NOT NULL DEFAULT '[]'::jsonb,
    trigger_event TEXT NOT NULL DEFAULT '',
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()
  )`,
  `CREATE INDEX IF NOT EXISTS idx_internal_peer_profile_versions_profile ON internal_peer_profile_versions (profile_id, version DESC)`,
];

const initialized = new WeakMap<BrainEngine, Promise<void>>();

/**
 * Ensure all Phase 2 `internal_*` cognitive sidecar tables exist.
 * Memoized per engine instance; retries cleanly if a prior attempt rejected.
 */
export function ensureInternalCognitiveSchema(engine: BrainEngine): Promise<void> {
  const existing = initialized.get(engine);
  if (existing) return existing;
  const p = (async () => {
    for (const stmt of INTERNAL_COGNITIVE_DDL) {
      await engine.executeRaw(stmt);
    }
  })().catch(err => {
    initialized.delete(engine);
    throw err;
  });
  initialized.set(engine, p);
  return p;
}
