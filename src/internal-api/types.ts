/**
 * Internal Native Direct API types and contracts (Phase 1).
 *
 * Dedicated private-network (LAN / Docker bridge / loopback / Tailscale) or
 * Unix-domain-socket JSON plane for co-located and LAN-trusted services
 * (OpenMausBot Node host, Alpha-X Python workers, Home-AMD, Windows 11 LAN).
 * Keeps external MCP + OAuth untouched while blocking all public internet
 * access and public reverse-proxy forwarding.
 */

export const INTERNAL_API_VERSION = 1 as const;

export const MEMORY_DOMAINS = [
  'agent_private',
  'user_fact',
  'peer_relation',
  'account_private',
  'shared_knowledge',
] as const;

export type MemoryDomain = (typeof MEMORY_DOMAINS)[number];

export const MEMORY_VISIBILITIES = ['private', 'world'] as const;
export type MemoryVisibility = (typeof MEMORY_VISIBILITIES)[number];

/**
 * Mandatory five-dimension isolation envelope carried on every internal
 * memory/page/belief/withdraw request.
 */
export interface InternalMemoryScope {
  /** Stable principal/owner/agent/account subject identifier. */
  subject_id: string;
  /** Which of the five memory domains this operation targets. */
  domain: MemoryDomain;
  /** Visibility enforced against the domain policy ('private' | 'world'). */
  visibility: MemoryVisibility;
  /** Optional explicit source id inside GBrain (defaults to 'default'). */
  source_id?: string;
  /** Explicit account identifier (required when domain === 'account_private'). */
  account_id?: string;
  /** Explicit peer identifier (required when domain === 'peer_relation'). */
  peer_id?: string;
  /** Optional entity slug / anchor for exact subject/account boundary checks. */
  entity?: string;
  /** Optional multi-domain read set (never widens across foreign subjects or accounts). */
  allowed_domains?: MemoryDomain[];
}

export interface NormalizedScope {
  subjectId: string;
  domain: MemoryDomain;
  visibility: MemoryVisibility;
  sourceId: string;
  accountId?: string;
  peerId?: string;
  entity?: string;
  allowedDomains: readonly MemoryDomain[];
  /** Encoded deterministic scope tag stored on facts.source_session when absent. */
  scopeTag: string;
}

export type InternalSecretMode = 'redact' | 'block' | 'off';

export interface InternalSecretsRedacted {
  count: number;
  patterns: string[];
}

export type InternalWriteStatus = 'committed' | 'pending' | 'failed' | 'not_found';

export interface InternalApiErrorBody {
  ok: false;
  api_version: typeof INTERNAL_API_VERSION;
  error: string;
  code: string;
  message: string;
  reason?: string;
  suggestion?: string;
  detail?: string;
  retryable?: boolean;
  write_request?: Record<string, unknown>;
}

export type InternalTransportKind = 'private_tcp' | 'unix_socket';

export interface InternalServerOptions {
  /** TCP bind host: 0.0.0.0, ::, loopback, or private LAN IP (public IPs refused). */
  bind?: string;
  /** TCP port (0 for ephemeral port in tests). */
  port?: number;
  /** Optional local Unix domain socket path. */
  socketPath?: string;
  /** File mode for Unix domain socket (default 0o600). */
  socketMode?: number;
  /** Secret scanning mode on internal writes (default: 'redact'). */
  secretMode?: InternalSecretMode;
  /** Max concurrent in-flight requests (protective runaway fuse, default: 64). */
  maxInflight?: number;
  /** Max requests per caller per minute before protective circuit-breaker trips (default: 1200). */
  maxRequestsPerMinute?: number;
  /** Max JSON body bytes (default: 4 MiB). */
  maxBodyBytes?: number;
  /** Optional trusted server-side directory for active host skills (never accepted from request body). */
  skillsDir?: string;
  /** Optional external synthesizer injected for on-demand dialectic recall. */
  dialecticSynthesizer?: DialecticSynthesizerFn;
  /** Optional logger. */
  log?: (line: string) => void;
}

// ---------------------------------------------------------------------------
// Phase 2 Cognitive API Types
// ---------------------------------------------------------------------------

export const RECONCILE_ACTIONS = ['ADD', 'UPDATE', 'SUPERSEDE', 'NOOP'] as const;
export type ReconcileAction = (typeof RECONCILE_ACTIONS)[number];

export const DISCLOSURE_LEVELS = ['L0', 'L1', 'L2'] as const;
export type DisclosureLevel = (typeof DISCLOSURE_LEVELS)[number];

export const CONSOLIDATION_SCALES = ['day', 'week', 'month', 'quarter', 'year'] as const;
export type ConsolidationScale = (typeof CONSOLIDATION_SCALES)[number];

export const AUTHORITY_CATEGORIES = [
  'core_identity',
  'active_authorization',
  'hard_risk_limit',
  'owner_correction',
  'open_commitment',
] as const;
export type AuthorityCategory = (typeof AUTHORITY_CATEGORIES)[number];

export type AuthorityTier = 'standard' | 'whitelist_non_decaying';

export interface TemporalWindowMeta {
  cue: string;
  timezone: string;
  mode: 'calendar_range' | 'recent_count';
  since_utc?: string;
  until_utc?: string;
  local_start?: string;
  local_end?: string;
  recent_count?: number;
  topic_hint?: string;
  semantic_query: string;
  original_query: string;
  source: 'chinese_zh' | 'english_grammar';
}

export interface VerificationNotice {
  advisory: true;
  requires_current_fact_check: true;
  message: string;
}

export const HISTORICAL_VERIFICATION_NOTICE: VerificationNotice = {
  advisory: true,
  requires_current_fact_check: true,
  message: 'Historical memories and experiences are unverified reference context; verify against current live facts and state before acting.',
};

export interface MentalModelCausalLink {
  ref: string;
  kind: 'counterexample' | 'correction' | 'validation' | 'supersession' | 'evidence';
  reason: string;
  at?: string;
}

export interface MentalModelRecord {
  id: string;
  source_id: string;
  scope_tag: string;
  domain: MemoryDomain;
  subject_id: string;
  account_id: string | null;
  peer_id: string | null;
  visibility: MemoryVisibility;
  topic: string;
  prior_view: string;
  current_view: string;
  causal_links: MentalModelCausalLink[];
  supporting_refs: string[];
  counterexample_refs: string[];
  validity_boundary: string;
  invalidation_conditions: string[];
  version: number;
  stale: boolean;
  stale_reason: string | null;
  created_at: string;
  updated_at: string;
}

export interface ConsolidationSegmentRecord {
  id: string;
  source_id: string;
  domain: MemoryDomain;
  subject_id: string;
  account_id: string | null;
  visibility: MemoryVisibility;
  scale: ConsolidationScale;
  window_key: string;
  window_start_utc: string;
  window_end_utc: string;
  timezone: string;
  segment_key: string;
  summary_text: string;
  primary_fact_ids: string[];
  primary_slugs: string[];
  child_segment_ids: string[];
  child_versions: Array<{ id: string; scale: ConsolidationScale; window_key: string; version: number }>;
  independent_evidence_count: number;
  authority_preserved: boolean;
  version: number;
  status: 'active' | 'invalidated' | 'stale';
  invalidated_at: string | null;
  invalidated_by_ref: string | null;
  created_at: string;
  updated_at: string;
}

export interface CascadeWithdrawalSummary {
  facts: string[];
  consolidation_segments: Array<{ id: string; scale: string; window_key: string; segment_key: string }>;
  mental_models: Array<{ id: string; topic: string; stale: true; reason: string }>;
  temporal_edges: string[];
  peer_profiles?: Array<{ id: string; peer_role: PeerRole; peer_id: string; stale: true; reason: string }>;
}

// ---------------------------------------------------------------------------
// Phase 3 Cognitive API Types (Utility, Triage, Symmetric Peers, Dialectic)
// ---------------------------------------------------------------------------

export const UTILITY_EVENT_TYPES = ['shown', 'cited', 'refuted', 'independent_verified'] as const;
export type UtilityEventType = (typeof UTILITY_EVENT_TYPES)[number];

export type MemoryLifecycleState = 'active' | 'cold_archived';

export interface MemoryUtilityRecord {
  fact_id: string;
  shown_count: number;
  cited_count: number;
  refuted_count: number;
  independent_verified_count: number;
  last_shown_at: string | null;
  last_cited_at: string | null;
  last_refuted_at: string | null;
  lifecycle_state: MemoryLifecycleState;
  cold_reason: string | null;
  cold_archived_at: string | null;
  authority_tier: AuthorityTier;
  utility_weight: number;
  updated_at: string;
}

export const TRIAGE_DECISIONS = ['keep', 'whitelist_bypass', 'cold_archived', 'skipped'] as const;
export type TriageDecision = (typeof TRIAGE_DECISIONS)[number];

export interface TriageSummary {
  llm_calls: 0;
  kept_ids: string[];
  whitelist_bypass_ids: string[];
  cold_archived_ids: string[];
  skipped_ids: string[];
  reason_counts: Record<string, number>;
  decisions: Array<{ fact_id: string; triage_decision: TriageDecision; reason: string }>;
}

export const PEER_ROLES = ['owner', 'self', 'peer'] as const;
export type PeerRole = (typeof PEER_ROLES)[number];

export interface PeerReliabilityEvidence {
  ref: string;
  outcome: 'supported' | 'refuted' | 'inconclusive';
  note: string;
  at?: string;
}

export interface PeerProfileRecord {
  id: string;
  source_id: string;
  scope_tag: string;
  domain: MemoryDomain;
  subject_id: string;
  authored_by: string;
  peer_id: string;
  peer_role: PeerRole;
  visibility: MemoryVisibility;
  summary: string;
  preferences: string[];
  red_lines: string[];
  capabilities: string[];
  weaknesses: string[];
  collaboration_agreements: string[];
  reliability_evidence: PeerReliabilityEvidence[];
  invalidation_conditions: string[];
  supporting_refs: string[];
  counterexample_refs: string[];
  version: number;
  stale: boolean;
  stale_reason: string | null;
  created_at: string;
  updated_at: string;
}

export interface DialecticCitation {
  ref: string;
  kind: 'fact' | 'page' | 'model' | 'segment' | 'peer';
  excerpt: string;
  at?: string;
}

export interface DialecticEvolutionStep {
  at: string;
  stage: 'prior_view' | 'counterexample' | 'correction' | 'supersession' | 'current_view' | 'model_version';
  summary: string;
  refs: string[];
}

export type DialecticSynthesizerFn = (input: {
  query: string;
  scope: NormalizedScope;
  evolutionTimeline: DialecticEvolutionStep[];
  supportingEvidence: Array<Record<string, unknown>>;
  counterexamples: Array<Record<string, unknown>>;
  openUncertainties: string[];
  citations: DialecticCitation[];
}) => Promise<string>;
