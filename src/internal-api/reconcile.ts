/**
 * Phase 2 Atomic Write-Time Reconciliation, Three-Element Admission Gate,
 * Authority Whitelist Classification & Sidecar Metadata Persistence.
 *
 * Inspired by Mem0's ADD/UPDATE/SUPERSEDE/NOOP reconciliation loop while
 * reusing GBrain's existing `prepareFactEmbedding`, `cosineSimilarity`, and
 * strict 5-dimension scope isolation (`factVisibleInScope`).
 */

import { randomUUID } from 'node:crypto';
import type { BrainEngine } from '../core/engine.ts';
import { opError } from '../core/ops/contract.ts';
import { cosineSimilarity } from '../core/facts/classify.ts';
import { prepareFactEmbedding } from '../core/facts/single-prepare.ts';
import { factVisibleInScope, scopeTagEquals } from './scope.ts';
import {
  AUTHORITY_CATEGORIES,
  type AuthorityCategory,
  type AuthorityTier,
  type NormalizedScope,
  type ReconcileAction,
} from './types.ts';

const THREE_ELEMENT_CATEGORIES = new Set(['method', 'skill', 'experience', 'long_term_lesson']);
const TRIVIAL_LESSONS = new Set(['ok', 'done', 'noted', 'yes', 'no', 'test', '收到', '好的', '明白', '测试', '知道了']);
const PLACEHOLDER_PROVENANCE = new Set(['none', 'unknown', 'n/a', 'na', 'null', 'nil', '-', '无', '未知', 'tbd']);
const REVISION_CUE_RE = /(?:改为|调整为|更新为|修正为|不再使用|不再|废止|推翻|取消|改用|替换|instead of|changed to|switched to|updated to|replaced by|no longer|override|revoke|disable)/i;
const NEGATION_RE = /(?:不要|禁止|切勿|避免|停止|不可|不能|不得|不再|没有|未|别|not\b|never\b|don't\b|do not\b|avoid\b|forbid\b|prohibit\b|disable\b|stop\b|cannot\b|must not\b|no\b|不)/i;
const NUMERIC_TOKEN_RE = /\d+(?:\.\d+)?(?:%|x|倍|天|周|月|年|ms|s|bps|u|usd)?/gi;

export function classifyAuthorityTier(body: Record<string, unknown>): {
  tier: AuthorityTier;
  category: AuthorityCategory | null;
} {
  const rawCat = typeof body.authority_category === 'string' ? body.authority_category.trim() : '';
  if ((AUTHORITY_CATEGORIES as readonly string[]).includes(rawCat)) {
    return { tier: 'whitelist_non_decaying', category: rawCat as AuthorityCategory };
  }
  if (body.authority_whitelist === true) {
    return { tier: 'whitelist_non_decaying', category: 'hard_risk_limit' };
  }
  if (body.fact_kind === 'commitment' || body.kind === 'commitment') {
    return { tier: 'whitelist_non_decaying', category: 'open_commitment' };
  }
  const memCat = typeof (body.memory_category ?? body.category) === 'string'
    ? String(body.memory_category ?? body.category).trim().toLowerCase()
    : '';
  if (memCat === 'correction') {
    return { tier: 'whitelist_non_decaying', category: 'owner_correction' };
  }
  return { tier: 'standard', category: null };
}

/**
 * Three-element admission gate for long-term methods/skills/experiences:
 *   1. trigger_cue (when to apply)
 *   2. transferable lesson (fact body >= 12 chars, non-trivial)
 *   3. evidence provenance (non-placeholder provenance or non-empty evidence_refs)
 */
export function assertThreeElementAdmission(body: Record<string, unknown>): void {
  const memCat = typeof (body.memory_category ?? body.category) === 'string'
    ? String(body.memory_category ?? body.category).trim().toLowerCase()
    : '';
  const required = body.require_three_elements === true || THREE_ELEMENT_CATEGORIES.has(memCat);
  if (!required) return;

  const missing: string[] = [];
  const triggerCue = typeof body.trigger_cue === 'string' ? body.trigger_cue.trim() : '';
  if (triggerCue.length < 4) missing.push('trigger_cue (>= 4 chars)');

  const factText = typeof body.fact === 'string' ? body.fact.trim() : '';
  if (factText.length < 12 || TRIVIAL_LESSONS.has(factText.toLowerCase())) {
    missing.push('transferable_lesson (non-trivial fact >= 12 chars)');
  }

  const provenance = typeof body.provenance === 'string' ? body.provenance.trim().toLowerCase() : '';
  const hasProv = provenance.length > 0 && !PLACEHOLDER_PROVENANCE.has(provenance);
  const evidenceRefs = Array.isArray(body.evidence_refs)
    ? body.evidence_refs.filter(v => typeof v === 'string' && v.trim().length > 0)
    : [];
  if (!hasProv && evidenceRefs.length === 0) {
    missing.push('evidence_provenance (non-placeholder provenance or evidence_refs[])');
  }

  if (missing.length > 0) {
    throw opError(
      'invalid_params',
      `Three-element admission failed for ${memCat || 'memory'}: missing ${missing.join(', ')}.`,
      'Provide trigger_cue, a concrete transferable lesson (>= 12 chars), and non-placeholder provenance/evidence_refs.',
      { reason: 'three_element_admission_failed' },
    );
  }
}

const BUSINESS_JSON_KEYS = new Set([
  'text', 'summary', 'lesson', 'future_rule', 'pattern', 'finding', 'content',
  'claim', 'conclusion', 'insight', 'note', 'reflection', 'body', 'message',
  'description', 'rule', 'hypothesis', 'thesis', 'rationale', 'observation', 'takeaway',
]);
const NESTED_JSON_WRAPPER_KEYS = new Set(['data', 'payload', 'result', 'entry', 'detail']);

function collectBusinessStrings(obj: Record<string, unknown>, out: string[], depth: number): void {
  for (const [key, val] of Object.entries(obj)) {
    const k = key.toLowerCase();
    if (BUSINESS_JSON_KEYS.has(k) && typeof val === 'string' && val.trim().length > 0) {
      out.push(val.trim());
    } else if (depth < 2 && NESTED_JSON_WRAPPER_KEYS.has(k) && val && typeof val === 'object' && !Array.isArray(val)) {
      collectBusinessStrings(val as Record<string, unknown>, out, depth + 1);
    }
  }
}

/**
 * Extract semantic business text for reconciliation.
 * For structured JSON payloads (e.g., Alpha-X investment/adaptive memories),
 * ONLY content fields are extracted while JSON key names and metadata shells
 * (`account_id`, `memory_epoch`, `evidence_ref`, `pool`, `layer`, etc.) are ignored.
 */
export function extractReconcileText(rawText: string): { text: string; isJson: boolean; hasBusinessField: boolean } {
  const trimmed = rawText.trim();
  if (!trimmed.startsWith('{') || !trimmed.endsWith('}')) {
    return { text: rawText, isJson: false, hasBusinessField: true };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { text: rawText, isJson: false, hasBusinessField: true };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { text: rawText, isJson: false, hasBusinessField: true };
  }
  const parts: string[] = [];
  collectBusinessStrings(parsed as Record<string, unknown>, parts, 0);
  const joined = parts.join(' ');
  return { text: joined, isJson: true, hasBusinessField: joined.length > 0 };
}

export function normalizeClaimText(text: string): string {
  return text
    .normalize('NFKC')
    .toLowerCase()
    .replace(/[\s\p{P}\p{S}]+/gu, '')
    .trim();
}

export function tokenizeMixedText(text: string): Set<string> {
  const norm = text.normalize('NFKC').toLowerCase();
  const tokens = new Set<string>();
  for (const m of norm.matchAll(/[a-z0-9][a-z0-9._%+-]*/g)) {
    if (m[0]!.length > 0) tokens.add(m[0]!);
  }
  const cjkRuns = norm.match(/[\u4e00-\u9fff]+/g) ?? [];
  for (const run of cjkRuns) {
    if (run.length === 1) {
      tokens.add(run);
    } else {
      for (let i = 0; i < run.length; i++) tokens.add(run[i]!);
      for (let i = 0; i < run.length - 1; i++) tokens.add(run.slice(i, i + 2));
    }
  }
  return tokens;
}

export function tokenOverlapScore(a: string, b: string): number {
  const ta = tokenizeMixedText(a);
  const tb = tokenizeMixedText(b);
  if (ta.size === 0 || tb.size === 0) return 0;
  let inter = 0;
  for (const t of ta) if (tb.has(t)) inter++;
  // Dice coefficient is robust for Chinese bigrams & supplementary refinements.
  return (2 * inter) / (ta.size + tb.size);
}

function extractNumericTokens(text: string): string[] {
  const found = text.normalize('NFKC').toLowerCase().match(NUMERIC_TOKEN_RE) ?? [];
  return [...new Set(found)].sort();
}

function stripNumericTokens(text: string): string {
  return text.normalize('NFKC').toLowerCase().replace(NUMERIC_TOKEN_RE, ' ').trim();
}

function hasSameNumbers(a: string, b: string): boolean {
  const na = extractNumericTokens(a);
  const nb = extractNumericTokens(b);
  if (na.length !== nb.length) return false;
  return na.every((v, i) => v === nb[i]);
}

function hasContradictionSignal(newText: string, oldText: string): boolean {
  if (REVISION_CUE_RE.test(newText)) return true;
  if (NEGATION_RE.test(newText) !== NEGATION_RE.test(oldText)) return true;
  const na = extractNumericTokens(newText);
  const nb = extractNumericTokens(oldText);
  if (na.length > 0 && nb.length > 0 && !hasSameNumbers(newText, oldText)) {
    const topicOverlap = tokenOverlapScore(stripNumericTokens(newText), stripNumericTokens(oldText));
    if (topicOverlap >= 0.35) return true;
  }
  return false;
}

function parseVector(raw: unknown): Float32Array | null {
  if (!raw) return null;
  if (raw instanceof Float32Array) return raw;
  if (Array.isArray(raw)) {
    const arr = new Float32Array(raw.length);
    for (let i = 0; i < raw.length; i++) arr[i] = Number(raw[i]);
    return arr.length > 0 ? arr : null;
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed.startsWith('[') || !trimmed.endsWith(']')) return null;
    const inner = trimmed.slice(1, -1).trim();
    if (!inner) return null;
    const parts = inner.split(',');
    const arr = new Float32Array(parts.length);
    for (let i = 0; i < parts.length; i++) {
      const n = Number(parts[i]);
      if (!Number.isFinite(n)) return null;
      arr[i] = n;
    }
    return arr.length > 0 ? arr : null;
  }
  return null;
}

interface CandidateFactRow {
  id: number | string;
  source_id: string;
  entity_slug: string | null;
  fact: string;
  kind: string;
  visibility: string;
  source: string | null;
  source_session: string | null;
  source_markdown_slug: string | null;
  claim_metric: string | null;
  claim_value: number | null;
  claim_unit: string | null;
  claim_period: string | null;
  embedding: unknown;
  embedding_model: string | null;
  scope_tag: string | null;
}

export interface ReconcileDecision {
  alreadyCommitted?: boolean;
  action: ReconcileAction;
  targetId?: string;
  matchedFactId?: string;
  supersededIds: string[];
  degraded: boolean;
  mode: 'explicit_replaces' | 'vector_hybrid' | 'lexical_rule_fallback' | 'idempotent_replay' | 'disabled';
  similarity?: number;
  entitySlug?: string | null;
}

export async function reconcileFactCandidate(
  engine: BrainEngine,
  scope: NormalizedScope,
  input: {
    requestId: string;
    factText: string;
    entity: string | null;
    explicitReplaces?: string | null;
    claimMetric?: string | null;
    claimValue?: number | null;
    claimUnit?: string | null;
    claimPeriod?: string | null;
    reconcileEnabled: boolean;
  },
): Promise<ReconcileDecision> {
  // 1. Check idempotent replay first so retrying the exact request_id never triggers a false NOOP or new supersede.
  const existingReq = await engine.executeRaw<{ state: string }>(
    `SELECT state FROM persistence_requests WHERE request_id = $1::uuid AND source_id = $2 LIMIT 1`,
    [input.requestId, scope.sourceId],
  ).catch(() => []);
  if (existingReq[0]?.state === 'committed') {
    return { alreadyCommitted: true, action: 'NOOP', supersededIds: [], degraded: false, mode: 'idempotent_replay' };
  }

  // 2. Explicit `replaces` always validates strict 5D scope ownership.
  if (input.explicitReplaces) {
    const repId = Number(input.explicitReplaces);
    if (!Number.isSafeInteger(repId) || repId <= 0) {
      throw opError('invalid_params', `Invalid replaces fact id "${input.explicitReplaces}".`, 'Pass a positive integer fact_id.');
    }
    const rows = await engine.executeRaw<CandidateFactRow>(
      `SELECT f.id, f.source_id, f.entity_slug, f.fact, f.kind, f.visibility, f.source, f.source_session,
              f.source_markdown_slug, f.claim_metric, f.claim_value, f.claim_unit, f.claim_period,
              NULL AS embedding, NULL AS embedding_model, m.scope_tag
         FROM facts f
         LEFT JOIN internal_memory_meta m ON m.source_id = f.source_id AND m.fact_id = f.id
        WHERE f.id = $1 AND f.source_id = $2 LIMIT 1`,
      [repId, scope.sourceId],
    );
    if (rows.length === 0) {
      throw opError('not_found', `Fact #${repId} not found in source "${scope.sourceId}".`, 'Verify replaces fact_id.');
    }
    const row = rows[0]!;
    const scopeOk = factVisibleInScope(scope, row, { strictDomainOnly: true }) &&
      scopeTagEquals(row.scope_tag, scope);
    if (!scopeOk) {
      throw opError('scope_denied', `Cannot supersede fact #${repId} outside caller scope.`, 'Supersede only facts within your own 5D scope.');
    }
    return {
      action: 'SUPERSEDE',
      targetId: String(repId),
      supersededIds: [String(repId)],
      degraded: false,
      mode: 'explicit_replaces',
      entitySlug: row.entity_slug,
    };
  }

  if (!input.reconcileEnabled) {
    return { action: 'ADD', supersededIds: [], degraded: false, mode: 'disabled' };
  }

  // 3. Fetch active candidates strictly within caller's source_id + visibility + entity (when specified).
  const rawRows = await engine.executeRaw<CandidateFactRow>(
    `SELECT f.id, f.source_id, f.entity_slug, f.fact, f.kind, f.visibility, f.source, f.source_session,
            f.source_markdown_slug, f.claim_metric, f.claim_value, f.claim_unit, f.claim_period,
            f.embedding, f.embedding_model, m.scope_tag
       FROM facts f
       LEFT JOIN internal_memory_meta m ON m.source_id = f.source_id AND m.fact_id = f.id
      WHERE f.source_id = $1
        AND f.visibility = $2
        AND f.expired_at IS NULL
        AND (f.valid_until IS NULL OR f.valid_until > now())
        AND ($3::text IS NULL OR LOWER(f.entity_slug) = LOWER($3::text))
      ORDER BY f.id DESC
      LIMIT 80`,
    [scope.sourceId, scope.visibility, input.entity],
  );

  // Strict 5D filter: NEVER reconcile across different subjects, accounts, or domains!
  const candidates = rawRows.filter(row =>
    factVisibleInScope(scope, row, { strictDomainOnly: true }) &&
    scopeTagEquals(row.scope_tag, scope),
  );
  if (candidates.length === 0) {
    const prep = await prepareFactEmbedding(input.factText).catch(() => ({ embedding: null, embedding_model: null, degraded: true }));
    return {
      action: 'ADD',
      supersededIds: [],
      degraded: prep.degraded,
      mode: prep.embedding ? 'vector_hybrid' : 'lexical_rule_fallback',
    };
  }

  // 4. Compute embedding (if provider configured) and fall back deterministically to lexical/rule matching.
  const prep = await prepareFactEmbedding(input.factText).catch(() => ({ embedding: null, embedding_model: null, degraded: true }));
  const hasVector = Boolean(prep.embedding && prep.embedding_model);
  let usedVector = false;

  const newExt = extractReconcileText(input.factText);
  const newRawNorm = normalizeClaimText(input.factText);
  const newBizNorm = normalizeClaimText(newExt.text);
  let best: {
    row: CandidateFactRow;
    vectorSim: number | null;
    lexicalSim: number;
    score: number;
    exact: boolean;
    claimConflict: boolean;
    contradicts: boolean;
    sameNums: boolean;
    isExpansion: boolean;
  } | null = null;

  for (const row of candidates) {
    const oldText = row.fact ?? '';
    const oldExt = extractReconcileText(oldText);
    const rawExact = newRawNorm.length > 0 && newRawNorm === normalizeClaimText(oldText);
    let vectorSim: number | null = null;
    if (hasVector && row.embedding && row.embedding_model === prep.embedding_model) {
      const vec = parseVector(row.embedding);
      if (vec && vec.length === prep.embedding!.length) {
        vectorSim = cosineSimilarity(prep.embedding!, vec);
        usedVector = true;
      }
    }
    const claimConflict = Boolean(
      input.claimMetric &&
      input.claimValue !== null &&
      input.claimValue !== undefined &&
      row.claim_metric === input.claimMetric &&
      (row.claim_unit ?? null) === (input.claimUnit ?? null) &&
      (row.claim_period ?? null) === (input.claimPeriod ?? null) &&
      row.claim_value !== null &&
      Number(row.claim_value) !== Number(input.claimValue),
    );

    const pureStructured = (newExt.isJson && !newExt.hasBusinessField) || (oldExt.isJson && !oldExt.hasBusinessField);
    if (pureStructured) {
      const exact = rawExact;
      const score = claimConflict ? 1.0 : (exact ? 1.0 : 0);
      if (!best || score > best.score) {
        best = {
          row,
          vectorSim: null,
          lexicalSim: exact ? 1.0 : 0,
          score,
          exact,
          claimConflict,
          contradicts: claimConflict,
          sameNums: exact,
          isExpansion: false,
        };
      }
      continue;
    }

    const oldBizNorm = normalizeClaimText(oldExt.text);
    const exact = rawExact || (newBizNorm.length > 0 && newBizNorm === oldBizNorm && newExt.isJson === oldExt.isJson);
    const lexicalSim = tokenOverlapScore(newExt.text, oldExt.text);
    const effectiveVectorSim = (newExt.isJson || oldExt.isJson)
      ? ((lexicalSim >= 0.25 || exact || claimConflict) ? vectorSim : null)
      : vectorSim;
    const sameNums = hasSameNumbers(newExt.text, oldExt.text);
    const contradicts = claimConflict || hasContradictionSignal(newExt.text, oldExt.text);
    const isExpansion = oldBizNorm.length >= 6 && newBizNorm.length > oldBizNorm.length && newBizNorm.includes(oldBizNorm);
    const score = claimConflict ? 1.0 : Math.max(effectiveVectorSim ?? 0, lexicalSim, isExpansion ? 0.65 : 0);

    if (!best || score > best.score) {
      best = { row, vectorSim: effectiveVectorSim, lexicalSim, score, exact, claimConflict, contradicts, sameNums, isExpansion };
    }
  }

  const degraded = !usedVector;
  const mode: ReconcileDecision['mode'] = usedVector ? 'vector_hybrid' : 'lexical_rule_fallback';

  if (!best) {
    return { action: 'ADD', supersededIds: [], degraded, mode };
  }

  const bestId = String(best.row.id);
  const simRounded = Math.round(best.score * 1000) / 1000;

  if (best.exact || (!best.contradicts && best.sameNums && ((best.vectorSim ?? 0) >= 0.97 || best.lexicalSim >= 0.92))) {
    return {
      action: 'NOOP',
      matchedFactId: bestId,
      supersededIds: [],
      degraded,
      mode,
      similarity: simRounded,
      entitySlug: best.row.entity_slug,
    };
  }

  if (best.claimConflict || (best.contradicts && ((best.vectorSim ?? 0) >= 0.72 || best.lexicalSim >= 0.38))) {
    return {
      action: 'SUPERSEDE',
      targetId: bestId,
      supersededIds: [bestId],
      degraded,
      mode,
      similarity: simRounded,
      entitySlug: best.row.entity_slug,
    };
  }

  if ((best.vectorSim ?? 0) >= 0.80 || best.lexicalSim >= 0.72 || best.isExpansion) {
    return {
      action: 'UPDATE',
      targetId: bestId,
      supersededIds: [bestId],
      degraded,
      mode,
      similarity: simRounded,
      entitySlug: best.row.entity_slug,
    };
  }

  return { action: 'ADD', supersededIds: [], degraded, mode, similarity: simRounded };
}

function asStringArray(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return [...new Set(raw.filter((v): v is string => typeof v === 'string' && v.trim().length > 0).map(v => v.trim()))];
}

export async function upsertInternalMemoryMeta(
  engine: BrainEngine,
  scope: NormalizedScope,
  opts: {
    factId: string;
    entitySlug: string | null;
    triggerCue: string | null;
    lessonSummary: string | null;
    evidenceStrength: string;
    isCounterexample: boolean;
    authorityTier: AuthorityTier;
    authorityCategory: AuthorityCategory | null;
    parentFactIds: string[];
    parentSlugs: string[];
    reconcileAction: ReconcileAction;
    supersededIds: string[];
    validFrom: Date | null;
    ingestedAt: Date;
    metaJson: Record<string, unknown>;
  },
): Promise<void> {
  const numId = Number(opts.factId);
  if (!Number.isSafeInteger(numId) || numId <= 0) return;

  await engine.executeRaw(
    `INSERT INTO internal_memory_meta (
       source_id, fact_id, scope_tag, domain, subject_id, account_id, peer_id, visibility,
       entity_slug, trigger_cue, lesson_summary, evidence_strength, is_counterexample,
       authority_tier, authority_category, parent_fact_ids, parent_slugs,
       reconcile_action, superseded_ids, ingested_at, valid_from, meta_json, updated_at
     ) VALUES (
       $1, $2, $3, $4, $5, $6, $7, $8,
       $9, $10, $11, $12, $13,
       $14, $15, $16::text[], $17::text[],
       $18, $19::text[], $20::timestamptz, $21::timestamptz, $22::text::jsonb, now()
     )
     ON CONFLICT (source_id, fact_id) DO UPDATE SET
       scope_tag = EXCLUDED.scope_tag,
       domain = EXCLUDED.domain,
       subject_id = EXCLUDED.subject_id,
       account_id = EXCLUDED.account_id,
       peer_id = EXCLUDED.peer_id,
       visibility = EXCLUDED.visibility,
       entity_slug = EXCLUDED.entity_slug,
       trigger_cue = COALESCE(EXCLUDED.trigger_cue, internal_memory_meta.trigger_cue),
       lesson_summary = COALESCE(EXCLUDED.lesson_summary, internal_memory_meta.lesson_summary),
       evidence_strength = EXCLUDED.evidence_strength,
       is_counterexample = EXCLUDED.is_counterexample,
       authority_tier = EXCLUDED.authority_tier,
       authority_category = COALESCE(EXCLUDED.authority_category, internal_memory_meta.authority_category),
       parent_fact_ids = EXCLUDED.parent_fact_ids,
       parent_slugs = EXCLUDED.parent_slugs,
       reconcile_action = EXCLUDED.reconcile_action,
       superseded_ids = EXCLUDED.superseded_ids,
       valid_from = COALESCE(EXCLUDED.valid_from, internal_memory_meta.valid_from),
       meta_json = EXCLUDED.meta_json,
       updated_at = now()`,
    [
      scope.sourceId,
      numId,
      scope.scopeTag,
      scope.domain,
      scope.subjectId,
      scope.accountId ?? null,
      scope.peerId ?? null,
      scope.visibility,
      opts.entitySlug,
      opts.triggerCue,
      opts.lessonSummary,
      opts.evidenceStrength,
      opts.isCounterexample,
      opts.authorityTier,
      opts.authorityCategory,
      opts.parentFactIds,
      opts.parentSlugs,
      opts.reconcileAction,
      opts.supersededIds,
      opts.ingestedAt.toISOString(),
      opts.validFrom ? opts.validFrom.toISOString() : null,
      JSON.stringify(opts.metaJson),
    ],
  );

  // Non-destructively mark superseded fact(s) invalidated in internal_memory_meta.
  // Reality-time invalid_at is the new fact's valid_from (falling back to ingested_at).
  const realityInvalidAt = (opts.validFrom ?? opts.ingestedAt).toISOString();
  for (const oldIdStr of opts.supersededIds) {
    const oldNum = Number(oldIdStr);
    if (!Number.isSafeInteger(oldNum) || oldNum <= 0) continue;
    await engine.executeRaw(
      `INSERT INTO internal_memory_meta (
         source_id, fact_id, scope_tag, domain, subject_id, account_id, peer_id, visibility,
         entity_slug, invalid_at, invalidated_by, updated_at
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::timestamptz, $11, now())
       ON CONFLICT (source_id, fact_id) DO UPDATE SET
         invalid_at = COALESCE(internal_memory_meta.invalid_at, EXCLUDED.invalid_at),
         invalidated_by = EXCLUDED.invalidated_by,
         updated_at = now()`,
      [
        scope.sourceId,
        oldNum,
        scope.scopeTag,
        scope.domain,
        scope.subjectId,
        scope.accountId ?? null,
        scope.peerId ?? null,
        scope.visibility,
        opts.entitySlug,
        realityInvalidAt,
        `superseded_by:${opts.factId}`,
      ],
    );
  }
}

export async function recordTemporalEdges(
  engine: BrainEngine,
  scope: NormalizedScope,
  rawEdges: unknown,
  opts: { factId: string | null; defaultProvenance: string; defaultValidFrom: Date | null; ingestedAt: Date },
): Promise<Array<{ id: string; from_ref: string; to_ref: string; edge_type: string; superseded_edge_id?: string }>> {
  if (!Array.isArray(rawEdges) || rawEdges.length === 0) return [];
  const recorded: Array<{ id: string; from_ref: string; to_ref: string; edge_type: string; superseded_edge_id?: string }> = [];
  const factNum = opts.factId && /^\d+$/.test(opts.factId) ? Number(opts.factId) : null;

  for (const item of rawEdges.slice(0, 20)) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const rec = item as Record<string, unknown>;
    const fromRef = typeof rec.from_ref === 'string' ? rec.from_ref.trim() : '';
    const toRef = typeof rec.to_ref === 'string' ? rec.to_ref.trim() : '';
    const edgeType = typeof rec.edge_type === 'string' ? rec.edge_type.trim() : 'related_to';
    if (!fromRef || !toRef) continue;
    const edgeId = typeof rec.id === 'string' && /^[0-9a-f-]{36}$/i.test(rec.id.trim()) ? rec.id.trim() : randomUUID();
    const validFrom = typeof rec.valid_from === 'string' && Number.isFinite(Date.parse(rec.valid_from))
      ? new Date(rec.valid_from)
      : (opts.defaultValidFrom ?? opts.ingestedAt);
    const supersedes = typeof rec.supersedes_edge_id === 'string' && /^[0-9a-f-]{36}$/i.test(rec.supersedes_edge_id.trim())
      ? rec.supersedes_edge_id.trim()
      : null;

    await engine.executeRaw(
      `INSERT INTO internal_temporal_edges (
         id, source_id, scope_tag, domain, subject_id, account_id, visibility,
         from_ref, to_ref, edge_type, summary, provenance, fact_id,
         valid_from, ingested_at, meta_json
       ) VALUES (
         $1::uuid, $2, $3, $4, $5, $6, $7,
         $8, $9, $10, $11, $12, $13,
         $14::timestamptz, $15::timestamptz, $16::text::jsonb
       )
       ON CONFLICT (id) DO NOTHING`,
      [
        edgeId,
        scope.sourceId,
        scope.scopeTag,
        scope.domain,
        scope.subjectId,
        scope.accountId ?? null,
        scope.visibility,
        fromRef,
        toRef,
        edgeType,
        typeof rec.summary === 'string' ? rec.summary.trim() : '',
        typeof rec.provenance === 'string' ? rec.provenance.trim() : opts.defaultProvenance,
        factNum,
        validFrom.toISOString(),
        opts.ingestedAt.toISOString(),
        JSON.stringify(rec.meta && typeof rec.meta === 'object' ? rec.meta : {}),
      ],
    );

    if (supersedes) {
      await engine.executeRaw(
        `UPDATE internal_temporal_edges
            SET invalid_at = COALESCE(invalid_at, $4::timestamptz),
                superseded_by = $5::uuid
          WHERE id = $1::uuid AND source_id = $2 AND scope_tag = $3`,
        [supersedes, scope.sourceId, scope.scopeTag, validFrom.toISOString(), edgeId],
      );
    }

    recorded.push({
      id: edgeId,
      from_ref: fromRef,
      to_ref: toRef,
      edge_type: edgeType,
      ...(supersedes ? { superseded_edge_id: supersedes } : {}),
    });
  }
  return recorded;
}

export { asStringArray };
