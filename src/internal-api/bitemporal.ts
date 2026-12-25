/**
 * Phase 2 Bi-Temporal Filtering (`valid_from`/`invalid_at` + `ingested_at`/`known_as_of`)
 * and Surgical Cascade Withdrawal across derived facts, consolidation segments,
 * temporal edges, and mental models.
 *
 * Inspired by Graphiti's bi-temporal invalidation model while operating purely
 * on GBrain's existing PostgreSQL/PGLite tables plus `internal_*` sidecars.
 */

import type { BrainEngine } from '../core/engine.ts';
import { opError } from '../core/ops/contract.ts';
import { factVisibleInScope, scopeTagEquals } from './scope.ts';
import { computeUtilityWeight } from './utility.ts';
import type {
  AuthorityCategory,
  AuthorityTier,
  CascadeWithdrawalSummary,
  MemoryLifecycleState,
  NormalizedScope,
  PeerRole,
} from './types.ts';

export interface BiTemporalQueryOpts {
  asOf: Date | null;
  knownAsOf: Date | null;
  includeInvalidated: boolean;
  includeCold?: boolean;
  windowSinceUtc?: Date | null;
  windowUntilUtc?: Date | null;
  entity?: string | null;
  limit?: number;
}

export interface ProjectedBiTemporalFact {
  id: string;
  fact_id: string;
  source_id: string;
  entity_slug: string | null;
  fact: string;
  kind: string;
  visibility: string;
  provenance: string;
  source_session: string | null;
  source_markdown_slug: string | null;
  confidence: number;
  created_at: string;
  ingested_at: string;
  recorded_at: string;
  valid_from: string | null;
  valid_until: string | null;
  invalid_at: string | null;
  expired_at: string | null;
  superseded_by: string | null;
  is_invalidated: boolean;
  is_withdrawn: boolean;
  invalidated_by: string | null;
  trigger_cue: string | null;
  lesson_summary: string | null;
  evidence_strength: string;
  is_counterexample: boolean;
  authority_tier: AuthorityTier;
  authority_category: AuthorityCategory | null;
  parent_fact_ids: string[];
  parent_slugs: string[];
  reconcile_action: string | null;
  superseded_ids: string[];
  lifecycle_state: MemoryLifecycleState;
  cold_reason: string | null;
  shown_count: number;
  cited_count: number;
  refuted_count: number;
  independent_verified_count: number;
  utility_weight: number;
  meta_json: Record<string, unknown>;
}

export function parseOptionalIso(raw: unknown, field: string): Date | null {
  if (raw === undefined || raw === null || raw === '') return null;
  if (typeof raw !== 'string') {
    throw opError('invalid_params', `${field} must be an ISO 8601 date or timestamp string.`, `Pass a valid ISO string for ${field}.`);
  }
  const ms = Date.parse(raw.trim());
  if (!Number.isFinite(ms)) {
    throw opError('invalid_params', `${field} "${raw.slice(0, 60)}" is not a valid ISO 8601 timestamp.`, `Pass an ISO string such as "2026-12-25T00:00:00Z".`);
  }
  return new Date(ms);
}

function toDate(raw: unknown): Date | null {
  if (!raw) return null;
  if (raw instanceof Date) return Number.isFinite(raw.getTime()) ? raw : null;
  const ms = Date.parse(String(raw));
  return Number.isFinite(ms) ? new Date(ms) : null;
}

function parseJsonObj(raw: unknown): Record<string, unknown> {
  if (!raw) return {};
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed as Record<string, unknown> : {};
    } catch {
      return {};
    }
  }
  return typeof raw === 'object' && !Array.isArray(raw) ? raw as Record<string, unknown> : {};
}

function parseTextArr(raw: unknown): string[] {
  return Array.isArray(raw) ? raw.filter((v): v is string => typeof v === 'string') : [];
}

interface JoinedFactRow {
  id: number | string;
  source_id: string;
  entity_slug: string | null;
  fact: string;
  kind: string;
  visibility: string;
  source: string;
  source_session: string | null;
  source_markdown_slug: string | null;
  confidence: number;
  valid_from: unknown;
  valid_until: unknown;
  expired_at: unknown;
  superseded_by: number | string | null;
  superseded_at: unknown;
  created_at: unknown;
  meta_scope_tag: string | null;
  meta_trigger_cue: string | null;
  meta_lesson_summary: string | null;
  meta_evidence_strength: string | null;
  meta_is_counterexample: boolean | null;
  meta_authority_tier: string | null;
  meta_authority_category: string | null;
  meta_parent_fact_ids: unknown;
  meta_parent_slugs: unknown;
  meta_reconcile_action: string | null;
  meta_superseded_ids: unknown;
  meta_ingested_at: unknown;
  meta_valid_from: unknown;
  meta_invalid_at: unknown;
  meta_invalidated_by: string | null;
  meta_json: unknown;
  util_shown_count: number | string | null;
  util_cited_count: number | string | null;
  util_refuted_count: number | string | null;
  util_independent_verified_count: number | string | null;
  util_lifecycle_state: string | null;
  util_cold_reason: string | null;
}

/**
 * Load all facts visible in `scope` with strict bi-temporal evaluation:
 *   - `known_as_of` enforces zero future leakage (drops rows ingested later,
 *     and masks supersessions/expiries recorded after `known_as_of`).
 *   - `as_of` enforces reality-time validity intervals `[valid_from, invalid_at)`.
 *   - Default (`!asOf && !knownAsOf && !includeInvalidated`) hides invalidated rows.
 */
export async function loadScopedFactsBiTemporal(
  engine: BrainEngine,
  scope: NormalizedScope,
  opts: BiTemporalQueryOpts,
): Promise<ProjectedBiTemporalFact[]> {
  const limit = Math.min(Math.max(1, opts.limit ?? 250), 1000);
  const rows = await engine.executeRaw<JoinedFactRow>(
    `SELECT f.id, f.source_id, f.entity_slug, f.fact, f.kind, f.visibility,
            f.source, f.source_session, f.source_markdown_slug, f.confidence,
            f.valid_from, f.valid_until, f.expired_at, f.superseded_by,
            COALESCE(sup_meta.ingested_at, sup.created_at) AS superseded_at,
            f.created_at,
            m.scope_tag AS meta_scope_tag,
            m.trigger_cue AS meta_trigger_cue,
            m.lesson_summary AS meta_lesson_summary,
            m.evidence_strength AS meta_evidence_strength,
            m.is_counterexample AS meta_is_counterexample,
            m.authority_tier AS meta_authority_tier,
            m.authority_category AS meta_authority_category,
            m.parent_fact_ids AS meta_parent_fact_ids,
            m.parent_slugs AS meta_parent_slugs,
            m.reconcile_action AS meta_reconcile_action,
            m.superseded_ids AS meta_superseded_ids,
            m.ingested_at AS meta_ingested_at,
            m.valid_from AS meta_valid_from,
            m.invalid_at AS meta_invalid_at,
            m.invalidated_by AS meta_invalidated_by,
            m.meta_json AS meta_json,
            u.shown_count AS util_shown_count,
            u.cited_count AS util_cited_count,
            u.refuted_count AS util_refuted_count,
            u.independent_verified_count AS util_independent_verified_count,
            u.lifecycle_state AS util_lifecycle_state,
            u.cold_reason AS util_cold_reason
       FROM facts f
       LEFT JOIN internal_memory_meta m ON m.source_id = f.source_id AND m.fact_id = f.id
       LEFT JOIN facts sup ON sup.id = f.superseded_by
       LEFT JOIN internal_memory_meta sup_meta ON sup_meta.source_id = f.source_id AND sup_meta.fact_id = f.superseded_by
       LEFT JOIN internal_memory_utility u ON u.source_id = f.source_id AND u.fact_id = f.id AND LOWER(u.scope_tag) = LOWER($5)
      WHERE f.source_id = $1
        AND ($2::text IS NULL OR LOWER(f.entity_slug) = LOWER($2::text))
        AND ($3::boolean = true OR f.visibility = 'world')
      ORDER BY f.id DESC
      LIMIT $4`,
    [
      scope.sourceId,
      opts.entity ?? null,
      scope.visibility === 'private',
      Math.max(limit * 3, 300),
      scope.scopeTag,
    ],
  );

  const now = new Date();
  const out: ProjectedBiTemporalFact[] = [];

  for (const row of rows) {
    // 1. Strict 5D scope guard
    if (!factVisibleInScope(scope, row)) continue;
    if (!scopeTagEquals(row.meta_scope_tag, scope)) {
      // Never cross subjects/accounts: strict match required when meta_scope_tag is stamped.
      continue;
    }

    const createdAt = toDate(row.created_at) ?? now;
    const ingestedAt = toDate(row.meta_ingested_at) ?? createdAt;
    const validFrom = toDate(row.meta_valid_from) ?? toDate(row.valid_from) ?? createdAt;
    const rawValidUntil = toDate(row.valid_until);
    const rawExpiredAt = toDate(row.expired_at);
    const rawMetaInvalidAt = toDate(row.meta_invalid_at);
    const supersededAt = toDate(row.superseded_at);
    const rawSupersededBy = row.superseded_by !== null && row.superseded_by !== undefined ? String(row.superseded_by) : null;

    // 2. System knowledge time (`known_as_of`) — zero future leakage!
    if (opts.knownAsOf && ingestedAt.getTime() > opts.knownAsOf.getTime()) continue;

    let effectiveSupersededBy = rawSupersededBy;
    let effectiveExpiredAt = rawExpiredAt;
    let effectiveMetaInvalidAt = rawMetaInvalidAt;
    let effectiveValidUntil = rawValidUntil;

    if (opts.knownAsOf) {
      const kMs = opts.knownAsOf.getTime();
      // If supersession was recorded AFTER known_as_of (even if backdated invalid_at <= known_as_of),
      // the fact was still active in the agent's knowledge at known_as_of!
      if (rawSupersededBy !== null && supersededAt && supersededAt.getTime() > kMs) {
        effectiveSupersededBy = null;
        effectiveExpiredAt = null;
        effectiveValidUntil = null;
        if (!row.meta_invalidated_by || row.meta_invalidated_by.startsWith('superseded_by:')) {
          effectiveMetaInvalidAt = null;
        } else if (effectiveMetaInvalidAt && effectiveMetaInvalidAt.getTime() > kMs) {
          effectiveMetaInvalidAt = null;
        }
      } else {
        if (effectiveMetaInvalidAt && effectiveMetaInvalidAt.getTime() > kMs) effectiveMetaInvalidAt = null;
        if (effectiveExpiredAt && effectiveExpiredAt.getTime() > kMs) effectiveExpiredAt = null;
      }
    }

    const effectiveInvalidAt = effectiveMetaInvalidAt ?? effectiveExpiredAt ?? (effectiveSupersededBy ? (supersededAt ?? effectiveValidUntil) : null);
    const upperBound = effectiveInvalidAt ?? effectiveValidUntil;
    const isInvalidated = Boolean(
      effectiveInvalidAt !== null ||
      effectiveSupersededBy !== null ||
      (effectiveValidUntil !== null && effectiveValidUntil.getTime() <= (opts.asOf ?? now).getTime()),
    );

    // 3. Reality time (`as_of`) or default active filter
    if (opts.asOf) {
      const aMs = opts.asOf.getTime();
      if (validFrom.getTime() > aMs) continue;
      if (upperBound && upperBound.getTime() <= aMs) continue;
    } else if (!opts.knownAsOf && !opts.includeInvalidated) {
      if (isInvalidated) continue;
    } else if (opts.knownAsOf && !opts.includeInvalidated) {
      if (isInvalidated) continue;
    }

    // 4. Temporal window pushdown (Chinese/English parsed query range)
    const eventTime = validFrom ?? ingestedAt;
    if (opts.windowSinceUtc && eventTime.getTime() < opts.windowSinceUtc.getTime()) continue;
    if (opts.windowUntilUtc && eventTime.getTime() > opts.windowUntilUtc.getTime()) continue;

    const authorityTier: AuthorityTier =
      row.meta_authority_tier === 'whitelist_non_decaying' || Boolean(row.meta_authority_category) || row.kind === 'commitment'
        ? 'whitelist_non_decaying'
        : 'standard';
    const shownCount = Number(row.util_shown_count ?? 0);
    const citedCount = Number(row.util_cited_count ?? 0);
    const refutedCount = Number(row.util_refuted_count ?? 0);
    const verifiedCount = Number(row.util_independent_verified_count ?? 0);
    const lifecycleState: MemoryLifecycleState = authorityTier === 'whitelist_non_decaying'
      ? 'active'
      : (row.util_lifecycle_state === 'cold_archived' ? 'cold_archived' : 'active');
    const coldReason = authorityTier === 'whitelist_non_decaying'
      ? null
      : (typeof row.util_cold_reason === 'string' ? row.util_cold_reason : null);
    if (lifecycleState === 'cold_archived' && !opts.includeCold && !opts.includeInvalidated) {
      continue;
    }

    const invalidatedBy = typeof row.meta_invalidated_by === 'string' ? row.meta_invalidated_by : null;
    const isWithdrawn = Boolean(
      (invalidatedBy && (invalidatedBy.startsWith('withdrawn:') || invalidatedBy.startsWith('cascade:'))) ||
      (effectiveExpiredAt !== null && effectiveSupersededBy === null),
    );
    const utilityWeight = computeUtilityWeight({
      shown_count: shownCount,
      cited_count: citedCount,
      refuted_count: refutedCount,
      independent_verified_count: verifiedCount,
      authority_tier: authorityTier,
    });

    const idStr = String(row.id);
    out.push({
      id: idStr,
      fact_id: idStr,
      source_id: row.source_id,
      entity_slug: row.entity_slug,
      fact: row.fact,
      kind: row.kind,
      visibility: row.visibility,
      provenance: row.source,
      source_session: row.source_session,
      source_markdown_slug: row.source_markdown_slug,
      confidence: typeof row.confidence === 'number' ? row.confidence : 1.0,
      created_at: createdAt.toISOString(),
      ingested_at: ingestedAt.toISOString(),
      recorded_at: ingestedAt.toISOString(),
      valid_from: validFrom.toISOString(),
      valid_until: effectiveValidUntil ? effectiveValidUntil.toISOString() : null,
      invalid_at: effectiveInvalidAt ? effectiveInvalidAt.toISOString() : null,
      expired_at: effectiveExpiredAt ? effectiveExpiredAt.toISOString() : null,
      superseded_by: effectiveSupersededBy,
      is_invalidated: isInvalidated,
      is_withdrawn: isWithdrawn,
      invalidated_by: invalidatedBy,
      trigger_cue: row.meta_trigger_cue,
      lesson_summary: row.meta_lesson_summary,
      evidence_strength: row.meta_evidence_strength ?? 'standard',
      is_counterexample: row.meta_is_counterexample === true,
      authority_tier: authorityTier,
      authority_category: (row.meta_authority_category as AuthorityCategory | null) ?? null,
      parent_fact_ids: parseTextArr(row.meta_parent_fact_ids),
      parent_slugs: parseTextArr(row.meta_parent_slugs),
      reconcile_action: row.meta_reconcile_action,
      superseded_ids: parseTextArr(row.meta_superseded_ids),
      lifecycle_state: lifecycleState,
      cold_reason: coldReason,
      shown_count: shownCount,
      cited_count: citedCount,
      refuted_count: refutedCount,
      independent_verified_count: verifiedCount,
      utility_weight: utilityWeight,
      meta_json: parseJsonObj(row.meta_json),
    });

    if (out.length >= limit) break;
  }

  return out;
}

export interface ProjectedTemporalEdge {
  id: string;
  from_ref: string;
  to_ref: string;
  edge_type: string;
  summary: string;
  provenance: string;
  fact_id: string | null;
  valid_from: string;
  invalid_at: string | null;
  ingested_at: string;
  superseded_by: string | null;
  is_invalidated: boolean;
}

export async function loadScopedTemporalEdges(
  engine: BrainEngine,
  scope: NormalizedScope,
  opts: { asOf: Date | null; knownAsOf: Date | null; includeInvalidated: boolean; ref?: string | null; limit?: number },
): Promise<ProjectedTemporalEdge[]> {
  const limit = Math.min(Math.max(1, opts.limit ?? 100), 500);
  const rows = await engine.executeRaw<Record<string, unknown>>(
    `SELECT e.id, e.from_ref, e.to_ref, e.edge_type, e.summary, e.provenance, e.fact_id,
            e.valid_from, e.invalid_at, e.ingested_at, e.superseded_by,
            sup.ingested_at AS superseded_ingested_at
       FROM internal_temporal_edges e
       LEFT JOIN internal_temporal_edges sup ON sup.id = e.superseded_by
      WHERE e.source_id = $1 AND e.scope_tag = $2
        AND ($3::text IS NULL OR LOWER(e.from_ref) = LOWER($3::text) OR LOWER(e.to_ref) = LOWER($3::text))
      ORDER BY e.ingested_at DESC
      LIMIT $4`,
    [scope.sourceId, scope.scopeTag, opts.ref ?? null, limit * 2],
  );

  const out: ProjectedTemporalEdge[] = [];
  for (const r of rows) {
    const validFrom = toDate(r.valid_from) ?? new Date();
    const ingestedAt = toDate(r.ingested_at) ?? validFrom;
    const rawInvalidAt = toDate(r.invalid_at);
    const supersededIngestedAt = toDate(r.superseded_ingested_at);
    let effectiveInvalidAt = rawInvalidAt;
    let effectiveSupersededBy = typeof r.superseded_by === 'string' ? r.superseded_by : null;

    if (opts.knownAsOf) {
      const kMs = opts.knownAsOf.getTime();
      if (ingestedAt.getTime() > kMs) continue;
      if (supersededIngestedAt && supersededIngestedAt.getTime() > kMs) {
        effectiveInvalidAt = null;
        effectiveSupersededBy = null;
      } else if (effectiveInvalidAt && effectiveInvalidAt.getTime() > kMs) {
        effectiveInvalidAt = null;
        effectiveSupersededBy = null;
      }
    }

    const isInvalidated = effectiveInvalidAt !== null;
    if (opts.asOf) {
      const aMs = opts.asOf.getTime();
      if (validFrom.getTime() > aMs) continue;
      if (effectiveInvalidAt && effectiveInvalidAt.getTime() <= aMs) continue;
    } else if (!opts.includeInvalidated && isInvalidated) {
      continue;
    }

    out.push({
      id: String(r.id),
      from_ref: String(r.from_ref),
      to_ref: String(r.to_ref),
      edge_type: String(r.edge_type),
      summary: String(r.summary ?? ''),
      provenance: String(r.provenance ?? ''),
      fact_id: r.fact_id !== null && r.fact_id !== undefined ? String(r.fact_id) : null,
      valid_from: validFrom.toISOString(),
      invalid_at: effectiveInvalidAt ? effectiveInvalidAt.toISOString() : null,
      ingested_at: ingestedAt.toISOString(),
      superseded_by: effectiveSupersededBy,
      is_invalidated: isInvalidated,
    });
    if (out.length >= limit) break;
  }
  return out;
}

function jsonRefsContainAny(raw: unknown, targets: ReadonlySet<string>): boolean {
  if (!raw) return false;
  const parsed = typeof raw === 'string'
    ? (() => { try { return JSON.parse(raw); } catch { return []; } })()
    : raw;
  if (!Array.isArray(parsed)) return false;
  for (const item of parsed) {
    if (typeof item === 'string') {
      const clean = item.trim();
      if (targets.has(clean) || targets.has(clean.replace(/^fact:/, '')) || targets.has(clean.replace(/^page:/, ''))) {
        return true;
      }
    } else if (item && typeof item === 'object') {
      const ref = (item as Record<string, unknown>).ref;
      if (typeof ref === 'string') {
        const clean = ref.trim();
        if (targets.has(clean) || targets.has(clean.replace(/^fact:/, '')) || targets.has(clean.replace(/^page:/, ''))) {
          return true;
        }
      }
    }
  }
  return false;
}

/**
 * Surgical cascade withdrawal within caller's strict `(source_id, scope_tag)`.
 * Invalidates:
 *   1. The withdrawn fact's sidecar meta + linked temporal edges.
 *   2. Derived facts citing the withdrawn fact/slug via `parent_fact_ids`/`parent_slugs` (multi-hop BFS).
 *   3. ONLY consolidation segments citing withdrawn facts/slugs or invalidated child segments
 *      (sibling segments in the exact same window remain `active`!).
 *   4. Mental models citing any withdrawn fact/slug/derived ref (marked `stale = true`).
 */
export async function cascadeWithdrawDerived(
  engine: BrainEngine,
  scope: NormalizedScope,
  target: { factId?: string; slug?: string; requestId: string; reason: string },
  forgetDerivedFact?: (factId: string) => Promise<void>,
): Promise<CascadeWithdrawalSummary> {
  const targetLabel = target.factId ? `fact:${target.factId}` : `page:${target.slug ?? 'unknown'}`;
  const reasonTag = `withdrawn:${targetLabel}`;
  const invalidatedFactIds = new Set<string>(target.factId ? [target.factId] : []);
  const invalidatedSlugs = new Set<string>(target.slug ? [target.slug] : []);
  const affectedFacts: string[] = [];
  const affectedEdges: string[] = [];
  const affectedSegments: CascadeWithdrawalSummary['consolidation_segments'] = [];
  const affectedModels: CascadeWithdrawalSummary['mental_models'] = [];

  if (target.factId && /^\d+$/.test(target.factId)) {
    const numId = Number(target.factId);
    await engine.executeRaw(
      `INSERT INTO internal_memory_meta (
         source_id, fact_id, scope_tag, domain, subject_id, account_id, peer_id, visibility,
         invalid_at, invalidated_by, updated_at
       ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, now(), $9, now())
       ON CONFLICT (source_id, fact_id) DO UPDATE SET
         invalid_at = COALESCE(internal_memory_meta.invalid_at, now()),
         invalidated_by = EXCLUDED.invalidated_by,
         updated_at = now()`,
      [scope.sourceId, numId, scope.scopeTag, scope.domain, scope.subjectId, scope.accountId ?? null, scope.peerId ?? null, scope.visibility, reasonTag],
    );

    const edgeRows = await engine.executeRaw<{ id: string }>(
      `UPDATE internal_temporal_edges
          SET invalid_at = COALESCE(invalid_at, now())
        WHERE source_id = $1 AND scope_tag = $2 AND fact_id = $3 AND invalid_at IS NULL
        RETURNING id`,
      [scope.sourceId, scope.scopeTag, numId],
    );
    for (const e of edgeRows) affectedEdges.push(String(e.id));
  }

  if (target.slug) {
    const edgeRows = await engine.executeRaw<{ id: string }>(
      `UPDATE internal_temporal_edges
          SET invalid_at = COALESCE(invalid_at, now())
        WHERE source_id = $1 AND scope_tag = $2
          AND (LOWER(from_ref) = LOWER($3) OR LOWER(to_ref) = LOWER($3) OR LOWER(from_ref) = LOWER($4) OR LOWER(to_ref) = LOWER($4))
          AND invalid_at IS NULL
        RETURNING id`,
      [scope.sourceId, scope.scopeTag, target.slug, `page:${target.slug}`],
    );
    for (const e of edgeRows) affectedEdges.push(String(e.id));
  }

  // Multi-hop BFS for derived facts within the same `(source_id, scope_tag)`
  let frontierFactIds = [...invalidatedFactIds];
  let frontierSlugs = [...invalidatedSlugs];
  for (let hop = 0; hop < 6 && (frontierFactIds.length > 0 || frontierSlugs.length > 0); hop++) {
    const derived = await engine.executeRaw<{ fact_id: number | string }>(
      `UPDATE internal_memory_meta
          SET invalid_at = now(), invalidated_by = $5, updated_at = now()
        WHERE source_id = $1 AND scope_tag = $2 AND invalid_at IS NULL
          AND (parent_fact_ids && $3::text[] OR parent_slugs && $4::text[])
        RETURNING fact_id`,
      [scope.sourceId, scope.scopeTag, frontierFactIds, frontierSlugs, `cascade:${targetLabel}`],
    );
    const nextIds: string[] = [];
    for (const d of derived) {
      const idStr = String(d.fact_id);
      if (invalidatedFactIds.has(idStr)) continue;
      invalidatedFactIds.add(idStr);
      affectedFacts.push(idStr);
      nextIds.push(idStr);
      if (forgetDerivedFact) {
        await forgetDerivedFact(idStr).catch(() => {});
      }
    }
    frontierFactIds = nextIds;
    frontierSlugs = [];
  }

  // Surgical consolidation segment invalidation (round 1: primary refs, round 2+: child segments)
  const factIdArr = [...invalidatedFactIds];
  const slugArr = [...invalidatedSlugs];
  const segRound1 = await engine.executeRaw<{ id: string; scale: string; window_key: string; segment_key: string }>(
    `UPDATE internal_consolidation_segments
        SET status = 'invalidated', invalidated_at = now(), invalidated_by_ref = $5, updated_at = now()
      WHERE source_id = $1 AND scope_tag = $2 AND status <> 'invalidated'
        AND (primary_fact_ids && $3::text[] OR primary_slugs && $4::text[])
      RETURNING id, scale, window_key, segment_key`,
    [scope.sourceId, scope.scopeTag, factIdArr, slugArr, targetLabel],
  );
  let childFrontier = segRound1.map(s => String(s.id));
  for (const s of segRound1) {
    affectedSegments.push({ id: String(s.id), scale: s.scale, window_key: s.window_key, segment_key: s.segment_key });
  }
  for (let hop = 0; hop < 5 && childFrontier.length > 0; hop++) {
    const parents = await engine.executeRaw<{ id: string; scale: string; window_key: string; segment_key: string }>(
      `UPDATE internal_consolidation_segments
          SET status = 'invalidated', invalidated_at = now(), invalidated_by_ref = $4, updated_at = now()
        WHERE source_id = $1 AND scope_tag = $2 AND status <> 'invalidated'
          AND child_segment_ids && $3::text[]
        RETURNING id, scale, window_key, segment_key`,
      [scope.sourceId, scope.scopeTag, childFrontier, `cascade:${targetLabel}`],
    );
    childFrontier = parents.map(s => String(s.id));
    for (const s of parents) {
      affectedSegments.push({ id: String(s.id), scale: s.scale, window_key: s.window_key, segment_key: s.segment_key });
    }
  }

  // Mark affected mental models stale within the same `(source_id, scope_tag)`
  const allRefs = new Set<string>([...factIdArr, ...slugArr, ...factIdArr.map(i => `fact:${i}`), ...slugArr.map(s => `page:${s}`)]);
  const modelRows = await engine.executeRaw<{
    id: string; topic: string; supporting_refs: unknown; counterexample_refs: unknown; causal_links: unknown;
  }>(
    `SELECT id, topic, supporting_refs, counterexample_refs, causal_links
       FROM internal_mental_models
      WHERE source_id = $1 AND LOWER(scope_tag) = LOWER($2)`,
    [scope.sourceId, scope.scopeTag],
  );
  for (const m of modelRows) {
    if (
      jsonRefsContainAny(m.supporting_refs, allRefs) ||
      jsonRefsContainAny(m.counterexample_refs, allRefs) ||
      jsonRefsContainAny(m.causal_links, allRefs)
    ) {
      const reason = `source_withdrawn:${targetLabel}`;
      await engine.executeRaw(
        `UPDATE internal_mental_models
            SET stale = true, stale_reason = $3, updated_at = now()
          WHERE id = $1::uuid AND source_id = $2 AND LOWER(scope_tag) = LOWER($4)`,
        [m.id, scope.sourceId, reason, scope.scopeTag],
      );
      affectedModels.push({ id: String(m.id), topic: m.topic, stale: true, reason });
    }
  }

  // Mark affected symmetric peer profiles stale within the same `(source_id, scope_tag)`
  const affectedPeerProfiles: NonNullable<CascadeWithdrawalSummary['peer_profiles']> = [];
  const peerRows = await engine.executeRaw<{
    id: string;
    peer_role: PeerRole;
    peer_id: string;
    supporting_refs: unknown;
    counterexample_refs: unknown;
    reliability_evidence: unknown;
  }>(
    `SELECT id, peer_role, peer_id, supporting_refs, counterexample_refs, reliability_evidence
       FROM internal_peer_profiles
      WHERE source_id = $1 AND LOWER(scope_tag) = LOWER($2)`,
    [scope.sourceId, scope.scopeTag],
  );
  for (const p of peerRows) {
    if (
      jsonRefsContainAny(p.supporting_refs, allRefs) ||
      jsonRefsContainAny(p.counterexample_refs, allRefs) ||
      jsonRefsContainAny(p.reliability_evidence, allRefs)
    ) {
      const reason = `source_withdrawn:${targetLabel}`;
      await engine.executeRaw(
        `UPDATE internal_peer_profiles
            SET stale = true, stale_reason = $3, updated_at = now()
          WHERE id = $1::uuid AND source_id = $2 AND LOWER(scope_tag) = LOWER($4)`,
        [p.id, scope.sourceId, reason, scope.scopeTag],
      );
      affectedPeerProfiles.push({ id: String(p.id), peer_role: p.peer_role, peer_id: p.peer_id, stale: true, reason });
    }
  }

  return {
    facts: affectedFacts,
    consolidation_segments: affectedSegments,
    mental_models: affectedModels,
    temporal_edges: affectedEdges,
    peer_profiles: affectedPeerProfiles,
  };
}
