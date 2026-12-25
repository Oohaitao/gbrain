/**
 * Phase 3 Retrieval Utility Closed-Loop & Memory Lifecycle Management.
 *
 * Inspired by OpenViking's `retrieval_stats` / `memory_lifecycle`:
 *   - Tracks `shown_count`, `cited_count`, `refuted_count`, and
 *     `independent_verified_count` per `(source_id, scope_tag, fact_id)`.
 *   - Strict idempotency per `(source_id, scope_tag, task_id, fact_id, event_type)`.
 *   - `independent_verified` rejects duplicate `work_id` or overlapping
 *     `[window_start, window_end]` intervals so repetition never inflates stability.
 *   - High-shown / zero-cited noise and repeatedly refuted items transition
 *     non-destructively to `cold_archived` (recoverable via `include_cold: true`
 *     or direct ID expand).
 *   - `authority_tier === 'whitelist_non_decaying'` (core identity, active
 *     authorization, hard risk limits, owner corrections, open commitments)
 *     is permanently immune to decay and cold archiving.
 */

import type { BrainEngine } from '../core/engine.ts';
import { opError } from '../core/ops/contract.ts';
import { ensureInternalCognitiveSchema } from './schema.ts';
import { factVisibleInScope, scopeTagEquals, validateScope } from './scope.ts';
import {
  UTILITY_EVENT_TYPES,
  type AuthorityTier,
  type MemoryLifecycleState,
  type MemoryUtilityRecord,
  type NormalizedScope,
  type UtilityEventType,
} from './types.ts';

const DEFAULT_COLD_SHOWN_THRESHOLD = 5;
const DEFAULT_COLD_REFUTED_THRESHOLD = 2;

function nonEmptyString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : undefined;
}

function toIsoOrNull(raw: unknown): string | null {
  if (!raw) return null;
  if (raw instanceof Date) return Number.isFinite(raw.getTime()) ? raw.toISOString() : null;
  const ms = Date.parse(String(raw));
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
}

function parseOptionalDate(raw: unknown, field: string): Date | null {
  if (raw === undefined || raw === null || raw === '') return null;
  if (typeof raw === 'number' && Number.isFinite(raw)) {
    const ms = raw > 1e12 ? raw : raw * 1000;
    return new Date(ms);
  }
  if (typeof raw === 'string') {
    const ms = Date.parse(raw.trim());
    if (Number.isFinite(ms)) return new Date(ms);
  }
  throw opError('invalid_params', `${field} must be a valid ISO timestamp or epoch number.`, `Pass a valid timestamp for ${field}.`);
}

function parseFactId(raw: unknown): number | null {
  const s = typeof raw === 'string' ? raw.trim().replace(/^fact:/i, '') : String(raw ?? '').trim();
  if (!/^\d+$/.test(s)) return null;
  const n = Number(s);
  return Number.isSafeInteger(n) && n > 0 ? n : null;
}

/**
 * Pure utility ranking weight computation.
 * Raw confidence & unweighted counters are never overwritten.
 * Authority-whitelisted memories have a hard non-decaying floor of `1.0`.
 */
export function computeUtilityWeight(metrics: {
  shown_count: number;
  cited_count: number;
  refuted_count: number;
  independent_verified_count: number;
  authority_tier: AuthorityTier;
}): number {
  const verBonus = 0.15 * Math.min(Math.max(0, metrics.independent_verified_count), 4);
  if (metrics.authority_tier === 'whitelist_non_decaying') {
    return Math.round((1.0 + verBonus) * 1000) / 1000;
  }
  const shown = Math.max(0, metrics.shown_count);
  const cited = Math.max(0, metrics.cited_count);
  const refuted = Math.max(0, metrics.refuted_count);
  const verified = Math.max(0, metrics.independent_verified_count);
  const citeBonus = cited > 0 ? 0.12 * (cited / Math.max(1, shown)) : 0;
  const shownZeroPenalty = shown >= 3 && cited === 0 ? 0.08 * Math.min(shown - 2, 5) : 0;
  const refutePenalty = 0.2 * Math.min(refuted, 3);
  const raw = 1.0 + 0.18 * Math.min(verified, 4) + citeBonus - shownZeroPenalty - refutePenalty;
  return Math.round(Math.max(0.1, Math.min(1.8, raw)) * 1000) / 1000;
}

interface NormalizedUtilityEventInput {
  factId: number;
  eventType: UtilityEventType;
  taskId: string;
  workId: string | null;
  windowStart: Date | null;
  windowEnd: Date | null;
  evidenceRef: string | null;
}

function parseUtilityEvents(body: Record<string, unknown>): NormalizedUtilityEventInput[] {
  const topTaskId = nonEmptyString(body.task_id) ?? nonEmptyString(body.work_id);
  const rawList = Array.isArray(body.events)
    ? body.events
    : (body.fact_id !== undefined || body.event_type !== undefined
        ? [{
            fact_id: body.fact_id,
            event_type: body.event_type,
            task_id: topTaskId,
            work_id: body.work_id,
            window_start: body.window_start,
            window_end: body.window_end,
            evidence_ref: body.evidence_ref,
          }]
        : []);

  if (rawList.length === 0 || rawList.length > 200) {
    throw opError('invalid_params', 'events must be a non-empty array of 1..200 utility events.', 'Pass events: [{ fact_id, event_type, task_id }].');
  }

  const out: NormalizedUtilityEventInput[] = [];
  for (const item of rawList) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      throw opError('invalid_params', 'Each utility event must be a JSON object.', 'Pass { fact_id, event_type, task_id }.');
    }
    const rec = item as Record<string, unknown>;
    const factId = parseFactId(rec.fact_id ?? rec.id);
    if (!factId) {
      throw opError('invalid_params', `Invalid fact_id "${String(rec.fact_id ?? rec.id ?? '')}".`, 'Pass a positive integer fact_id.');
    }
    const eventType = typeof rec.event_type === 'string' ? rec.event_type.trim() : '';
    if (!(UTILITY_EVENT_TYPES as readonly string[]).includes(eventType)) {
      throw opError('invalid_params', `Invalid event_type "${eventType}".`, `Allowed values: ${UTILITY_EVENT_TYPES.join(', ')}.`);
    }
    const taskId = nonEmptyString(rec.task_id) ?? nonEmptyString(rec.work_id) ?? topTaskId;
    if (!taskId) {
      throw opError('invalid_params', 'task_id (or work_id) is required for idempotent utility reporting.', 'Pass a non-empty task_id.');
    }
    const windowStart = parseOptionalDate(rec.window_start, 'window_start');
    const windowEnd = parseOptionalDate(rec.window_end, 'window_end');
    if (windowStart && windowEnd && windowEnd.getTime() <= windowStart.getTime()) {
      throw opError('invalid_params', 'window_end must be strictly after window_start.', 'Provide a valid [window_start, window_end] interval.');
    }
    out.push({
      factId,
      eventType: eventType as UtilityEventType,
      taskId,
      workId: nonEmptyString(rec.work_id) ?? null,
      windowStart,
      windowEnd,
      evidenceRef: nonEmptyString(rec.evidence_ref) ?? null,
    });
  }
  return out;
}

interface ScopedFactOwnership {
  id: number | string;
  source_id: string;
  entity_slug: string | null;
  source_markdown_slug: string | null;
  visibility: string;
  kind: string;
  source: string | null;
  source_session: string | null;
  meta_scope_tag: string | null;
  authority_tier: string | null;
  authority_category: string | null;
}

function isWhitelistedFact(row: ScopedFactOwnership): boolean {
  return (
    row.authority_tier === 'whitelist_non_decaying' ||
    Boolean(row.authority_category) ||
    row.kind === 'commitment'
  );
}

async function hasOverlappingVerification(
  engine: BrainEngine,
  scope: NormalizedScope,
  ev: NormalizedUtilityEventInput,
): Promise<boolean> {
  const existing = await engine.executeRaw<{
    work_id: string | null;
    window_start: unknown;
    window_end: unknown;
  }>(
    `SELECT work_id, window_start, window_end
       FROM internal_utility_events
      WHERE source_id = $1 AND LOWER(scope_tag) = LOWER($2)
        AND fact_id = $3 AND event_type = 'independent_verified'`,
    [scope.sourceId, scope.scopeTag, ev.factId],
  );
  for (const row of existing) {
    if (ev.workId && row.work_id && row.work_id.toLowerCase() === ev.workId.toLowerCase()) {
      return true;
    }
    if (ev.windowStart && ev.windowEnd && row.window_start && row.window_end) {
      const rStart = Date.parse(String(row.window_start));
      const rEnd = Date.parse(String(row.window_end));
      if (Number.isFinite(rStart) && Number.isFinite(rEnd)) {
        if (ev.windowStart.getTime() < rEnd && ev.windowEnd.getTime() > rStart) {
          return true;
        }
      }
    }
  }
  return false;
}

async function applyLifecycleTransition(
  engine: BrainEngine,
  scope: NormalizedScope,
  factId: number,
  whitelisted: boolean,
  coldShownThreshold: number,
  coldRefutedThreshold: number,
): Promise<{ row: Record<string, unknown>; lifecycleState: MemoryLifecycleState; coldReason: string | null }> {
  const [util] = await engine.executeRaw<Record<string, unknown>>(
    `SELECT * FROM internal_memory_utility
      WHERE source_id = $1 AND LOWER(scope_tag) = LOWER($2) AND fact_id = $3
      LIMIT 1`,
    [scope.sourceId, scope.scopeTag, factId],
  );
  const shown = Number(util?.shown_count ?? 0);
  const cited = Number(util?.cited_count ?? 0);
  const refuted = Number(util?.refuted_count ?? 0);
  const verified = Number(util?.independent_verified_count ?? 0);

  let nextState: MemoryLifecycleState = 'active';
  let coldReason: string | null = null;
  if (whitelisted) {
    nextState = 'active';
    coldReason = null;
  } else if (refuted >= coldRefutedThreshold && refuted > verified) {
    nextState = 'cold_archived';
    coldReason = 'repeatedly_refuted';
  } else if (shown >= coldShownThreshold && cited === 0 && verified === 0) {
    nextState = 'cold_archived';
    coldReason = 'high_shown_zero_cited';
  } else if (cited > 0 || verified > 0) {
    nextState = 'active';
    coldReason = null;
  } else {
    nextState = util?.lifecycle_state === 'cold_archived' ? 'cold_archived' : 'active';
    coldReason = typeof util?.cold_reason === 'string' ? util.cold_reason : null;
  }

  const prevState = util?.lifecycle_state === 'cold_archived' ? 'cold_archived' : 'active';
  if (nextState !== prevState || (whitelisted && util?.cold_reason)) {
    const [updated] = await engine.executeRaw<Record<string, unknown>>(
      `UPDATE internal_memory_utility
          SET lifecycle_state = $4,
              cold_reason = $5,
              cold_archived_at = CASE WHEN $4 = 'cold_archived' THEN COALESCE(cold_archived_at, now()) ELSE NULL END,
              updated_at = now()
        WHERE source_id = $1 AND LOWER(scope_tag) = LOWER($2) AND fact_id = $3
        RETURNING *`,
      [scope.sourceId, scope.scopeTag, factId, nextState, coldReason],
    );
    return { row: updated ?? util!, lifecycleState: nextState, coldReason };
  }
  return { row: util!, lifecycleState: nextState, coldReason };
}

export async function handleUtilityReport(
  deps: { engine: BrainEngine },
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  await ensureInternalCognitiveSchema(deps.engine);
  const events = parseUtilityEvents(body);
  const coldShownThreshold = Math.max(2, Math.floor(Number(body.cold_shown_threshold) || DEFAULT_COLD_SHOWN_THRESHOLD));
  const coldRefutedThreshold = Math.max(1, Math.floor(Number(body.cold_refuted_threshold) || DEFAULT_COLD_REFUTED_THRESHOLD));

  // Strict 5D ownership verification for ALL referenced fact IDs before writing anything.
  const uniqueIds = [...new Set(events.map(e => e.factId))];
  const ownedRows = await deps.engine.executeRaw<ScopedFactOwnership>(
    `SELECT f.id, f.source_id, f.entity_slug, f.source_markdown_slug, f.visibility,
            f.kind, f.source, f.source_session, m.scope_tag AS meta_scope_tag,
            m.authority_tier, m.authority_category
       FROM facts f
       LEFT JOIN internal_memory_meta m ON m.source_id = f.source_id AND m.fact_id = f.id
      WHERE f.source_id = $1 AND f.id = ANY($2::bigint[])`,
    [scope.sourceId, uniqueIds],
  );
  const rowById = new Map<number, ScopedFactOwnership>();
  for (const r of ownedRows) rowById.set(Number(r.id), r);
  for (const id of uniqueIds) {
    const row = rowById.get(id);
    if (!row || !factVisibleInScope(scope, row, { strictDomainOnly: true }) || !scopeTagEquals(row.meta_scope_tag, scope)) {
      throw opError(
        'scope_denied',
        `Fact:${id} is missing or outside caller scope (${scope.domain}/${scope.subjectId}).`,
        'Report utility events only for facts belonging to your declared 5D scope.',
      );
    }
  }

  let reported = 0;
  let deduplicated = 0;
  let skippedOverlap = 0;
  const coldArchivedIds = new Set<string>();
  const whitelistProtectedIds = new Set<string>();
  const results: Array<Record<string, unknown>> = [];

  for (const ev of events) {
    const row = rowById.get(ev.factId)!;
    const whitelisted = isWhitelistedFact(row);
    const tier: AuthorityTier = whitelisted ? 'whitelist_non_decaying' : 'standard';

    if (ev.eventType === 'independent_verified') {
      const exactDup = await deps.engine.executeRaw<{ task_id: string }>(
        `SELECT task_id FROM internal_utility_events
          WHERE source_id = $1 AND LOWER(scope_tag) = LOWER($2)
            AND task_id = $3 AND fact_id = $4 AND event_type = 'independent_verified'
          LIMIT 1`,
        [scope.sourceId, scope.scopeTag, ev.taskId, ev.factId],
      );
      if (exactDup.length > 0) {
        deduplicated++;
        results.push({ fact_id: String(ev.factId), event_type: ev.eventType, status: 'deduplicated' });
        continue;
      }
      if (await hasOverlappingVerification(deps.engine, scope, ev)) {
        skippedOverlap++;
        results.push({ fact_id: String(ev.factId), event_type: ev.eventType, status: 'skipped_overlap' });
        continue;
      }
    }

    const inserted = await deps.engine.executeRaw<{ fact_id: number | string }>(
      `INSERT INTO internal_utility_events (
         source_id, scope_tag, task_id, fact_id, event_type,
         work_id, window_start, window_end, evidence_ref, recorded_at
       ) VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz, $8::timestamptz, $9, now())
       ON CONFLICT (source_id, scope_tag, task_id, fact_id, event_type) DO NOTHING
       RETURNING fact_id`,
      [
        scope.sourceId,
        scope.scopeTag,
        ev.taskId,
        ev.factId,
        ev.eventType,
        ev.workId,
        ev.windowStart ? ev.windowStart.toISOString() : null,
        ev.windowEnd ? ev.windowEnd.toISOString() : null,
        ev.evidenceRef,
      ],
    );
    if (inserted.length === 0) {
      deduplicated++;
      results.push({ fact_id: String(ev.factId), event_type: ev.eventType, status: 'deduplicated' });
      continue;
    }

    const incShown = ev.eventType === 'shown' ? 1 : 0;
    const incCited = ev.eventType === 'cited' ? 1 : 0;
    const incRefuted = ev.eventType === 'refuted' ? 1 : 0;
    const incVerified = ev.eventType === 'independent_verified' ? 1 : 0;

    await deps.engine.executeRaw(
      `INSERT INTO internal_memory_utility (
         source_id, scope_tag, fact_id,
         shown_count, cited_count, refuted_count, independent_verified_count,
         last_shown_at, last_cited_at, last_refuted_at, lifecycle_state, updated_at
       ) VALUES (
         $1, $2, $3,
         $4, $5, $6, $7,
         CASE WHEN $4 > 0 THEN now() ELSE NULL END,
         CASE WHEN $5 > 0 THEN now() ELSE NULL END,
         CASE WHEN $6 > 0 THEN now() ELSE NULL END,
         'active', now()
       )
       ON CONFLICT (source_id, scope_tag, fact_id) DO UPDATE SET
         shown_count = internal_memory_utility.shown_count + EXCLUDED.shown_count,
         cited_count = internal_memory_utility.cited_count + EXCLUDED.cited_count,
         refuted_count = internal_memory_utility.refuted_count + EXCLUDED.refuted_count,
         independent_verified_count = internal_memory_utility.independent_verified_count + EXCLUDED.independent_verified_count,
         last_shown_at = COALESCE(EXCLUDED.last_shown_at, internal_memory_utility.last_shown_at),
         last_cited_at = COALESCE(EXCLUDED.last_cited_at, internal_memory_utility.last_cited_at),
         last_refuted_at = COALESCE(EXCLUDED.last_refuted_at, internal_memory_utility.last_refuted_at),
         updated_at = now()`,
      [scope.sourceId, scope.scopeTag, ev.factId, incShown, incCited, incRefuted, incVerified],
    );

    const transitioned = await applyLifecycleTransition(
      deps.engine,
      scope,
      ev.factId,
      whitelisted,
      coldShownThreshold,
      coldRefutedThreshold,
    );
    const weight = computeUtilityWeight({
      shown_count: Number(transitioned.row.shown_count ?? 0),
      cited_count: Number(transitioned.row.cited_count ?? 0),
      refuted_count: Number(transitioned.row.refuted_count ?? 0),
      independent_verified_count: Number(transitioned.row.independent_verified_count ?? 0),
      authority_tier: tier,
    });
    if (whitelisted) whitelistProtectedIds.add(String(ev.factId));
    if (transitioned.lifecycleState === 'cold_archived') coldArchivedIds.add(String(ev.factId));
    reported++;
    results.push({
      fact_id: String(ev.factId),
      event_type: ev.eventType,
      status: 'recorded',
      lifecycle_state: transitioned.lifecycleState,
      cold_reason: transitioned.coldReason,
      authority_tier: tier,
      utility_weight: weight,
    });
  }

  return {
    status: 200,
    body: {
      ok: true,
      api_version: 1,
      source_id: scope.sourceId,
      scope_domain: scope.domain,
      reported,
      deduplicated,
      skipped_overlap: skippedOverlap,
      cold_archived_ids: [...coldArchivedIds],
      whitelist_protected_ids: [...whitelistProtectedIds],
      results,
    },
  };
}

function rowToUtilityRecord(row: Record<string, unknown>): MemoryUtilityRecord {
  const tier: AuthorityTier = row.authority_tier === 'whitelist_non_decaying' || Boolean(row.authority_category) || row.fact_kind === 'commitment'
    ? 'whitelist_non_decaying'
    : 'standard';
  const shown = Number(row.shown_count ?? 0);
  const cited = Number(row.cited_count ?? 0);
  const refuted = Number(row.refuted_count ?? 0);
  const verified = Number(row.independent_verified_count ?? 0);
  const lifecycleState: MemoryLifecycleState = tier === 'whitelist_non_decaying'
    ? 'active'
    : (row.lifecycle_state === 'cold_archived' ? 'cold_archived' : 'active');
  return {
    fact_id: String(row.fact_id),
    shown_count: shown,
    cited_count: cited,
    refuted_count: refuted,
    independent_verified_count: verified,
    last_shown_at: toIsoOrNull(row.last_shown_at),
    last_cited_at: toIsoOrNull(row.last_cited_at),
    last_refuted_at: toIsoOrNull(row.last_refuted_at),
    lifecycle_state: lifecycleState,
    cold_reason: tier === 'whitelist_non_decaying' ? null : (typeof row.cold_reason === 'string' ? row.cold_reason : null),
    cold_archived_at: tier === 'whitelist_non_decaying' ? null : toIsoOrNull(row.cold_archived_at),
    authority_tier: tier,
    utility_weight: computeUtilityWeight({
      shown_count: shown,
      cited_count: cited,
      refuted_count: refuted,
      independent_verified_count: verified,
      authority_tier: tier,
    }),
    updated_at: toIsoOrNull(row.updated_at) ?? new Date().toISOString(),
  };
}

export async function handleUtilityStats(
  deps: { engine: BrainEngine },
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  await ensureInternalCognitiveSchema(deps.engine);
  const stateFilter = typeof body.lifecycle_state === 'string' && ['active', 'cold_archived', 'all'].includes(body.lifecycle_state)
    ? body.lifecycle_state
    : 'all';
  const limit = Math.min(Math.max(1, Math.floor(Number(body.limit) || 100)), 500);
  const factIds = Array.isArray(body.fact_ids)
    ? body.fact_ids.map(parseFactId).filter((n): n is number => n !== null)
    : null;

  const rows = await deps.engine.executeRaw<Record<string, unknown>>(
    `SELECT u.*, m.authority_tier, m.authority_category, f.kind AS fact_kind
       FROM internal_memory_utility u
       LEFT JOIN internal_memory_meta m ON m.source_id = u.source_id AND m.fact_id = u.fact_id
       LEFT JOIN facts f ON f.source_id = u.source_id AND f.id = u.fact_id
      WHERE u.source_id = $1
        AND LOWER(u.scope_tag) = LOWER($2)
        AND ($3::bigint[] IS NULL OR u.fact_id = ANY($3::bigint[]))
      ORDER BY u.updated_at DESC
      LIMIT $4`,
    [scope.sourceId, scope.scopeTag, factIds && factIds.length > 0 ? factIds : null, limit],
  );

  const allItems = rows.map(rowToUtilityRecord);
  const items = stateFilter === 'all' ? allItems : allItems.filter(r => r.lifecycle_state === stateFilter);

  return {
    status: 200,
    body: {
      ok: true,
      api_version: 1,
      source_id: scope.sourceId,
      scope_domain: scope.domain,
      items,
      total: items.length,
      active_count: allItems.filter(r => r.lifecycle_state === 'active').length,
      cold_archived_count: allItems.filter(r => r.lifecycle_state === 'cold_archived').length,
      whitelist_protected_count: allItems.filter(r => r.authority_tier === 'whitelist_non_decaying').length,
      total_shown: allItems.reduce((s, r) => s + r.shown_count, 0),
      total_cited: allItems.reduce((s, r) => s + r.cited_count, 0),
      total_refuted: allItems.reduce((s, r) => s + r.refuted_count, 0),
      total_independent_verified: allItems.reduce((s, r) => s + r.independent_verified_count, 0),
    },
  };
}

/**
 * Batch loader used by default `/memories/recall` to filter cold-archived noise
 * and gently adjust tie-break ranking without altering raw confidence.
 */
export async function loadUtilityMapForFacts(
  engine: BrainEngine,
  scope: NormalizedScope,
  factIds: Iterable<number>,
): Promise<Map<string, MemoryUtilityRecord>> {
  const unique = [...new Set([...factIds].filter(n => Number.isSafeInteger(n) && n > 0))];
  const map = new Map<string, MemoryUtilityRecord>();
  if (unique.length === 0) return map;
  await ensureInternalCognitiveSchema(engine);
  const rows = await engine.executeRaw<Record<string, unknown>>(
    `SELECT u.*, m.authority_tier, m.authority_category, f.kind AS fact_kind
       FROM internal_memory_utility u
       LEFT JOIN internal_memory_meta m ON m.source_id = u.source_id AND m.fact_id = u.fact_id
       LEFT JOIN facts f ON f.source_id = u.source_id AND f.id = u.fact_id
      WHERE u.source_id = $1 AND LOWER(u.scope_tag) = LOWER($2)
        AND u.fact_id = ANY($3::bigint[])`,
    [scope.sourceId, scope.scopeTag, unique],
  );
  for (const r of rows) {
    const rec = rowToUtilityRecord(r);
    map.set(rec.fact_id, rec);
  }
  return map;
}
