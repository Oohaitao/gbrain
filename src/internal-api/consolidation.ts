/**
 * Phase 2 Five-Scale Incremental Consolidation (day / week / month / quarter / year).
 *
 * Key invariants:
 *   1. Calendar windows use explicit timezone (default `Asia/Shanghai`),
 *      weeks start Monday, stored with exact UTC bounds.
 *   2. Per-`(source_id, scope_tag, scale)` incremental watermark guarantees
 *      idempotent replays and ZERO model calls (`llm_calls: 0`) on empty windows.
 *   3. Unrelated facts within the same window become SEPARATE segments so a
 *      surgical withdrawal invalidates ONLY the segment(s) citing that primary
 *      source and preserves all sibling segments intact.
 *   4. Multi-scale rollups record `child_segment_ids` + `child_versions`, and
 *      count `independent_evidence_count` strictly over unique primary facts
 *      (nested summaries NEVER inflate independent verification counts).
 *   5. Authority-whitelisted entries (`core_identity`, `active_authorization`,
 *      `hard_risk_limit`, `owner_correction`, `open_commitment`) are marked
 *      `authority_preserved = true` (non-decaying).
 */

import { createHash, randomUUID } from 'node:crypto';
import type { BrainEngine } from '../core/engine.ts';
import { opError } from '../core/ops/contract.ts';
import { ensureInternalCognitiveSchema } from './schema.ts';
import { validateScope } from './scope.ts';
import { loadScopedFactsBiTemporal, parseOptionalIso, type ProjectedBiTemporalFact } from './bitemporal.ts';
import { tokenOverlapScore } from './reconcile.ts';
import { calendarWindowForTimestamp, DEFAULT_TIMEZONE, validateTimezone } from './temporal-zh.ts';
import { loadTriageSummary, runDeterministicTriage } from './triage.ts';
import {
  CONSOLIDATION_SCALES,
  type ConsolidationScale,
  type ConsolidationSegmentRecord,
  type TriageSummary,
} from './types.ts';

function nonEmptyString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : undefined;
}

function toIso(raw: unknown): string {
  if (raw instanceof Date) return raw.toISOString();
  const ms = Date.parse(String(raw ?? ''));
  return Number.isFinite(ms) ? new Date(ms).toISOString() : new Date().toISOString();
}

function parseTextArr(raw: unknown): string[] {
  return Array.isArray(raw) ? raw.filter((v): v is string => typeof v === 'string') : [];
}

function parseJsonArr<T>(raw: unknown): T[] {
  if (Array.isArray(raw)) return raw as T[];
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed as T[] : [];
    } catch {
      return [];
    }
  }
  return [];
}

function rowToSegment(row: Record<string, unknown>): ConsolidationSegmentRecord {
  return {
    id: String(row.id),
    source_id: String(row.source_id),
    domain: String(row.domain) as ConsolidationSegmentRecord['domain'],
    subject_id: String(row.subject_id),
    account_id: typeof row.account_id === 'string' ? row.account_id : null,
    visibility: String(row.visibility) as ConsolidationSegmentRecord['visibility'],
    scale: String(row.scale) as ConsolidationScale,
    window_key: String(row.window_key),
    window_start_utc: toIso(row.window_start_utc),
    window_end_utc: toIso(row.window_end_utc),
    timezone: String(row.timezone ?? DEFAULT_TIMEZONE),
    segment_key: String(row.segment_key),
    summary_text: String(row.summary_text ?? ''),
    primary_fact_ids: parseTextArr(row.primary_fact_ids),
    primary_slugs: parseTextArr(row.primary_slugs),
    child_segment_ids: parseTextArr(row.child_segment_ids),
    child_versions: parseJsonArr<ConsolidationSegmentRecord['child_versions'][number]>(row.child_versions),
    independent_evidence_count: Number(row.independent_evidence_count ?? 0),
    authority_preserved: row.authority_preserved === true,
    version: Number(row.version ?? 1),
    status: String(row.status ?? 'active') as ConsolidationSegmentRecord['status'],
    invalidated_at: row.invalidated_at ? toIso(row.invalidated_at) : null,
    invalidated_by_ref: typeof row.invalidated_by_ref === 'string' ? row.invalidated_by_ref : null,
    created_at: toIso(row.created_at),
    updated_at: toIso(row.updated_at),
  };
}

function sha256Short(input: string): string {
  return createHash('sha256').update(input).digest('hex').slice(0, 24);
}

/**
 * Partition facts within one calendar window into independent topic clusters.
 * Unrelated facts MUST land in separate segments so surgical invalidation
 * never hits an unrelated sibling in the same window.
 */
function clusterFactsByTopic(facts: ProjectedBiTemporalFact[]): ProjectedBiTemporalFact[][] {
  const clusters: ProjectedBiTemporalFact[][] = [];
  for (const fact of facts) {
    const cue = fact.trigger_cue?.trim().toLowerCase() || '';
    const topic = typeof fact.meta_json.topic === 'string' ? fact.meta_json.topic.trim().toLowerCase() : '';
    let placed = false;
    for (const cluster of clusters) {
      const rep = cluster[0]!;
      const repCue = rep.trigger_cue?.trim().toLowerCase() || '';
      const repTopic = typeof rep.meta_json.topic === 'string' ? rep.meta_json.topic.trim().toLowerCase() : '';
      const sameExplicitTopic = Boolean(topic && repTopic && topic === repTopic);
      const sameCue = Boolean(cue && repCue && cue === repCue);
      const lexicalClose = tokenOverlapScore(fact.fact, rep.fact) >= 0.42;
      if (sameExplicitTopic || sameCue || lexicalClose) {
        cluster.push(fact);
        placed = true;
        break;
      }
    }
    if (!placed) clusters.push([fact]);
  }
  return clusters;
}

interface ExplicitPartInput {
  scale: ConsolidationScale;
  window_key: string;
  summary: string;
  fact_ids: string[];
  slugs?: string[];
  segment_key?: string;
}

function parseScales(raw: unknown): ConsolidationScale[] {
  if (!Array.isArray(raw) || raw.length === 0) return [...CONSOLIDATION_SCALES];
  const valid = raw.filter((s): s is ConsolidationScale => (CONSOLIDATION_SCALES as readonly string[]).includes(String(s)));
  if (valid.length === 0) {
    throw opError('invalid_params', `scales must be drawn from: ${CONSOLIDATION_SCALES.join(', ')}.`, 'Pass valid consolidation scale names.');
  }
  // Always process lower scales before higher scales so parent rollups link child_segment_ids accurately.
  return CONSOLIDATION_SCALES.filter(s => valid.includes(s));
}

function parseExplicitParts(raw: unknown): ExplicitPartInput[] {
  if (!Array.isArray(raw)) return [];
  const out: ExplicitPartInput[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const rec = item as Record<string, unknown>;
    const scale = String(rec.scale ?? '') as ConsolidationScale;
    const windowKey = nonEmptyString(rec.window_key);
    const summary = nonEmptyString(rec.summary);
    const factIds = Array.isArray(rec.fact_ids)
      ? [...new Set(rec.fact_ids.map(v => String(v).trim()).filter(Boolean))]
      : [];
    if (!(CONSOLIDATION_SCALES as readonly string[]).includes(scale) || !windowKey || !summary || factIds.length === 0) continue;
    const slugs = Array.isArray(rec.slugs)
      ? [...new Set(rec.slugs.map(v => String(v).trim()).filter(Boolean))]
      : [];
    out.push({ scale, window_key: windowKey, summary, fact_ids: factIds, slugs, segment_key: nonEmptyString(rec.segment_key) });
  }
  return out;
}

type CandidateSeg = {
  windowKey: string;
  windowStartUtc: string;
  windowEndUtc: string;
  segmentKey: string;
  summaryText: string;
  facts: ProjectedBiTemporalFact[];
  primarySlugs: string[];
};

function buildScaleCandidateSegments(
  scale: ConsolidationScale,
  scaleParts: ExplicitPartInput[],
  eligible: ProjectedBiTemporalFact[],
  primaryById: ReadonlyMap<string, ProjectedBiTemporalFact>,
  timezone: string,
  nowDate: Date,
  onlyClosed: boolean,
): CandidateSeg[] {
  const toWrite: CandidateSeg[] = [];
  if (scaleParts.length > 0) {
    for (const part of scaleParts) {
      const partFacts: ProjectedBiTemporalFact[] = [];
      for (const fid of part.fact_ids) {
        const found = primaryById.get(fid);
        if (!found) {
          throw opError('scope_denied', `Consolidation part references fact:${fid} outside caller scope or inactive.`, 'Reference only active primary facts inside caller scope.');
        }
        partFacts.push(found);
      }
      const refTs = new Date(partFacts[0]!.valid_from ?? partFacts[0]!.created_at);
      const w = calendarWindowForTimestamp(refTs, scale, timezone);
      const primaryIds = [...new Set(partFacts.map(f => f.fact_id))].sort();
      const segKey = part.segment_key ?? `seg-${sha256Short(`${part.window_key}:${primaryIds.join(',')}`)}`;
      toWrite.push({
        windowKey: part.window_key,
        windowStartUtc: w.windowStartUtc,
        windowEndUtc: w.windowEndUtc,
        segmentKey: segKey,
        summaryText: part.summary,
        facts: partFacts,
        primarySlugs: [...new Set([...(part.slugs ?? []), ...partFacts.map(f => f.source_markdown_slug).filter((s): s is string => Boolean(s))])].sort(),
      });
    }
    return toWrite;
  }

  const byWindow = new Map<string, { meta: ReturnType<typeof calendarWindowForTimestamp>; facts: ProjectedBiTemporalFact[] }>();
  for (const f of eligible) {
    const ts = new Date(f.valid_from ?? f.created_at);
    const w = calendarWindowForTimestamp(ts, scale, timezone);
    if (onlyClosed && Date.parse(w.windowEndUtc) > nowDate.getTime()) continue;
    const bucket = byWindow.get(w.windowKey) ?? { meta: w, facts: [] };
    bucket.facts.push(f);
    byWindow.set(w.windowKey, bucket);
  }
  for (const [windowKey, bucket] of byWindow) {
    for (const cluster of clusterFactsByTopic(bucket.facts)) {
      const primaryIds = [...new Set(cluster.map(f => f.fact_id))].sort();
      const segKey = `seg-${sha256Short(`${windowKey}:${primaryIds.join(',')}`)}`;
      const summaryLines = cluster.map(f =>
        `${f.authority_tier === 'whitelist_non_decaying' ? '[AUTHORITY] ' : ''}${f.is_counterexample ? '[COUNTEREXAMPLE] ' : ''}${f.fact.slice(0, 180)}`,
      );
      const primarySlugs = [...new Set(cluster.map(f => f.source_markdown_slug).filter((s): s is string => Boolean(s)))].sort();
      toWrite.push({
        windowKey,
        windowStartUtc: bucket.meta.windowStartUtc,
        windowEndUtc: bucket.meta.windowEndUtc,
        segmentKey: segKey,
        summaryText: `[${windowKey}] ${summaryLines.join(' ; ')}`,
        facts: cluster,
        primarySlugs,
      });
    }
  }
  return toWrite;
}

export async function handleConsolidationRun(
  deps: { engine: BrainEngine },
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  await ensureInternalCognitiveSchema(deps.engine);
  const scales = parseScales(body.scales);
  const timezone = validateTimezone(body.timezone);
  const nowDate = parseOptionalIso(body.now, 'now') ?? new Date();
  const onlyClosed = body.only_closed_windows === true;
  const dryRun = body.dry_run === true;
  const explicitParts = parseExplicitParts(body.parts);

  // Load existing watermarks strictly for caller scope.
  const wmRows = await deps.engine.executeRaw<Record<string, unknown>>(
    `SELECT * FROM internal_consolidation_watermarks WHERE source_id = $1 AND LOWER(scope_tag) = LOWER($2)`,
    [scope.sourceId, scope.scopeTag],
  );
  const watermarkByScale = new Map<ConsolidationScale, { lastFactId: number; lastWindowKey: string | null }>();
  for (const row of wmRows) {
    watermarkByScale.set(String(row.scale) as ConsolidationScale, {
      lastFactId: Number(row.last_fact_id ?? 0),
      lastWindowKey: typeof row.last_window_key === 'string' ? row.last_window_key : null,
    });
  }

  // Load active in-scope PRIMARY facts only (never re-count consolidation summaries as primary evidence).
  const allFacts = await loadScopedFactsBiTemporal(deps.engine, scope, {
    asOf: null,
    knownAsOf: null,
    includeInvalidated: false,
    includeCold: true,
    limit: 500,
  });
  const primaryFacts = allFacts.filter(f => f.meta_json.is_consolidation_summary !== true);
  const primaryById = new Map(primaryFacts.map(f => [f.fact_id, f]));

  // Pre-consolidation deterministic triage (zero-LLM): filter idle patrol/wait/scan noise
  // before entering five-scale consolidation summaries while keeping all whitelist & key facts.
  let triageSummary: TriageSummary | null = null;
  const blockedByTriage = new Set<string>();
  if (explicitParts.length === 0 && body.skip_triage !== true) {
    const minWm = Math.min(...scales.map(s => watermarkByScale.get(s)?.lastFactId ?? 0));
    const toTriage = primaryFacts.filter(
      f => Number(f.fact_id) > minWm && Date.parse(f.valid_from ?? f.created_at) <= nowDate.getTime(),
    );
    if (toTriage.length > 0) {
      triageSummary = await runDeterministicTriage(deps.engine, scope, toTriage, { dryRun });
      for (const id of triageSummary.cold_archived_ids) blockedByTriage.add(id);
      for (const id of triageSummary.skipped_ids) blockedByTriage.add(id);
    }
  }

  const writtenSegments: ConsolidationSegmentRecord[] = [];
  const scalesRun: ConsolidationScale[] = [];
  const existingSegmentsCache: Array<{ id: string; scale: ConsolidationScale; window_key: string; version: number; primary_fact_ids: string[] }> = [];

  const loadExistingActiveSegments = async () => {
    const rows = await deps.engine.executeRaw<Record<string, unknown>>(
      `SELECT id, scale, window_key, version, primary_fact_ids
         FROM internal_consolidation_segments
        WHERE source_id = $1 AND scope_tag = $2 AND status = 'active'`,
      [scope.sourceId, scope.scopeTag],
    );
    existingSegmentsCache.length = 0;
    for (const r of rows) {
      existingSegmentsCache.push({
        id: String(r.id),
        scale: String(r.scale) as ConsolidationScale,
        window_key: String(r.window_key),
        version: Number(r.version ?? 1),
        primary_fact_ids: parseTextArr(r.primary_fact_ids),
      });
    }
  };
  await loadExistingActiveSegments();

  const scaleOrder = (s: ConsolidationScale) => CONSOLIDATION_SCALES.indexOf(s);

  for (const scale of scales) {
    const wm = watermarkByScale.get(scale) ?? { lastFactId: 0, lastWindowKey: null };
    const scaleParts = explicitParts.filter(p => p.scale === scale);

    // Filter primary facts strictly above watermark and up to `nowDate`.
    const rawEligible = primaryFacts
      .filter(f => Number(f.fact_id) > wm.lastFactId && Date.parse(f.valid_from ?? f.created_at) <= nowDate.getTime())
      .sort((a, b) => Number(a.fact_id) - Number(b.fact_id));
    const eligible = rawEligible.filter(f => !blockedByTriage.has(f.fact_id));

    // Advance watermark across filtered-out idle noise so repeat runs stay zero-work no-ops.
    if (eligible.length === 0 && scaleParts.length === 0) {
      if (!dryRun && rawEligible.length > 0) {
        const skippedMaxId = Math.max(...rawEligible.map(f => Number(f.fact_id)));
        if (skippedMaxId > wm.lastFactId) {
          await deps.engine.executeRaw(
            `INSERT INTO internal_consolidation_watermarks (
               source_id, scope_tag, scale, timezone, last_window_key, last_fact_id, updated_at
             ) VALUES ($1, $2, $3, $4, $5, $6, now())
             ON CONFLICT (source_id, scope_tag, scale) DO UPDATE SET
               last_fact_id = GREATEST(internal_consolidation_watermarks.last_fact_id, EXCLUDED.last_fact_id),
               updated_at = now()`,
            [scope.sourceId, scope.scopeTag, scale, timezone, wm.lastWindowKey, skippedMaxId],
          );
        }
      }
      continue;
    }

    const toWrite = buildScaleCandidateSegments(scale, scaleParts, eligible, primaryById, timezone, nowDate, onlyClosed);

    if (toWrite.length === 0) continue;
    scalesRun.push(scale);

    let maxFactId = Math.max(wm.lastFactId, ...rawEligible.map(f => Number(f.fact_id)));
    let lastWindowKey = wm.lastWindowKey;
    let lastFactCreatedAt: string | null = null;

    for (const seg of toWrite) {
      const primaryFactIds = [...new Set(seg.facts.map(f => f.fact_id))].sort();
      const factSet = new Set(primaryFactIds);
      for (const f of seg.facts) {
        const n = Number(f.fact_id);
        if (n > maxFactId) {
          maxFactId = n;
          lastFactCreatedAt = f.created_at;
        }
      }
      lastWindowKey = seg.windowKey;

      // Link active lower-scale segments whose primary facts are covered by this segment (rollup lineage).
      const children = scaleOrder(scale) > 0
        ? existingSegmentsCache.filter(c =>
            scaleOrder(c.scale) < scaleOrder(scale) &&
            c.primary_fact_ids.length > 0 &&
            c.primary_fact_ids.every(id => factSet.has(id)),
          )
        : [];
      const childIds = [...new Set(children.map(c => c.id))];
      const childVersions = children.map(c => ({ id: c.id, scale: c.scale, window_key: c.window_key, version: c.version }));
      const authorityPreserved = seg.facts.some(f => f.authority_tier === 'whitelist_non_decaying');
      // NEVER double-count nested summaries as independent verification!
      const independentEvidenceCount = primaryFactIds.length;

      if (!dryRun) {
        const segId = randomUUID();
        const saved = await deps.engine.executeRaw<Record<string, unknown>>(
          `INSERT INTO internal_consolidation_segments (
             id, source_id, scope_tag, domain, subject_id, account_id, peer_id, visibility,
             scale, window_key, window_start_utc, window_end_utc, timezone, segment_key,
             summary_text, primary_fact_ids, primary_slugs, child_segment_ids, child_versions,
             independent_evidence_count, authority_preserved, version, status, created_at, updated_at
           ) VALUES (
             $1::uuid, $2, $3, $4, $5, $6, $7, $8,
             $9, $10, $11::timestamptz, $12::timestamptz, $13, $14,
             $15, $16::text[], $17::text[], $18::text[], $19::text::jsonb,
             $20, $21, 1, 'active', now(), now()
           )
           ON CONFLICT (source_id, scope_tag, scale, window_key, segment_key) DO UPDATE SET
             summary_text = EXCLUDED.summary_text,
             primary_fact_ids = EXCLUDED.primary_fact_ids,
             primary_slugs = EXCLUDED.primary_slugs,
             child_segment_ids = EXCLUDED.child_segment_ids,
             child_versions = EXCLUDED.child_versions,
             independent_evidence_count = EXCLUDED.independent_evidence_count,
             authority_preserved = EXCLUDED.authority_preserved,
             version = CASE
               WHEN internal_consolidation_segments.summary_text IS DISTINCT FROM EXCLUDED.summary_text
                 OR internal_consolidation_segments.child_segment_ids IS DISTINCT FROM EXCLUDED.child_segment_ids
               THEN internal_consolidation_segments.version + 1
               ELSE internal_consolidation_segments.version
             END,
             status = 'active',
             invalidated_at = NULL,
             invalidated_by_ref = NULL,
             updated_at = now()
           RETURNING *`,
          [
            segId, scope.sourceId, scope.scopeTag, scope.domain, scope.subjectId,
            scope.accountId ?? null, scope.peerId ?? null, scope.visibility,
            scale, seg.windowKey, seg.windowStartUtc, seg.windowEndUtc, timezone, seg.segmentKey,
            seg.summaryText, primaryFactIds, seg.primarySlugs, childIds, JSON.stringify(childVersions),
            independentEvidenceCount, authorityPreserved,
          ],
        );
        const rec = rowToSegment(saved[0]!);
        writtenSegments.push(rec);
        existingSegmentsCache.push({
          id: rec.id,
          scale: rec.scale,
          window_key: rec.window_key,
          version: rec.version,
          primary_fact_ids: rec.primary_fact_ids,
        });
      }
    }

    if (!dryRun && maxFactId > wm.lastFactId) {
      await deps.engine.executeRaw(
        `INSERT INTO internal_consolidation_watermarks (
           source_id, scope_tag, scale, timezone, last_window_key, last_fact_id, last_fact_created_at, updated_at
         ) VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz, now())
         ON CONFLICT (source_id, scope_tag, scale) DO UPDATE SET
           timezone = EXCLUDED.timezone,
           last_window_key = EXCLUDED.last_window_key,
           last_fact_id = GREATEST(internal_consolidation_watermarks.last_fact_id, EXCLUDED.last_fact_id),
           last_fact_created_at = COALESCE(EXCLUDED.last_fact_created_at, internal_consolidation_watermarks.last_fact_created_at),
           updated_at = now()`,
        [scope.sourceId, scope.scopeTag, scale, timezone, lastWindowKey, maxFactId, lastFactCreatedAt],
      );
    }
  }

  const finalWatermarks = await deps.engine.executeRaw<Record<string, unknown>>(
    `SELECT scale, timezone, last_window_key, last_fact_id, last_fact_created_at, updated_at
       FROM internal_consolidation_watermarks
      WHERE source_id = $1 AND scope_tag = $2
      ORDER BY scale`,
    [scope.sourceId, scope.scopeTag],
  );

  return {
    status: 200,
    body: {
      ok: true,
      api_version: 1,
      source_id: scope.sourceId,
      scope_domain: scope.domain,
      timezone,
      dry_run: dryRun,
      llm_calls: 0,
      noop: writtenSegments.length === 0,
      scales_run: scalesRun,
      segments_written: writtenSegments.length,
      segments: writtenSegments,
      ...(triageSummary ? { triage: triageSummary } : {}),
      watermarks: finalWatermarks.map(w => ({
        scale: String(w.scale),
        timezone: String(w.timezone),
        last_window_key: w.last_window_key ?? null,
        last_fact_id: Number(w.last_fact_id ?? 0),
        last_fact_created_at: w.last_fact_created_at ? toIso(w.last_fact_created_at) : null,
        updated_at: toIso(w.updated_at),
      })),
    },
  };
}

export async function handleConsolidationStatus(
  deps: { engine: BrainEngine },
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  await ensureInternalCognitiveSchema(deps.engine);
  const scaleFilter = nonEmptyString(body.scale);
  const windowFilter = nonEmptyString(body.window_key);
  const statusFilter = typeof body.status === 'string' && ['active', 'invalidated', 'stale', 'all'].includes(body.status)
    ? body.status
    : 'all';
  const limit = Math.min(Math.max(1, Number(body.limit) || 100), 500);

  const wmRows = await deps.engine.executeRaw<Record<string, unknown>>(
    `SELECT scale, timezone, last_window_key, last_fact_id, last_fact_created_at, updated_at
       FROM internal_consolidation_watermarks
      WHERE source_id = $1 AND LOWER(scope_tag) = LOWER($2)
        AND ($3::text IS NULL OR scale = $3::text)
      ORDER BY scale`,
    [scope.sourceId, scope.scopeTag, scaleFilter ?? null],
  );

  const segRows = await deps.engine.executeRaw<Record<string, unknown>>(
    `SELECT * FROM internal_consolidation_segments
      WHERE source_id = $1 AND LOWER(scope_tag) = LOWER($2)
        AND ($3::text IS NULL OR scale = $3::text)
        AND ($4::text IS NULL OR window_key = $4::text)
        AND ($5::text = 'all' OR status = $5::text)
      ORDER BY window_start_utc DESC, created_at ASC
      LIMIT $6`,
    [scope.sourceId, scope.scopeTag, scaleFilter ?? null, windowFilter ?? null, statusFilter, limit],
  );

  const [countRow] = await deps.engine.executeRaw<{ active_n: number | string; inv_n: number | string }>(
    `SELECT
       COALESCE(SUM(CASE WHEN status = 'active' THEN 1 ELSE 0 END), 0) AS active_n,
       COALESCE(SUM(CASE WHEN status = 'invalidated' THEN 1 ELSE 0 END), 0) AS inv_n
       FROM internal_consolidation_segments
      WHERE source_id = $1 AND LOWER(scope_tag) = LOWER($2)`,
    [scope.sourceId, scope.scopeTag],
  );

  const [authRow] = await deps.engine.executeRaw<{ n: number | string }>(
    `SELECT COUNT(*) AS n FROM internal_memory_meta
      WHERE source_id = $1 AND LOWER(scope_tag) = LOWER($2)
        AND authority_tier = 'whitelist_non_decaying' AND invalid_at IS NULL`,
    [scope.sourceId, scope.scopeTag],
  );
  const triageSummary = await loadTriageSummary(deps.engine, scope);

  return {
    status: 200,
    body: {
      ok: true,
      api_version: 1,
      source_id: scope.sourceId,
      scope_domain: scope.domain,
      watermarks: wmRows.map(w => ({
        scale: String(w.scale),
        timezone: String(w.timezone),
        last_window_key: w.last_window_key ?? null,
        last_fact_id: Number(w.last_fact_id ?? 0),
        last_fact_created_at: w.last_fact_created_at ? toIso(w.last_fact_created_at) : null,
        updated_at: toIso(w.updated_at),
      })),
      segments: segRows.map(rowToSegment),
      active_count: Number(countRow?.active_n ?? 0),
      invalidated_count: Number(countRow?.inv_n ?? 0),
      authority_whitelist_count: Number(authRow?.n ?? 0),
      triage_summary: triageSummary,
    },
  };
}
