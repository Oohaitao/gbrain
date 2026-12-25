/**
 * Phase 3 Deterministic Pre-Consolidation Triage Gate (Zero-LLM).
 *
 * Inspired by Hindsight's consolidation triage:
 *   - Runs before five-scale consolidation (and standalone via
 *     `POST /internal/v1/consolidation/triage`).
 *   - Filters out idle patrol/heartbeat/no-change wait/scan logs and trivial
 *     low-information noise into `cold_archived` so they never bloat summaries
 *     or waste model consolidation calls.
 *   - Authority-whitelisted entries, owner corrections, counterexamples,
 *     cognitive revisions, independently verified conclusions, and facts
 *     carrying causal/skill references ALWAYS pass straight through
 *     (`whitelist_bypass` or `keep`).
 */

import type { BrainEngine } from '../core/engine.ts';
import { ensureInternalCognitiveSchema } from './schema.ts';
import { validateScope } from './scope.ts';
import { loadScopedFactsBiTemporal, type ProjectedBiTemporalFact } from './bitemporal.ts';
import { extractReconcileText } from './reconcile.ts';
import type { NormalizedScope, TriageDecision, TriageSummary } from './types.ts';

const IDLE_PATROL_RE = /(?:heartbeat|health[ -]?check\s+ok|no\s+change(?:s)?(?:\s+detected)?|nothing\s+changed|no\s+new\s+(?:signal|event|alert|data|evidence|order|update)s?|routine\s+(?:scan|check|patrol|poll|wait)|idle\s+(?:scan|patrol|wait|tick|poll)|keep\s+waiting|continue\s+waiting|status\s*[:=]\s*(?:ok|idle|waiting|unchanged)|action\s*[:=]\s*(?:wait|scan|noop|poll)|例行巡查|常规巡查|空转|无变化|无状态变化|无新信号|无新事件|继续等待|维持等待|心跳正常|暂无异常)/i;

function nonEmptyString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : undefined;
}

function substantiveLength(text: string): number {
  const stripped = text
    .replace(/\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?Z?/g, ' ')
    .replace(/[\s\p{P}\p{S}]+/gu, '');
  return stripped.length;
}

export function classifyFactForTriage(fact: ProjectedBiTemporalFact): { decision: TriageDecision; reason: string } {
  const memCat = typeof fact.meta_json.memory_category === 'string'
    ? fact.meta_json.memory_category.trim().toLowerCase()
    : '';

  if (
    fact.authority_tier === 'whitelist_non_decaying' ||
    fact.authority_category !== null ||
    fact.kind === 'commitment' ||
    memCat === 'correction'
  ) {
    return { decision: 'whitelist_bypass', reason: 'authority_whitelist' };
  }
  if (fact.is_counterexample) {
    return { decision: 'keep', reason: 'counterexample' };
  }
  if (fact.kind === 'correction' || fact.kind === 'revision') {
    return { decision: 'keep', reason: 'cognitive_revision' };
  }
  if (
    fact.reconcile_action === 'SUPERSEDE' ||
    fact.reconcile_action === 'UPDATE' ||
    fact.superseded_ids.length > 0
  ) {
    return { decision: 'keep', reason: 'supersession_or_update' };
  }
  if (
    fact.independent_verified_count > 0 ||
    fact.evidence_strength === 'independent' ||
    fact.evidence_strength === 'authoritative' ||
    fact.evidence_strength === 'strong'
  ) {
    return { decision: 'keep', reason: 'verified_evidence' };
  }
  if (fact.cited_count > 0) {
    return { decision: 'keep', reason: 'cited_in_work' };
  }
  const hasEvidenceRefs = Array.isArray(fact.meta_json.evidence_refs) && fact.meta_json.evidence_refs.length > 0;
  if (
    fact.parent_fact_ids.length > 0 ||
    fact.parent_slugs.length > 0 ||
    (fact.trigger_cue && fact.trigger_cue.trim().length >= 4) ||
    Boolean(fact.meta_json.skill_ref || fact.meta_json.causal_ref || hasEvidenceRefs)
  ) {
    return { decision: 'keep', reason: 'causal_or_skill_ref' };
  }

  if (fact.lifecycle_state === 'cold_archived') {
    return { decision: 'cold_archived', reason: 'already_cold_archived' };
  }

  const businessText = extractReconcileText(fact.fact).text;
  if (IDLE_PATROL_RE.test(businessText)) {
    return { decision: 'cold_archived', reason: 'idle_patrol_wait_scan' };
  }
  if (substantiveLength(businessText) < 12) {
    return { decision: 'cold_archived', reason: 'low_info_noise' };
  }

  return { decision: 'keep', reason: 'substantive_fact' };
}

export async function runDeterministicTriage(
  engine: BrainEngine,
  scope: NormalizedScope,
  facts: ProjectedBiTemporalFact[],
  opts: { dryRun?: boolean; reEvaluate?: boolean } = {},
): Promise<TriageSummary> {
  await ensureInternalCognitiveSchema(engine);

  const existingMap = new Map<string, { decision: TriageDecision; reason: string }>();
  if (!opts.reEvaluate && facts.length > 0) {
    const ids = facts.map(f => Number(f.fact_id)).filter(n => Number.isSafeInteger(n) && n > 0);
    if (ids.length > 0) {
      const rows = await engine.executeRaw<{ fact_id: number | string; triage_decision: TriageDecision; reason: string }>(
        `SELECT fact_id, triage_decision, reason
           FROM internal_triage_log
          WHERE source_id = $1 AND LOWER(scope_tag) = LOWER($2)
            AND fact_id = ANY($3::bigint[])`,
        [scope.sourceId, scope.scopeTag, ids],
      );
      for (const r of rows) {
        existingMap.set(String(r.fact_id), { decision: r.triage_decision, reason: r.reason });
      }
    }
  }

  const keptIds: string[] = [];
  const whitelistBypassIds: string[] = [];
  const coldArchivedIds: string[] = [];
  const skippedIds: string[] = [];
  const reasonCounts: Record<string, number> = {};
  const decisions: TriageSummary['decisions'] = [];

  for (const fact of facts) {
    const existing = existingMap.get(fact.fact_id);
    const evaluated = existing ?? classifyFactForTriage(fact);
    const { decision, reason } = evaluated;

    reasonCounts[reason] = (reasonCounts[reason] ?? 0) + 1;
    decisions.push({ fact_id: fact.fact_id, triage_decision: decision, reason });
    if (decision === 'whitelist_bypass') whitelistBypassIds.push(fact.fact_id);
    else if (decision === 'keep') keptIds.push(fact.fact_id);
    else if (decision === 'cold_archived') coldArchivedIds.push(fact.fact_id);
    else skippedIds.push(fact.fact_id);

    if (opts.dryRun || existing) continue;

    const numId = Number(fact.fact_id);
    if (!Number.isSafeInteger(numId) || numId <= 0) continue;

    await engine.executeRaw(
      `INSERT INTO internal_triage_log (source_id, scope_tag, fact_id, triage_decision, reason, triaged_at)
       VALUES ($1, $2, $3, $4, $5, now())
       ON CONFLICT (source_id, scope_tag, fact_id) DO UPDATE SET
         triage_decision = EXCLUDED.triage_decision,
         reason = EXCLUDED.reason,
         triaged_at = now()`,
      [scope.sourceId, scope.scopeTag, numId, decision, reason],
    );

    if (decision === 'cold_archived') {
      await engine.executeRaw(
        `INSERT INTO internal_memory_utility (
           source_id, scope_tag, fact_id, lifecycle_state, cold_reason, cold_archived_at, updated_at
         ) VALUES ($1, $2, $3, 'cold_archived', $4, now(), now())
         ON CONFLICT (source_id, scope_tag, fact_id) DO UPDATE SET
           lifecycle_state = 'cold_archived',
           cold_reason = EXCLUDED.cold_reason,
           cold_archived_at = COALESCE(internal_memory_utility.cold_archived_at, now()),
           updated_at = now()`,
        [scope.sourceId, scope.scopeTag, numId, `triage:${reason}`],
      );
    }
  }

  return {
    llm_calls: 0,
    kept_ids: keptIds,
    whitelist_bypass_ids: whitelistBypassIds,
    cold_archived_ids: coldArchivedIds,
    skipped_ids: skippedIds,
    reason_counts: reasonCounts,
    decisions,
  };
}

export async function handleConsolidationTriage(
  deps: { engine: BrainEngine },
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  await ensureInternalCognitiveSchema(deps.engine);
  const dryRun = body.dry_run === true;
  const reEvaluate = body.re_evaluate === true;
  const sinceFactId = Number(body.since_fact_id) || 0;
  const idFilter = Array.isArray(body.fact_ids)
    ? new Set(body.fact_ids.map(v => String(v).trim().replace(/^fact:/i, '')).filter(Boolean))
    : null;

  const allFacts = await loadScopedFactsBiTemporal(deps.engine, scope, {
    asOf: null,
    knownAsOf: null,
    includeInvalidated: false,
    includeCold: true,
    entity: nonEmptyString(body.entity) ?? null,
    limit: Math.min(Math.max(1, Math.floor(Number(body.limit) || 250)), 1000),
  });
  const candidates = allFacts.filter(f => {
    if (f.meta_json.is_consolidation_summary === true) return false;
    if (sinceFactId > 0 && Number(f.fact_id) <= sinceFactId) return false;
    if (idFilter && !idFilter.has(f.fact_id)) return false;
    return true;
  });

  const summary = await runDeterministicTriage(deps.engine, scope, candidates, { dryRun, reEvaluate });
  return {
    status: 200,
    body: {
      ok: true,
      api_version: 1,
      source_id: scope.sourceId,
      scope_domain: scope.domain,
      dry_run: dryRun,
      total_evaluated: candidates.length,
      ...summary,
    },
  };
}

export async function loadTriageSummary(
  engine: BrainEngine,
  scope: NormalizedScope,
): Promise<{
  keep_count: number;
  whitelist_bypass_count: number;
  cold_archived_count: number;
  skipped_count: number;
  reason_counts: Record<string, number>;
}> {
  await ensureInternalCognitiveSchema(engine);
  const rows = await engine.executeRaw<{ triage_decision: TriageDecision; reason: string; n: number | string }>(
    `SELECT triage_decision, reason, COUNT(*) AS n
       FROM internal_triage_log
      WHERE source_id = $1 AND LOWER(scope_tag) = LOWER($2)
      GROUP BY triage_decision, reason`,
    [scope.sourceId, scope.scopeTag],
  );
  let keepCount = 0;
  let whitelistCount = 0;
  let coldCount = 0;
  let skippedCount = 0;
  const reasonCounts: Record<string, number> = {};
  for (const r of rows) {
    const n = Number(r.n ?? 0);
    reasonCounts[r.reason] = (reasonCounts[r.reason] ?? 0) + n;
    if (r.triage_decision === 'keep') keepCount += n;
    else if (r.triage_decision === 'whitelist_bypass') whitelistCount += n;
    else if (r.triage_decision === 'cold_archived') coldCount += n;
    else skippedCount += n;
  }
  return {
    keep_count: keepCount,
    whitelist_bypass_count: whitelistCount,
    cold_archived_count: coldCount,
    skipped_count: skippedCount,
    reason_counts: reasonCounts,
  };
}
