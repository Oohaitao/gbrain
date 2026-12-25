/**
 * Phase 3 On-Demand Dialectic Synthesis (`POST /internal/v1/memories/dialectic`).
 *
 * Inspired by Honcho's dialectic & Hindsight's reflect:
 *   - Dedicated to cross-quarter/cross-year reviews and complex multi-evidence
 *     questions (routine hot-path recall stays on `/memories/index` & `/memories/recall`).
 *   - Aggregates non-withdrawn active & superseded facts (reconstructing
 *     `prior_view -> counterexample/correction -> current_view`), mental models
 *     with version history, active five-scale consolidation segments, and
 *     symmetric peer profiles — strictly obeying 5D isolation,
 *     `internal_withdrawn_pages`, withdrawn fact exclusion, and `known_as_of`
 *     zero future leakage.
 *   - Default engine is deterministic zero-LLM synthesis with 100% traceable
 *     citations (`fact:<id>`, `page:<slug>`, `model:<id>`, `segment:<id>`,
 *     `peer:<id>`). Supports optional external synthesizer injection.
 */

import type { BrainEngine } from '../core/engine.ts';
import { opError } from '../core/ops/contract.ts';
import { ensureInternalCognitiveSchema } from './schema.ts';
import { validateScope } from './scope.ts';
import { parseTemporalIntent } from './temporal-zh.ts';
import { tokenOverlapScore } from './reconcile.ts';
import { loadScopedFactsBiTemporal, parseOptionalIso, type ProjectedBiTemporalFact } from './bitemporal.ts';
import {
  HISTORICAL_VERIFICATION_NOTICE,
  type DialecticCitation,
  type DialecticEvolutionStep,
  type DialecticSynthesizerFn,
  type NormalizedScope,
} from './types.ts';

function nonEmptyString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : undefined;
}

function truncate(text: string, maxLen = 180): string {
  const clean = text.replace(/\s+/g, ' ').trim();
  return clean.length <= maxLen ? clean : `${clean.slice(0, maxLen - 1)}…`;
}

function toIso(raw: unknown): string {
  if (raw instanceof Date) return raw.toISOString();
  const ms = Date.parse(String(raw ?? ''));
  return Number.isFinite(ms) ? new Date(ms).toISOString() : new Date().toISOString();
}

function parseJsonArr<T>(raw: unknown): T[] {
  if (Array.isArray(raw)) return raw as T[];
  if (typeof raw === 'string') {
    try {
      const p = JSON.parse(raw);
      return Array.isArray(p) ? p as T[] : [];
    } catch {
      return [];
    }
  }
  return [];
}

function refMatchesAnySet(ref: string, blocked: ReadonlySet<string>): boolean {
  const clean = ref.trim();
  if (blocked.has(clean)) return true;
  if (clean.startsWith('fact:') && blocked.has(clean.slice(5))) return true;
  if (clean.startsWith('page:') && blocked.has(clean.slice(5))) return true;
  return false;
}

async function loadWithdrawnSets(
  engine: BrainEngine,
  scope: NormalizedScope,
): Promise<{ withdrawnSlugs: Set<string>; withdrawnFactIds: Set<string> }> {
  const slugRows = await engine.executeRaw<{ slug: string }>(
    `SELECT slug FROM internal_withdrawn_pages WHERE source_id = $1`,
    [scope.sourceId],
  );
  const factRows = await engine.executeRaw<{ fact_id: number | string }>(
    `SELECT fact_id FROM internal_memory_meta
      WHERE source_id = $1 AND LOWER(scope_tag) = LOWER($2)
        AND (invalidated_by LIKE 'withdrawn:%' OR invalidated_by LIKE 'cascade:%')`,
    [scope.sourceId, scope.scopeTag],
  );
  const withdrawnSlugs = new Set(slugRows.map(r => String(r.slug)));
  const withdrawnFactIds = new Set(factRows.map(r => String(r.fact_id)));
  return { withdrawnSlugs, withdrawnFactIds };
}

function matchScore(query: string, topic: string, text: string): number {
  if (!query && !topic) return 0.2;
  const qLower = query.toLowerCase();
  const tLower = topic.toLowerCase();
  const hay = text.toLowerCase();
  const qScore = query ? tokenOverlapScore(query, text) : 0;
  const tScore = topic ? tokenOverlapScore(topic, text) : 0;
  const directQ = qLower && hay.includes(qLower) ? 0.25 : 0;
  const directT = tLower && hay.includes(tLower) ? 0.25 : 0;
  return Math.max(qScore + directQ, tScore + directT);
}

function selectRelevantFactsAndAncestors(
  allFacts: ProjectedBiTemporalFact[],
  withdrawnFactIds: ReadonlySet<string>,
  withdrawnSlugs: ReadonlySet<string>,
  semanticQuery: string,
  topic: string,
  asOf: Date | null,
  maxItems: number,
): {
  safeFacts: ProjectedBiTemporalFact[];
  activeFacts: ProjectedBiTemporalFact[];
  supersededFacts: ProjectedBiTemporalFact[];
  counterexamples: ProjectedBiTemporalFact[];
} {
  // Hard-exclude all withdrawn facts and facts derived from withdrawn pages.
  const safeFacts = allFacts.filter(f => {
    if (f.is_withdrawn || withdrawnFactIds.has(f.fact_id)) return false;
    if (f.source_markdown_slug && withdrawnSlugs.has(f.source_markdown_slug)) return false;
    if (f.parent_fact_ids.some(pid => withdrawnFactIds.has(pid))) return false;
    if (f.parent_slugs.some(s => withdrawnSlugs.has(s))) return false;
    if (asOf && f.valid_from && Date.parse(f.valid_from) > asOf.getTime()) return false;
    return true;
  });

  const byId = new Map(safeFacts.map(f => [f.fact_id, f]));
  const scored = safeFacts
    .map(f => {
      const text = `${f.trigger_cue ?? ''} ${f.lesson_summary ?? ''} ${f.fact} ${f.entity_slug ?? ''} ${String(f.meta_json.topic ?? '')}`;
      return { fact: f, score: matchScore(semanticQuery, topic, text) };
    })
    .filter(s => (!semanticQuery && !topic) || s.score >= 0.1 || s.fact.authority_tier === 'whitelist_non_decaying' && s.score >= 0.06)
    .sort((a, b) => b.score - a.score || Date.parse(b.fact.ingested_at) - Date.parse(a.fact.ingested_at));

  const selected = new Map<string, ProjectedBiTemporalFact>();
  for (const s of scored.slice(0, maxItems)) {
    selected.set(s.fact.fact_id, s.fact);
  }

  // Walk supersession lineage (both backward via `superseded_ids` and forward via `superseded_by`)
  // strictly inside non-withdrawn safeFacts to reconstruct the evolution chain.
  let expanded = true;
  let hops = 0;
  while (expanded && hops < 4) {
    expanded = false;
    hops++;
    for (const f of [...selected.values()]) {
      for (const oldId of f.superseded_ids) {
        const old = byId.get(oldId);
        if (old && !selected.has(old.fact_id)) {
          selected.set(old.fact_id, old);
          expanded = true;
        }
      }
      if (f.superseded_by) {
        const newer = byId.get(f.superseded_by);
        if (newer && !selected.has(newer.fact_id)) {
          selected.set(newer.fact_id, newer);
          expanded = true;
        }
      }
    }
  }

  // Also capture counterexamples/corrections matching any selected fact's entity or query.
  const selectedEntities = new Set([...selected.values()].map(f => f.entity_slug?.toLowerCase()).filter((v): v is string => Boolean(v)));
  for (const f of safeFacts) {
    if (selected.has(f.fact_id)) continue;
    if (!f.is_counterexample && f.kind !== 'correction') continue;
    const text = `${f.trigger_cue ?? ''} ${f.fact} ${String(f.meta_json.topic ?? '')}`;
    if (matchScore(semanticQuery, topic, text) >= 0.08 || (f.entity_slug && selectedEntities.has(f.entity_slug.toLowerCase()))) {
      selected.set(f.fact_id, f);
    }
  }

  const chosen = [...selected.values()];
  const isEffectiveActive = (f: ProjectedBiTemporalFact): boolean => {
    if (asOf) {
      const aMs = asOf.getTime();
      if (f.valid_from && Date.parse(f.valid_from) > aMs) return false;
      const upper = f.invalid_at ?? f.valid_until;
      if (upper && Date.parse(upper) <= aMs) return false;
      return true;
    }
    return !f.is_invalidated;
  };

  const activeFacts = chosen.filter(f => isEffectiveActive(f) && !f.is_counterexample);
  const supersededFacts = chosen.filter(f => !isEffectiveActive(f) && !f.is_counterexample);
  const counterexamples = chosen.filter(f => f.is_counterexample || f.kind === 'correction');
  return { safeFacts: chosen, activeFacts, supersededFacts, counterexamples };
}

async function loadDialecticMentalModels(
  engine: BrainEngine,
  scope: NormalizedScope,
  knownAsOf: Date | null,
  semanticQuery: string,
  topic: string,
  withdrawnRefs: ReadonlySet<string>,
): Promise<Array<Record<string, unknown>>> {
  const rows = await engine.executeRaw<Record<string, unknown>>(
    `SELECT * FROM internal_mental_models WHERE source_id = $1 AND LOWER(scope_tag) = LOWER($2) ORDER BY updated_at DESC`,
    [scope.sourceId, scope.scopeTag],
  );
  const out: Array<Record<string, unknown>> = [];
  for (const m of rows) {
    const vRows = await engine.executeRaw<Record<string, unknown>>(
      `SELECT version, prior_view, current_view, causal_links, supporting_refs,
              counterexample_refs, validity_boundary, invalidation_conditions, trigger_event, recorded_at
         FROM internal_mental_model_versions
        WHERE model_id = $1::uuid AND source_id = $2 AND LOWER(scope_tag) = LOWER($3)
          AND ($4::timestamptz IS NULL OR recorded_at <= $4::timestamptz)
        ORDER BY version DESC
        LIMIT 10`,
      [m.id, scope.sourceId, scope.scopeTag, knownAsOf ? knownAsOf.toISOString() : null],
    );
    // Strict zero future leakage: omit model entirely if no version existed by known_as_of.
    if (knownAsOf && vRows.length === 0) continue;
    const head = vRows[0] ?? m;
    const modelText = `${String(m.topic ?? '')} ${String(head.prior_view ?? '')} ${String(head.current_view ?? '')}`;
    if ((semanticQuery || topic) && matchScore(semanticQuery, topic, modelText) < 0.08) continue;
    const supRefs = parseJsonArr<string>(head.supporting_refs).filter(r => !refMatchesAnySet(r, withdrawnRefs));
    const ctrRefs = parseJsonArr<string>(head.counterexample_refs).filter(r => !refMatchesAnySet(r, withdrawnRefs));
    out.push({
      id: String(m.id),
      topic: String(m.topic),
      prior_view: String(head.prior_view ?? ''),
      current_view: String(head.current_view ?? ''),
      supporting_refs: supRefs,
      counterexample_refs: ctrRefs,
      validity_boundary: String(head.validity_boundary ?? ''),
      invalidation_conditions: parseJsonArr<string>(head.invalidation_conditions),
      version: Number(head.version ?? m.version ?? 1),
      stale: knownAsOf ? false : m.stale === true,
      stale_reason: knownAsOf ? null : (typeof m.stale_reason === 'string' ? m.stale_reason : null),
      updated_at: toIso(head.recorded_at ?? m.updated_at),
      versions: vRows.map(v => ({
        version: Number(v.version),
        prior_view: String(v.prior_view ?? ''),
        current_view: String(v.current_view ?? ''),
        trigger_event: String(v.trigger_event ?? ''),
        recorded_at: toIso(v.recorded_at),
      })),
    });
  }
  return out;
}

async function loadDialecticSegments(
  engine: BrainEngine,
  scope: NormalizedScope,
  knownAsOf: Date | null,
  windowSinceUtc: Date | null,
  windowUntilUtc: Date | null,
  semanticQuery: string,
  topic: string,
  withdrawnFactIds: ReadonlySet<string>,
  withdrawnSlugs: ReadonlySet<string>,
): Promise<Array<Record<string, unknown>>> {
  const rows = await engine.executeRaw<Record<string, unknown>>(
    `SELECT * FROM internal_consolidation_segments
      WHERE source_id = $1 AND LOWER(scope_tag) = LOWER($2)
        AND status = 'active'
        AND ($3::timestamptz IS NULL OR updated_at <= $3::timestamptz)
      ORDER BY window_start_utc DESC
      LIMIT 60`,
    [scope.sourceId, scope.scopeTag, knownAsOf ? knownAsOf.toISOString() : null],
  );
  const out: Array<Record<string, unknown>> = [];
  for (const s of rows) {
    const pFacts = Array.isArray(s.primary_fact_ids) ? s.primary_fact_ids.map(String) : [];
    const pSlugs = Array.isArray(s.primary_slugs) ? s.primary_slugs.map(String) : [];
    if (pFacts.some(id => withdrawnFactIds.has(id)) || pSlugs.some(sl => withdrawnSlugs.has(sl))) continue;
    if (windowSinceUtc && Date.parse(String(s.window_end_utc)) < windowSinceUtc.getTime()) continue;
    if (windowUntilUtc && Date.parse(String(s.window_start_utc)) > windowUntilUtc.getTime()) continue;
    const summary = String(s.summary_text ?? '');
    if ((semanticQuery || topic) && matchScore(semanticQuery, topic, summary) < 0.08) continue;
    out.push({
      id: String(s.id),
      scale: String(s.scale),
      window_key: String(s.window_key),
      summary_text: summary,
      primary_fact_ids: pFacts,
      authority_preserved: s.authority_preserved === true,
      independent_evidence_count: Number(s.independent_evidence_count ?? 0),
    });
  }
  return out;
}

async function loadDialecticPeers(
  engine: BrainEngine,
  scope: NormalizedScope,
  knownAsOf: Date | null,
  withdrawnRefs: ReadonlySet<string>,
): Promise<Array<Record<string, unknown>>> {
  const rows = await engine.executeRaw<Record<string, unknown>>(
    `SELECT * FROM internal_peer_profiles WHERE source_id = $1 AND LOWER(scope_tag) = LOWER($2) ORDER BY updated_at DESC LIMIT 20`,
    [scope.sourceId, scope.scopeTag],
  );
  const out: Array<Record<string, unknown>> = [];
  for (const p of rows) {
    if (knownAsOf) {
      const [v] = await engine.executeRaw<Record<string, unknown>>(
        `SELECT * FROM internal_peer_profile_versions
          WHERE profile_id = $1::uuid AND source_id = $2 AND LOWER(scope_tag) = LOWER($3)
            AND recorded_at <= $4::timestamptz
          ORDER BY version DESC LIMIT 1`,
        [p.id, scope.sourceId, scope.scopeTag, knownAsOf.toISOString()],
      );
      if (!v) continue;
      out.push({
        id: String(p.id),
        peer_role: String(p.peer_role),
        peer_id: String(p.peer_id),
        authored_by: String(v.subject_id),
        summary: String(v.summary ?? ''),
        red_lines: parseJsonArr<string>(v.red_lines),
        collaboration_agreements: parseJsonArr<string>(v.collaboration_agreements),
        supporting_refs: parseJsonArr<string>(v.supporting_refs).filter(r => !refMatchesAnySet(r, withdrawnRefs)),
        counterexample_refs: parseJsonArr<string>(v.counterexample_refs).filter(r => !refMatchesAnySet(r, withdrawnRefs)),
        version: Number(v.version ?? 1),
        stale: false,
      });
    } else {
      out.push({
        id: String(p.id),
        peer_role: String(p.peer_role),
        peer_id: String(p.peer_id),
        authored_by: String(p.subject_id),
        summary: String(p.summary ?? ''),
        red_lines: parseJsonArr<string>(p.red_lines),
        collaboration_agreements: parseJsonArr<string>(p.collaboration_agreements),
        supporting_refs: parseJsonArr<string>(p.supporting_refs).filter(r => !refMatchesAnySet(r, withdrawnRefs)),
        counterexample_refs: parseJsonArr<string>(p.counterexample_refs).filter(r => !refMatchesAnySet(r, withdrawnRefs)),
        version: Number(p.version ?? 1),
        stale: p.stale === true,
      });
    }
  }
  return out;
}

function buildDeterministicSynthesis(
  query: string,
  evolutionTimeline: DialecticEvolutionStep[],
  supportingEvidence: Array<Record<string, unknown>>,
  counterexamples: Array<Record<string, unknown>>,
  openUncertainties: string[],
): string {
  if (supportingEvidence.length === 0 && counterexamples.length === 0 && evolutionTimeline.length === 0) {
    return `证据不足：在当前权限与时间边界内，未找到与“${truncate(query, 80)}”直接相关的有效记忆、反例或心智模型。`;
  }
  const lines: string[] = [`围绕“${truncate(query, 80)}”的辩证综合结论（基于可核实原件引用）：`];
  if (evolutionTimeline.length > 0) {
    const first = evolutionTimeline[0]!;
    const last = evolutionTimeline[evolutionTimeline.length - 1]!;
    lines.push(`- 演变脉络：${first.summary} [${first.refs.join(', ')}] -> ${last.summary} [${last.refs.join(', ')}]`);
  }
  if (supportingEvidence.length > 0) {
    lines.push(
      `- 当前支持证据（${supportingEvidence.length}条）：${supportingEvidence.slice(0, 3).map(e => `${truncate(String(e.summary ?? ''), 90)} [${String(e.ref)}]`).join('；')}`,
    );
  }
  if (counterexamples.length > 0) {
    lines.push(
      `- 反例与纠偏（${counterexamples.length}条）：${counterexamples.slice(0, 3).map(c => `${truncate(String(c.summary ?? ''), 90)} [${String(c.ref)}]`).join('；')}`,
    );
  }
  if (openUncertainties.length > 0) {
    lines.push(`- 待核实与边界：${openUncertainties.slice(0, 3).join('；')}`);
  }
  return lines.join('\n');
}

export async function handleMemoryDialectic(
  deps: { engine: BrainEngine; dialecticSynthesizer?: DialecticSynthesizerFn },
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  await ensureInternalCognitiveSchema(deps.engine);
  const rawQuery = nonEmptyString(body.query) ?? nonEmptyString(body.question);
  if (!rawQuery) {
    throw opError('invalid_params', 'query (or question) is required for dialectic synthesis.', 'Pass a non-empty question or topic query.');
  }
  const topic = nonEmptyString(body.topic) ?? '';
  const asOf = parseOptionalIso(body.as_of, 'as_of');
  const knownAsOf = parseOptionalIso(body.known_as_of, 'known_as_of');
  const temporalWindow = parseTemporalIntent(rawQuery, {
    timezone: body.timezone,
    referenceTime: body.reference_time as Date | string | undefined,
  });
  const semanticQuery = temporalWindow ? temporalWindow.semantic_query : rawQuery;
  const windowSinceUtc = parseOptionalIso(body.since, 'since') ?? (temporalWindow?.since_utc ? new Date(temporalWindow.since_utc) : null);
  const windowUntilUtc = parseOptionalIso(body.until, 'until') ?? (temporalWindow?.until_utc ? new Date(temporalWindow.until_utc) : null);
  const maxItems = Math.min(Math.max(5, Math.floor(Number(body.limit) || 24)), 80);

  const { withdrawnSlugs, withdrawnFactIds } = await loadWithdrawnSets(deps.engine, scope);
  const withdrawnRefs = new Set<string>([...withdrawnFactIds, ...withdrawnSlugs]);

  const allFacts = await loadScopedFactsBiTemporal(deps.engine, scope, {
    asOf: null, // Handled cleanly below so superseded ancestors remain in evolution_timeline
    knownAsOf,
    includeInvalidated: true,
    includeCold: body.include_cold === true,
    windowSinceUtc,
    windowUntilUtc,
    entity: nonEmptyString(body.entity) ?? null,
    limit: 300,
  });

  const { activeFacts, supersededFacts, counterexamples: counterFacts } = selectRelevantFactsAndAncestors(
    allFacts, withdrawnFactIds, withdrawnSlugs, semanticQuery, topic, asOf, maxItems,
  );
  const mentalModels = await loadDialecticMentalModels(deps.engine, scope, knownAsOf, semanticQuery, topic, withdrawnRefs);
  const segments = await loadDialecticSegments(
    deps.engine, scope, knownAsOf, windowSinceUtc, windowUntilUtc, semanticQuery, topic, withdrawnFactIds, withdrawnSlugs,
  );
  const peerProfiles = body.include_peers === false ? [] : await loadDialecticPeers(deps.engine, scope, knownAsOf, withdrawnRefs);

  const citationsMap = new Map<string, DialecticCitation>();
  const addCitation = (c: DialecticCitation) => { if (!citationsMap.has(c.ref)) citationsMap.set(c.ref, c); };

  const evolutionTimeline: DialecticEvolutionStep[] = [];
  for (const f of supersededFacts) {
    const ref = `fact:${f.fact_id}`;
    addCitation({ ref, kind: 'fact', excerpt: truncate(f.fact, 120), at: f.valid_from ?? f.ingested_at });
    evolutionTimeline.push({ at: f.valid_from ?? f.ingested_at, stage: 'prior_view', summary: truncate(f.fact, 140), refs: [ref] });
  }
  for (const c of counterFacts) {
    const ref = `fact:${c.fact_id}`;
    addCitation({ ref, kind: 'fact', excerpt: truncate(c.fact, 120), at: c.valid_from ?? c.ingested_at });
    evolutionTimeline.push({
      at: c.valid_from ?? c.ingested_at,
      stage: c.kind === 'correction' ? 'correction' : 'counterexample',
      summary: truncate(c.fact, 140),
      refs: [ref],
    });
  }
  for (const f of activeFacts) {
    const ref = `fact:${f.fact_id}`;
    addCitation({ ref, kind: 'fact', excerpt: truncate(f.fact, 120), at: f.valid_from ?? f.ingested_at });
    if (f.superseded_ids.length > 0 || f.reconcile_action === 'SUPERSEDE' || f.reconcile_action === 'UPDATE') {
      evolutionTimeline.push({ at: f.valid_from ?? f.ingested_at, stage: 'supersession', summary: truncate(f.fact, 140), refs: [ref] });
    }
  }
  for (const mm of mentalModels) {
    const ref = `model:${String(mm.id)}`;
    addCitation({ ref, kind: 'model', excerpt: truncate(String(mm.current_view ?? ''), 120), at: String(mm.updated_at) });
    const versions = Array.isArray(mm.versions) ? mm.versions as Array<Record<string, unknown>> : [];
    for (const v of versions) {
      evolutionTimeline.push({
        at: String(v.recorded_at),
        stage: 'model_version',
        summary: `Model "${String(mm.topic)}" v${String(v.version)}: ${truncate(String(v.current_view ?? ''), 120)}`,
        refs: [ref],
      });
    }
  }
  evolutionTimeline.sort((a, b) => Date.parse(a.at) - Date.parse(b.at));

  const supportingEvidence: Array<Record<string, unknown>> = activeFacts.map(f => ({
    ref: `fact:${f.fact_id}`,
    kind: 'fact',
    summary: truncate(f.lesson_summary ?? f.fact, 180),
    authority_tier: f.authority_tier,
    evidence_strength: f.evidence_strength,
    valid_from: f.valid_from,
    ingested_at: f.ingested_at,
  }));
  for (const s of segments.slice(0, 8)) {
    const ref = `segment:${String(s.id)}`;
    addCitation({ ref, kind: 'segment', excerpt: truncate(String(s.summary_text ?? ''), 120) });
    supportingEvidence.push({ ref, kind: 'segment', scale: s.scale, window_key: s.window_key, summary: truncate(String(s.summary_text ?? ''), 180) });
  }
  for (const p of peerProfiles) {
    const ref = `peer:${String(p.id)}`;
    addCitation({ ref, kind: 'peer', excerpt: truncate(String(p.summary ?? ''), 120) });
  }

  const counterexamples: Array<Record<string, unknown>> = counterFacts.map(c => ({
    ref: `fact:${c.fact_id}`,
    kind: c.kind === 'correction' ? 'correction' : 'counterexample',
    summary: truncate(c.fact, 180),
    at: c.valid_from ?? c.ingested_at,
  }));

  const openUncertainties: string[] = [];
  const sufficientEvidence = supportingEvidence.length > 0 || counterexamples.length > 0 || mentalModels.length > 0;
  if (!sufficientEvidence) {
    openUncertainties.push('Insufficient active evidence within caller 5D scope and temporal bounds.');
  }
  for (const mm of mentalModels) {
    if (mm.stale === true) openUncertainties.push(`Mental model "${String(mm.topic)}" is stale (${String(mm.stale_reason ?? 'source_changed')}).`);
    for (const cond of parseJsonArr<string>(mm.invalidation_conditions)) {
      openUncertainties.push(`Invalidation boundary (${String(mm.topic)}): ${cond}`);
    }
  }
  for (const p of peerProfiles) {
    if (p.stale === true) openUncertainties.push(`Peer profile "${String(p.peer_id)}" is stale and requires verification.`);
  }

  const citations = [...citationsMap.values()];
  const degradedReasons: string[] = [];
  let mode: 'deterministic_zero_llm' | 'external_synthesizer' = 'deterministic_zero_llm';
  let llmCalls = 0;
  let synthesis = buildDeterministicSynthesis(rawQuery, evolutionTimeline, supportingEvidence, counterexamples, openUncertainties);

  if (deps.dialecticSynthesizer && body.use_synthesizer === true && sufficientEvidence) {
    try {
      synthesis = await deps.dialecticSynthesizer({
        query: rawQuery,
        scope,
        evolutionTimeline,
        supportingEvidence,
        counterexamples,
        openUncertainties,
        citations,
      });
      mode = 'external_synthesizer';
      llmCalls = 1;
    } catch {
      degradedReasons.push('dialectic_synthesizer_failed_fallback_deterministic');
    }
  }

  return {
    status: 200,
    body: {
      ok: true,
      api_version: 1,
      source_id: scope.sourceId,
      scope_domain: scope.domain,
      mode,
      llm_calls: llmCalls,
      sufficient_evidence: sufficientEvidence,
      synthesis,
      evolution_timeline: evolutionTimeline,
      supporting_evidence: supportingEvidence,
      counterexamples,
      open_uncertainties: openUncertainties,
      citations,
      mental_models: mentalModels,
      consolidation_segments: segments,
      peer_profiles: peerProfiles,
      temporal_window: temporalWindow,
      verification_notice: HISTORICAL_VERIFICATION_NOTICE,
      degraded_reasons: degradedReasons,
    },
  };
}
