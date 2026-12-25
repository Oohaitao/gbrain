/**
 * Phase 3 Internal Native Direct API test suite (isolated PGLite brain).
 *
 * Covers all Gemini Phase 3 acceptance criteria:
 *   1. Retrieval utility closed-loop (`shown`, `cited`, `refuted`,
 *      `independent_verified`), idempotency per task_id, non-overlapping window
 *      verification, noise decay into `cold_archived` (recoverable via
 *      `include_cold: true` / expand), permanent whitelist immunity, and 403
 *      cross-scope protection.
 *   2. Deterministic zero-LLM pre-consolidation triage (`/consolidation/triage`
 *      and auto-run in `/consolidation/run`), filtering idle wait/scan noise
 *      while keeping whitelist, counterexamples, revisions, and verified items.
 *   3. Symmetric peer representation (`owner` / `self` / `peer`) with A<->B
 *      bidirectional reads, self-attribution guard, C/shared zero visibility,
 *      cross-scope ref smuggling block (403), and withdraw cascade stale.
 *   4. On-demand dialectic synthesis (`/memories/dialectic`) with evolution
 *      timeline, verifiable citations, strict withdrawn fact/page exclusion,
 *      `known_as_of` zero future leakage, honest insufficient-evidence flag,
 *      and 5D red-team zero leakage.
 */

import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PGLiteEngine } from '../src/core/pglite-engine.ts';
import {
  startInternalApiServer,
  type InternalApiServerHandle,
} from '../src/internal-api/server.ts';

describe('Phase 3 — utility closed-loop, deterministic triage, symmetric peers & dialectic synthesis', () => {
  let tmpDir: string;
  let engine: PGLiteEngine;
  let handle: InternalApiServerHandle;
  let baseUrl: string;

  async function req(method: 'GET' | 'POST', path: string, body?: unknown) {
    const res = await fetch(`${baseUrl}${path}`, {
      method,
      headers: { 'Content-Type': 'application/json', 'X-Gbrain-Internal-Caller': 'phase3-test' },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    return { status: res.status, json: (await res.json()) as Record<string, any> };
  }

  beforeAll(async () => {
    tmpDir = mkdtempSync(join(tmpdir(), 'gbrain-internal-p3-'));
    engine = new PGLiteEngine();
    await engine.connect({ database_path: join(tmpDir, 'brain') });
    await engine.initSchema();
    await engine.executeRaw(
      `INSERT INTO sources (id, name, local_path) VALUES ('default', 'default', NULL) ON CONFLICT (id) DO NOTHING`,
    );
    handle = await startInternalApiServer(engine, {
      bind: '127.0.0.1',
      port: 0,
      secretMode: 'redact',
      maxRequestsPerMinute: 500,
      log: () => {},
    });
    baseUrl = handle.url!;
  }, 60_000);

  afterAll(async () => {
    await handle?.close();
    await engine?.disconnect();
    if (tmpDir) rmSync(tmpDir, { recursive: true, force: true });
  });

  test('1. Utility closed-loop: idempotency, overlap guard, noise cold-archive, whitelist immunity & 403 isolation', async () => {
    const scope = { subject_id: 'util-bot', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-util-bot' };
    const attacker = { subject_id: 'util-attacker', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-util-attacker' };

    const noise = await req('POST', '/internal/v1/memories/write', {
      scope,
      request_id: randomUUID(),
      reconcile: false,
      fact: 'Minor dashboard chart theme preference noted during afternoon browsing.',
      provenance: 'util/noise',
    });
    const whitelist = await req('POST', '/internal/v1/memories/write', {
      scope,
      request_id: randomUUID(),
      reconcile: false,
      authority_category: 'hard_risk_limit',
      fact: 'Hard risk cap: never exceed 3% single-trade equity drawdown.',
      provenance: 'util/risk',
    });
    const verified = await req('POST', '/internal/v1/memories/write', {
      scope,
      request_id: randomUUID(),
      reconcile: false,
      fact: 'Staggered limit entries reduced BTC perp slippage during London open.',
      provenance: 'util/verified',
    });
    const noiseId = String(noise.json.fact_id);
    const whiteId = String(whitelist.json.fact_id);
    const verId = String(verified.json.fact_id);

    // Report 5 distinct `shown` tasks with 0 citations for both noise and whitelist.
    for (let i = 1; i <= 5; i++) {
      const r = await req('POST', '/internal/v1/memories/utility/report', {
        scope,
        task_id: `task-shown-${i}`,
        events: [
          { fact_id: noiseId, event_type: 'shown' },
          { fact_id: whiteId, event_type: 'shown' },
        ],
      });
      expect(r.status).toBe(200);
      expect(r.json.reported).toBe(2);
    }

    // Duplicate task_id replay MUST deduplicate cleanly (0 new counts).
    const dup = await req('POST', '/internal/v1/memories/utility/report', {
      scope,
      task_id: 'task-shown-5',
      events: [{ fact_id: noiseId, event_type: 'shown' }],
    });
    expect(dup.status).toBe(200);
    expect(dup.json.reported).toBe(0);
    expect(dup.json.deduplicated).toBe(1);

    // Stats verify noise is cold_archived while whitelist remains active with floor >= 1.0!
    const stats = await req('POST', '/internal/v1/memories/utility/stats', { scope });
    expect(stats.status).toBe(200);
    const noiseStat = stats.json.items.find((x: any) => x.fact_id === noiseId);
    const whiteStat = stats.json.items.find((x: any) => x.fact_id === whiteId);
    expect(noiseStat.shown_count).toBe(5);
    expect(noiseStat.lifecycle_state).toBe('cold_archived');
    expect(noiseStat.utility_weight).toBeLessThan(1.0);
    expect(whiteStat.shown_count).toBe(5);
    expect(whiteStat.lifecycle_state).toBe('active');
    expect(whiteStat.authority_tier).toBe('whitelist_non_decaying');
    expect(whiteStat.utility_weight).toBeGreaterThanOrEqual(1.0);

    // Default /memories/index hides cold_archived noise but keeps whitelist.
    const idxDefault = await req('POST', '/internal/v1/memories/index', { scope, budget_tokens: 1500, include_skills: false });
    expect(idxDefault.status).toBe(200);
    const defaultIds = idxDefault.json.items.map((i: any) => i.raw_id);
    expect(defaultIds).not.toContain(noiseId);
    expect(defaultIds).toContain(whiteId);

    // Recoverable via `include_cold: true` and direct `/memories/expand`.
    const idxCold = await req('POST', '/internal/v1/memories/index', { scope, budget_tokens: 1500, include_skills: false, include_cold: true });
    expect(idxCold.json.items.map((i: any) => i.raw_id)).toContain(noiseId);
    const expCold = await req('POST', '/internal/v1/memories/expand', { scope, ids: [`fact:${noiseId}`], level: 'L2' });
    expect(expCold.status).toBe(200);
    expect(expCold.json.items[0].anchor.fact_id).toBe(noiseId);

    // Default /memories/recall hides cold_archived noise, keeps whitelist.
    const recDefault = await req('POST', '/internal/v1/memories/recall', { scope, entity: scope.entity });
    expect(recDefault.status).toBe(200);
    expect(recDefault.json.facts.map((f: any) => String(f.id ?? f.fact_id))).not.toContain(noiseId);
    expect(recDefault.json.facts.map((f: any) => String(f.id ?? f.fact_id))).toContain(whiteId);

    // independent_verified rejects overlapping windows/duplicate work_id and accepts disjoint ones.
    const v1 = await req('POST', '/internal/v1/memories/utility/report', {
      scope,
      events: [{
        fact_id: verId,
        event_type: 'independent_verified',
        task_id: 'val-1',
        work_id: 'study-alpha',
        window_start: '2026-10-01T00:00:00Z',
        window_end: '2026-10-10T00:00:00Z',
      }],
    });
    expect(v1.json.reported).toBe(1);

    const vOverlap = await req('POST', '/internal/v1/memories/utility/report', {
      scope,
      events: [{
        fact_id: verId,
        event_type: 'independent_verified',
        task_id: 'val-2',
        work_id: 'study-beta',
        window_start: '2026-10-05T00:00:00Z',
        window_end: '2026-10-15T00:00:00Z',
      }],
    });
    expect(vOverlap.json.reported).toBe(0);
    expect(vOverlap.json.skipped_overlap).toBe(1);

    const vDisjoint = await req('POST', '/internal/v1/memories/utility/report', {
      scope,
      events: [{
        fact_id: verId,
        event_type: 'independent_verified',
        task_id: 'val-3',
        work_id: 'study-gamma',
        window_start: '2026-11-01T00:00:00Z',
        window_end: '2026-11-10T00:00:00Z',
      }],
    });
    expect(vDisjoint.json.reported).toBe(1);

    const verStats = await req('POST', '/internal/v1/memories/utility/stats', { scope, fact_ids: [verId] });
    expect(verStats.json.items[0].independent_verified_count).toBe(2);
    expect(verStats.json.items[0].utility_weight).toBeGreaterThan(1.3);

    // Cross-scope utility report MUST return 403 scope_denied.
    const atk = await req('POST', '/internal/v1/memories/utility/report', {
      scope: attacker,
      task_id: 'atk-1',
      events: [{ fact_id: whiteId, event_type: 'refuted' }],
    });
    expect(atk.status).toBe(403);
    expect(atk.json.code).toBe('scope_denied');
  }, 30_000);

  test('2. Deterministic zero-LLM triage filters idle wait/scan logs while preserving whitelist & key evidence', async () => {
    const scope = { subject_id: 'triage-acct', account_id: '303', domain: 'account_private', visibility: 'private', entity: 'alpha-adaptive-account-303' };

    const idleEn = await req('POST', '/internal/v1/memories/write', {
      scope, request_id: randomUUID(), reconcile: false,
      fact: 'Routine scan: no changes detected, keep waiting for next candle.',
      provenance: 'triage/idle-en',
    });
    const idleZh = await req('POST', '/internal/v1/memories/write', {
      scope, request_id: randomUUID(), reconcile: false,
      fact: '例行巡查无状态变化，继续等待信号触发。',
      provenance: 'triage/idle-zh',
    });
    const ownerCorr = await req('POST', '/internal/v1/memories/write', {
      scope, request_id: randomUUID(), reconcile: false,
      memory_category: 'correction',
      fact: 'Owner correction: routine scan must never overwrite active risk limits.',
      provenance: 'triage/owner',
    });
    const counter = await req('POST', '/internal/v1/memories/write', {
      scope, request_id: randomUUID(), reconcile: false,
      is_counterexample: true,
      fact: 'COUNTEREXAMPLE: skipping depth check during quiet scan caused unexpected slippage.',
      provenance: 'triage/counter',
    });
    const substantive = await req('POST', '/internal/v1/memories/write', {
      scope, request_id: randomUUID(), reconcile: false,
      fact: 'SOL spot funding divergence narrowed across three consecutive rebalance windows.',
      provenance: 'triage/subst',
    });

    const idIdleEn = String(idleEn.json.fact_id);
    const idIdleZh = String(idleZh.json.fact_id);
    const idOwner = String(ownerCorr.json.fact_id);
    const idCounter = String(counter.json.fact_id);
    const idSubst = String(substantive.json.fact_id);

    // Run consolidation (which auto-runs deterministic triage with llm_calls: 0)
    const run = await req('POST', '/internal/v1/consolidation/run', {
      scope,
      scales: ['day'],
      timezone: 'Asia/Shanghai',
    });
    expect(run.status).toBe(200);
    expect(run.json.llm_calls).toBe(0);
    expect(run.json.triage.llm_calls).toBe(0);
    expect(run.json.triage.cold_archived_ids).toContain(idIdleEn);
    expect(run.json.triage.cold_archived_ids).toContain(idIdleZh);
    expect(run.json.triage.whitelist_bypass_ids).toContain(idOwner);
    expect(run.json.triage.kept_ids).toContain(idCounter);
    expect(run.json.triage.kept_ids).toContain(idSubst);

    // Idle patrol facts must NEVER appear in consolidation segments.
    const allSegFactIds = run.json.segments.flatMap((s: any) => s.primary_fact_ids);
    expect(allSegFactIds).not.toContain(idIdleEn);
    expect(allSegFactIds).not.toContain(idIdleZh);
    expect(allSegFactIds).toContain(idOwner);
    expect(allSegFactIds).toContain(idCounter);
    expect(allSegFactIds).toContain(idSubst);

    // Repeat consolidation run must be a zero-work noop (watermarks advanced past idle logs).
    const run2 = await req('POST', '/internal/v1/consolidation/run', { scope, scales: ['day'], timezone: 'Asia/Shanghai' });
    expect(run2.json.noop).toBe(true);
    expect(run2.json.llm_calls).toBe(0);

    // Standalone /consolidation/triage and /consolidation/status report triage summary.
    const tri = await req('POST', '/internal/v1/consolidation/triage', { scope, dry_run: true });
    expect(tri.status).toBe(200);
    expect(tri.json.llm_calls).toBe(0);
    const st = await req('POST', '/internal/v1/consolidation/status', { scope });
    expect(st.json.triage_summary.cold_archived_count).toBe(2);
    expect(st.json.triage_summary.whitelist_bypass_count).toBe(1);
    expect(st.json.triage_summary.keep_count).toBe(2);
  }, 30_000);

  test('3. Symmetric peer profiles: A<->B bidirectional reads, self-attribution guard, C/shared zero-leak & withdraw stale cascade', async () => {
    const scopeAB = { subject_id: 'Agent-A', peer_id: 'Agent-B', domain: 'peer_relation', visibility: 'private' };
    const scopeBA = { subject_id: 'agent-b', peer_id: 'agent-a', domain: 'peer_relation', visibility: 'private' };
    const scopeC = { subject_id: 'agent-c', peer_id: 'agent-a', domain: 'peer_relation', visibility: 'private' };
    const shared = { subject_id: 'shared', domain: 'shared_knowledge', visibility: 'world' };
    const marker = 'PEER_AB_SECRET_COLLAB_77112';

    const evidenceFact = await req('POST', '/internal/v1/memories/write', {
      scope: scopeAB,
      request_id: randomUUID(),
      fact: `Agent-B verified live funding snapshot accuracy within 2bps: ${marker}.`,
      provenance: 'peer/ab/ev1',
    });
    expect(evidenceFact.status).toBe(200);
    const evId = String(evidenceFact.json.fact_id);

    // Self-attribution guard: cannot write `peer_role: 'self'` targeting a different peer.
    const badSelf = await req('POST', '/internal/v1/peers/profile/upsert', {
      scope: scopeAB,
      peer_role: 'self',
      peer_id: 'Agent-B',
      summary: 'Attempted impersonation',
    });
    expect(badSelf.status).toBe(403);
    expect(badSelf.json.code).toBe('scope_denied');

    // Valid A -> B peer representation upsert citing verified AB fact.
    const up = await req('POST', '/internal/v1/peers/profile/upsert', {
      scope: scopeAB,
      peer_role: 'peer',
      peer_id: 'Agent-B',
      summary: `Reliable execution peer ${marker}`,
      capabilities: ['exchange-reconciliation', 'funding-verification'],
      weaknesses: ['slow macro digest'],
      collaboration_agreements: ['verify depth before quoting fills'],
      reliability_evidence: [{ ref: `fact:${evId}`, outcome: 'supported', note: 'Verified within 2bps' }],
      supporting_refs: [`fact:${evId}`],
      invalidation_conditions: ['two consecutive missed settlement alerts'],
    });
    expect(up.status).toBe(200);
    expect(up.json.profile.version).toBe(1);
    expect(up.json.profile.authored_by).toBe('Agent-A');
    const profileId = String(up.json.profile.id);

    // Symmetric read by Agent-B (different casing & reversed direction) succeeds!
    const getByB = await req('POST', '/internal/v1/peers/profile/get', {
      scope: scopeBA,
      peer_role: 'peer',
      peer_id: 'agent-b',
      include_history: true,
    });
    expect(getByB.status).toBe(200);
    expect(getByB.json.found).toBe(true);
    expect(getByB.json.profile.id).toBe(profileId);
    expect(getByB.json.profile.authored_by).toBe('Agent-A');
    expect(getByB.json.versions).toHaveLength(1);

    // Third party C and shared_knowledge see strictly zero records and get 403 on ref smuggling.
    for (const atk of [scopeC, shared]) {
      const g = await req('POST', '/internal/v1/peers/profile/get', { scope: atk, id: profileId });
      expect(g.status).toBe(200);
      expect(g.json.found).toBe(false);
      const l = await req('POST', '/internal/v1/peers/profile/list', { scope: atk });
      expect(l.status).toBe(200);
      expect(JSON.stringify(l.json)).not.toContain(marker);
      const smuggle = await req('POST', '/internal/v1/peers/profile/upsert', {
        scope: atk,
        peer_role: 'owner',
        summary: 'smuggle attempt',
        supporting_refs: [`fact:${evId}`],
      });
      expect(smuggle.status).toBe(403);
      expect(smuggle.json.code).toBe('scope_denied');
    }

    // Withdrawing cited fact cascades `stale: true` onto the A<->B peer profile!
    const wd = await req('POST', '/internal/v1/memories/withdraw', {
      scope: scopeAB,
      fact_id: evId,
      request_id: randomUUID(),
      reason: 'retracted_by_owner',
    });
    expect(wd.status).toBe(200);
    expect(wd.json.affected_derived.peer_profiles.some((p: any) => p.id === profileId && p.stale === true)).toBe(true);

    const afterWd = await req('POST', '/internal/v1/peers/profile/get', { scope: scopeBA, id: profileId });
    expect(afterWd.json.profile.stale).toBe(true);
  }, 30_000);

  test('4. On-demand dialectic synthesis: evolution chain, citations, zero withdrawn/future leakage & red-team isolation', async () => {
    const scope = { subject_id: 'dia-bot', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-dia-bot' };
    const attacker = { subject_id: 'dia-atk', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-dia-atk' };
    const shared = { subject_id: 'shared', domain: 'shared_knowledge', visibility: 'world' };
    const withdrawnFactMarker = 'WITHDRAWN_DIALECTIC_FACT_LEAK_88201';
    const withdrawnPageMarker = 'WITHDRAWN_DIALECTIC_PAGE_LEAK_99302';

    const oldFact = await req('POST', '/internal/v1/memories/write', {
      scope,
      request_id: randomUUID(),
      valid_from: '2026-10-01T00:00:00Z',
      ingested_at: '2026-10-01T00:00:00Z',
      fact: 'Liquidity thesis: weekend BTC breakouts reliably sustain momentum.',
      provenance: 'dia/old',
    });
    const oldId = String(oldFact.json.fact_id);

    const ctrFact = await req('POST', '/internal/v1/memories/write', {
      scope,
      request_id: randomUUID(),
      reconcile: false,
      is_counterexample: true,
      valid_from: '2026-10-08T00:00:00Z',
      ingested_at: '2026-10-08T00:00:00Z',
      fact: 'COUNTEREXAMPLE: weekend BTC breakout failed sharply with 18bps stop slippage.',
      provenance: 'dia/ctr',
    });
    const ctrId = String(ctrFact.json.fact_id);

    const m1 = await req('POST', '/internal/v1/mental-models/refresh', {
      scope,
      topic: 'btc-weekend-breakout',
      current_view: 'Momentum breakout model V1 before counterexample.',
      supporting_refs: [`fact:${oldId}`],
    });
    const modelId = String(m1.json.model.id);

    await new Promise(r => setTimeout(r, 40));
    const midKnown = new Date().toISOString();
    await new Promise(r => setTimeout(r, 40));

    const newFact = await req('POST', '/internal/v1/memories/write', {
      scope,
      request_id: randomUUID(),
      replaces: oldId,
      valid_from: '2026-10-12T00:00:00Z',
      ingested_at: new Date().toISOString(),
      fact: 'Revised liquidity thesis: avoid chasing weekend BTC breakouts without orderbook depth.',
      provenance: 'dia/new',
    });
    const newId = String(newFact.json.fact_id);

    await req('POST', '/internal/v1/mental-models/refresh', {
      scope,
      topic: 'btc-weekend-breakout',
      current_view: 'Avoid weekend BTC breakouts without verified depth (V2).',
      supporting_refs: [`fact:${newId}`],
      counterexample_refs: [`fact:${ctrId}`],
      invalidation_conditions: ['exchange depth doubles on weekends'],
    });

    // Write & withdraw a fact and a page — neither may EVER leak into dialectic synthesis.
    const wFact = await req('POST', '/internal/v1/memories/write', {
      scope,
      request_id: randomUUID(),
      reconcile: false,
      fact: `Weekend BTC breakout secret ${withdrawnFactMarker}`,
      provenance: 'dia/retracted',
    });
    await req('POST', '/internal/v1/memories/withdraw', { scope, fact_id: String(wFact.json.fact_id), request_id: randomUUID() });

    const wSlug = 'notes/dia-withdrawn-btc';
    await req('POST', '/internal/v1/memories/write', {
      scope, kind: 'document', slug: wSlug, request_id: randomUUID(),
      content: `# Retracted\n\nWeekend BTC breakout ${withdrawnPageMarker}\n`,
    });
    await req('POST', '/internal/v1/memories/withdraw', { scope, slug: wSlug, request_id: randomUUID() });

    // Current dialectic synthesis: evolution timeline + counterexample + citations + ZERO withdrawn leakage.
    const dia = await req('POST', '/internal/v1/memories/dialectic', {
      scope,
      query: '今年weekend BTC breakout演变脉络与反例',
      topic: 'btc-weekend-breakout',
      timezone: 'Asia/Shanghai',
    });
    expect(dia.status).toBe(200);
    expect(dia.json.llm_calls).toBe(0);
    expect(dia.json.mode).toBe('deterministic_zero_llm');
    expect(dia.json.sufficient_evidence).toBe(true);
    expect(dia.json.verification_notice.requires_current_fact_check).toBe(true);
    expect(dia.json.citations.some((c: any) => c.ref === `fact:${newId}`)).toBe(true);
    expect(dia.json.citations.some((c: any) => c.ref === `fact:${ctrId}`)).toBe(true);
    expect(dia.json.citations.some((c: any) => c.ref === `model:${modelId}`)).toBe(true);
    expect(dia.json.evolution_timeline.length).toBeGreaterThanOrEqual(3);
    expect(dia.json.counterexamples.some((c: any) => c.ref === `fact:${ctrId}`)).toBe(true);
    const serialized = JSON.stringify(dia.json);
    expect(serialized).not.toContain(withdrawnFactMarker);
    expect(serialized).not.toContain(withdrawnPageMarker);

    // Historical known_as_of: ZERO future leakage of newFact or Model V2!
    const diaPast = await req('POST', '/internal/v1/memories/dialectic', {
      scope,
      query: 'weekend BTC breakout',
      topic: 'btc-weekend-breakout',
      known_as_of: midKnown,
    });
    expect(diaPast.status).toBe(200);
    const pastStr = JSON.stringify(diaPast.json);
    expect(pastStr).toContain(oldId);
    expect(pastStr).not.toContain('Revised liquidity thesis');
    expect(pastStr).not.toContain('V2');

    // Insufficient evidence reported honestly.
    const emptyDia = await req('POST', '/internal/v1/memories/dialectic', {
      scope,
      query: 'quantum teleportation orchard harvesting',
    });
    expect(emptyDia.status).toBe(200);
    expect(emptyDia.json.sufficient_evidence).toBe(false);
    expect(emptyDia.json.synthesis).toContain('证据不足');

    // Red-team cross-scope zero leakage.
    for (const atk of [attacker, shared]) {
      const atkDia = await req('POST', '/internal/v1/memories/dialectic', {
        scope: atk,
        query: 'weekend BTC breakout',
        topic: 'btc-weekend-breakout',
      });
      expect(atkDia.status).toBe(200);
      expect(atkDia.json.sufficient_evidence).toBe(false);
      expect(JSON.stringify(atkDia.json)).not.toContain('Revised liquidity thesis');
    }
  }, 30_000);
});
