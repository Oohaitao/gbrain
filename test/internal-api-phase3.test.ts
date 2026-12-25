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

  test('5. Audit P0-1: dialectic hides cold_archived noise by default and exposes it only with include_cold=true', async () => {
    const scope = { subject_id: 'p01-bot', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-p01-bot' };
    const marker = 'COLD_NOISE_DIALECTIC_MARKER_5501';
    const w = await req('POST', '/internal/v1/memories/write', {
      scope, request_id: randomUUID(), reconcile: false,
      fact: `Archive candidate thesis: ${marker} observed once.`,
      provenance: 'audit/p01',
    });
    expect(w.status).toBe(200);
    const factId = String(w.json.fact_id);

    for (let i = 1; i <= 5; i++) {
      const r = await req('POST', '/internal/v1/memories/utility/report', {
        scope, task_id: `p01-shown-${i}`,
        events: [{ fact_id: factId, event_type: 'shown' }],
      });
      expect(r.status).toBe(200);
    }

    const stats = await req('POST', '/internal/v1/memories/utility/stats', { scope, fact_ids: [factId] });
    expect(stats.json.items[0].lifecycle_state).toBe('cold_archived');

    const diaDefault = await req('POST', '/internal/v1/memories/dialectic', {
      scope, query: marker, include_peers: false,
    });
    expect(diaDefault.status).toBe(200);
    expect(diaDefault.json.sufficient_evidence).toBe(false);
    expect(diaDefault.json.supporting_evidence).toHaveLength(0);
    expect(diaDefault.json.citations).toHaveLength(0);
    expect(diaDefault.json.evolution_timeline).toHaveLength(0);
    expect(JSON.stringify({
      ev: diaDefault.json.supporting_evidence,
      cit: diaDefault.json.citations,
      tl: diaDefault.json.evolution_timeline,
    })).not.toContain(marker);

    const diaCold = await req('POST', '/internal/v1/memories/dialectic', {
      scope, query: marker, include_cold: true, include_peers: false,
    });
    expect(diaCold.status).toBe(200);
    expect(diaCold.json.sufficient_evidence).toBe(true);
    expect(JSON.stringify(diaCold.json)).toContain(marker);
  }, 30_000);

  test('6. Audit P0-2: mixed-case subject_id utility reporting deduplicates idempotently without LEFT JOIN duplication', async () => {
    const upperScope = { subject_id: 'MixedCaseBot', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-MixedCaseBot' };
    const lowerScope = { subject_id: 'mixedcasebot', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-mixedcasebot' };
    const marker = 'MIXED_CASE_DEDUP_MARKER_6602';

    const w = await req('POST', '/internal/v1/memories/write', {
      scope: upperScope, request_id: randomUUID(), reconcile: false,
      fact: `Case normalization invariant check: ${marker}.`,
      provenance: 'audit/p02',
    });
    expect(w.status).toBe(200);
    const factId = String(w.json.fact_id);

    const r1 = await req('POST', '/internal/v1/memories/utility/report', {
      scope: upperScope, task_id: 'mc-t1',
      events: [{ fact_id: factId, event_type: 'shown' }],
    });
    expect(r1.status).toBe(200);
    expect(r1.json.reported).toBe(1);

    const r2 = await req('POST', '/internal/v1/memories/utility/report', {
      scope: lowerScope, task_id: 'mc-t1',
      events: [{ fact_id: factId, event_type: 'shown' }],
    });
    expect(r2.status).toBe(200);
    expect(r2.json.reported).toBe(0);
    expect(r2.json.deduplicated).toBe(1);

    const stats = await req('POST', '/internal/v1/memories/utility/stats', { scope: lowerScope, fact_ids: [factId] });
    expect(stats.json.items).toHaveLength(1);
    expect(stats.json.items[0].shown_count).toBe(1);

    const rec = await req('POST', '/internal/v1/memories/recall', { scope: upperScope, entity: upperScope.entity });
    expect(rec.status).toBe(200);
    expect(rec.json.facts.filter((f: any) => String(f.id ?? f.fact_id) === factId)).toHaveLength(1);

    const idx = await req('POST', '/internal/v1/memories/index', { scope: lowerScope, budget_tokens: 1500, include_skills: false });
    expect(idx.status).toBe(200);
    expect(idx.json.items.filter((i: any) => i.raw_id === factId)).toHaveLength(1);
  }, 30_000);

  test('7. Audit P0-3: dialectic known_as_of prevents future leakage from updated segments and mental models', async () => {
    const scope = { subject_id: 'p03-bot', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-p03-bot' };

    const segInit = await req('POST', '/internal/v1/memories/write', {
      scope, request_id: randomUUID(), reconcile: false,
      fact: 'Initial morning observation SEG_INITIAL_V1_3301 on spot spread stability.',
      provenance: 'audit/p03-seg1',
    });
    expect(segInit.status).toBe(200);
    const con1 = await req('POST', '/internal/v1/consolidation/run', { scope, scales: ['day'], timezone: 'Asia/Shanghai' });
    expect(con1.status).toBe(200);
    expect(con1.json.segments.length).toBeGreaterThanOrEqual(1);

    const mm1 = await req('POST', '/internal/v1/mental-models/refresh', {
      scope, topic: 'p03-regime-topic',
      current_view: 'Early hypothesis MODEL_ALPHA_V1_4412 holds in calm markets.',
      supporting_refs: [`fact:${String(segInit.json.fact_id)}`],
    });
    expect(mm1.status).toBe(200);

    await new Promise(r => setTimeout(r, 60));
    const tMid = new Date().toISOString();
    await new Promise(r => setTimeout(r, 60));

    // Update the SAME day consolidation segment with future keyword.
    const segLater = await req('POST', '/internal/v1/memories/write', {
      scope, request_id: randomUUID(), reconcile: false,
      fact: 'Evening shock observation SEG_FUTURE_ONLY_7731 invalidated earlier calm spread.',
      provenance: 'audit/p03-seg2',
    });
    expect(segLater.status).toBe(200);
    const con2 = await req('POST', '/internal/v1/consolidation/run', { scope, scales: ['day'], timezone: 'Asia/Shanghai' });
    expect(con2.status).toBe(200);

    // Refresh mental model to V2 replacing view with future-only keyword.
    const mm2 = await req('POST', '/internal/v1/mental-models/refresh', {
      scope, topic: 'p03-regime-topic',
      current_view: 'Updated thesis MODEL_BETA_FUTURE_V2_9981 requires depth confirmation.',
      supporting_refs: [`fact:${String(segLater.json.fact_id)}`],
    });
    expect(mm2.status).toBe(200);

    // Querying future segment keyword at tMid MUST NOT leak updated segment.
    const diaSegPast = await req('POST', '/internal/v1/memories/dialectic', {
      scope, query: 'SEG_FUTURE_ONLY_7731', known_as_of: tMid, include_peers: false,
    });
    expect(diaSegPast.status).toBe(200);
    expect(diaSegPast.json.sufficient_evidence).toBe(false);
    expect(diaSegPast.json.consolidation_segments).toHaveLength(0);
    expect(diaSegPast.json.supporting_evidence).toHaveLength(0);
    expect(diaSegPast.json.citations).toHaveLength(0);

    // Querying future mental model keyword at tMid MUST NOT pre-filter via future m.current_view.
    const diaMmFuturePast = await req('POST', '/internal/v1/memories/dialectic', {
      scope, query: 'MODEL_BETA_FUTURE_V2_9981', known_as_of: tMid, include_peers: false,
    });
    expect(diaMmFuturePast.status).toBe(200);
    expect(diaMmFuturePast.json.mental_models).toHaveLength(0);
    expect(diaMmFuturePast.json.sufficient_evidence).toBe(false);

    // Querying V1 mental model keyword at tMid MUST return V1 cleanly without V2 text.
    const diaMmV1Past = await req('POST', '/internal/v1/memories/dialectic', {
      scope, query: 'MODEL_ALPHA_V1_4412', known_as_of: tMid, include_peers: false,
    });
    expect(diaMmV1Past.status).toBe(200);
    expect(diaMmV1Past.json.mental_models).toHaveLength(1);
    expect(diaMmV1Past.json.mental_models[0].version).toBe(1);
    expect(diaMmV1Past.json.mental_models[0].current_view).toContain('MODEL_ALPHA_V1_4412');
    expect(JSON.stringify(diaMmV1Past.json)).not.toContain('MODEL_BETA_FUTURE_V2_9981');
  }, 30_000);

  test('8. Audit P0-4: 28-hex hashed shard unifies with base subject while isolating foreign hashes & non-hex bots', async () => {
    const baseSubj = 'openmausbot-self-0123456789abcdef0123456789ab';
    const shard0 = `${baseSubj}-0`;
    const shard1 = `${baseSubj}-1`;
    const foreignHash = 'openmausbot-self-fedcba9876543210fedcba987654-0';
    const bot1 = 'openmausbot-self-bot-1-0';
    const bot10 = 'openmausbot-self-bot-10-0';

    const baseScope = { subject_id: baseSubj, domain: 'agent_private', visibility: 'private' };
    const s0Scope = { subject_id: shard0, domain: 'agent_private', visibility: 'private', entity: shard0 };
    const s1Scope = { subject_id: shard1, domain: 'agent_private', visibility: 'private', entity: shard1 };
    const foreignScope = { subject_id: foreignHash, domain: 'agent_private', visibility: 'private', entity: foreignHash };
    const bot1Scope = { subject_id: bot1, domain: 'agent_private', visibility: 'private', entity: bot1 };
    const bot10Scope = { subject_id: bot10, domain: 'agent_private', visibility: 'private', entity: bot10 };

    const s0Fact = await req('POST', '/internal/v1/memories/write', {
      scope: s0Scope, request_id: randomUUID(), reconcile: false,
      fact: 'Shard0 personal experience: SHARD0_CANON_EXP_1101 check depth before order.',
      provenance: 'audit/p04-s0',
    });
    expect(s0Fact.status).toBe(200);
    const s0FactId = String(s0Fact.json.fact_id);

    const s1Fact = await req('POST', '/internal/v1/memories/write', {
      scope: s1Scope, request_id: randomUUID(), reconcile: false,
      fact: 'Shard1 personal experience: SHARD1_CANON_EXP_2202 verify margin buffers.',
      provenance: 'audit/p04-s1',
    });
    expect(s1Fact.status).toBe(200);
    const s1FactId = String(s1Fact.json.fact_id);

    // Base subject can cite shard0 fact when upserting owner & self peer profiles.
    const upOwner = await req('POST', '/internal/v1/peers/profile/upsert', {
      scope: baseScope, peer_role: 'owner', summary: 'Owner prefers strict depth checks',
      supporting_refs: [`fact:${s0FactId}`],
    });
    expect(upOwner.status).toBe(200);
    const ownerId = String(upOwner.json.profile.id);

    const upSelf = await req('POST', '/internal/v1/peers/profile/upsert', {
      scope: baseScope, peer_role: 'self', peer_id: shard0, summary: 'Self profile across shards',
      supporting_refs: [`fact:${s0FactId}`],
    });
    expect(upSelf.status).toBe(200);
    const selfId = String(upSelf.json.profile.id);

    // Both base and shard0 read the exact same owner & self profiles.
    const getOwnerByShard = await req('POST', '/internal/v1/peers/profile/get', { scope: s0Scope, peer_role: 'owner', peer_id: 'owner' });
    expect(getOwnerByShard.status).toBe(200);
    expect(getOwnerByShard.json.found).toBe(true);
    expect(getOwnerByShard.json.profile.id).toBe(ownerId);

    const getSelfByShard = await req('POST', '/internal/v1/peers/profile/get', { scope: s0Scope, peer_role: 'self', peer_id: shard0 });
    expect(getSelfByShard.status).toBe(200);
    expect(getSelfByShard.json.found).toBe(true);
    expect(getSelfByShard.json.profile.id).toBe(selfId);

    const listByShard = await req('POST', '/internal/v1/peers/profile/list', { scope: s0Scope });
    expect(listByShard.json.profiles.map((p: any) => p.id).sort()).toEqual([ownerId, selfId].sort());

    // Dialectic from shard0 without entity filter sees BOTH shard facts & owner/self profiles.
    const diaNoEntity = await req('POST', '/internal/v1/memories/dialectic', {
      scope: { subject_id: shard0, domain: 'agent_private', visibility: 'private' },
      query: 'SHARD0_CANON_EXP_1101 SHARD1_CANON_EXP_2202 depth margin',
    });
    expect(diaNoEntity.status).toBe(200);
    expect(JSON.stringify(diaNoEntity.json)).toContain(s0FactId);
    expect(JSON.stringify(diaNoEntity.json)).toContain(s1FactId);
    expect(diaNoEntity.json.peer_profiles.map((p: any) => p.id).sort()).toEqual([ownerId, selfId].sort());

    // Dialectic from shard0 WITH entity=shard0 filters to shard0 fact only while retaining owner/self profiles.
    const diaWithEntity = await req('POST', '/internal/v1/memories/dialectic', {
      scope: s0Scope,
      entity: shard0,
      query: 'SHARD0_CANON_EXP_1101 SHARD1_CANON_EXP_2202 depth margin',
    });
    expect(diaWithEntity.status).toBe(200);
    expect(diaWithEntity.json.supporting_evidence.some((e: any) => e.ref === `fact:${s0FactId}`)).toBe(true);
    expect(diaWithEntity.json.supporting_evidence.some((e: any) => e.ref === `fact:${s1FactId}`)).toBe(false);
    expect(diaWithEntity.json.peer_profiles.map((p: any) => p.id).sort()).toEqual([ownerId, selfId].sort());

    // Distinct 28-hex hash remains strictly isolated.
    const foreignCite = await req('POST', '/internal/v1/peers/profile/upsert', {
      scope: foreignScope, peer_role: 'owner', summary: 'foreign smuggle', supporting_refs: [`fact:${s0FactId}`],
    });
    expect(foreignCite.status).toBe(403);
    expect(foreignCite.json.code).toBe('scope_denied');
    const foreignList = await req('POST', '/internal/v1/peers/profile/list', { scope: foreignScope });
    expect(foreignList.json.profiles).toHaveLength(0);
    const foreignDia = await req('POST', '/internal/v1/memories/dialectic', {
      scope: foreignScope, query: 'SHARD0_CANON_EXP_1101',
    });
    expect(foreignDia.json.sufficient_evidence).toBe(false);
    expect(foreignDia.json.peer_profiles).toHaveLength(0);

    // Non-28-hex bots (`bot-1-0` vs `bot-10-0`) remain strictly isolated.
    const b1Fact = await req('POST', '/internal/v1/memories/write', {
      scope: bot1Scope, request_id: randomUUID(), reconcile: false,
      fact: 'BOT1_PRIVATE_ONLY_8811 strategy note.', provenance: 'audit/p04-b1',
    });
    expect(b1Fact.status).toBe(200);
    const b10Cite = await req('POST', '/internal/v1/peers/profile/upsert', {
      scope: bot10Scope, peer_role: 'owner', summary: 'non-hex smuggle', supporting_refs: [`fact:${String(b1Fact.json.fact_id)}`],
    });
    expect(b10Cite.status).toBe(403);
    expect(b10Cite.json.code).toBe('scope_denied');
    const b10Dia = await req('POST', '/internal/v1/memories/dialectic', {
      scope: bot10Scope, query: 'BOT1_PRIVATE_ONLY_8811',
    });
    expect(b10Dia.json.sufficient_evidence).toBe(false);
  }, 30_000);

  test('9. Audit P1-5 & P1-6: triage protects cited idle facts and dialectic strips withdrawn refs from peer profiles', async () => {
    const scope = { subject_id: 'p1516-bot', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-p1516-bot' };

    // P1-5: idle-pattern fact with cited_count > 0 must be kept with reason 'cited_in_work'.
    const citedIdle = await req('POST', '/internal/v1/memories/write', {
      scope, request_id: randomUUID(), reconcile: false,
      fact: 'Routine scan: no changes detected, keep waiting.',
      provenance: 'audit/p15-idle',
    });
    expect(citedIdle.status).toBe(200);
    const idleId = String(citedIdle.json.fact_id);

    const citeRep = await req('POST', '/internal/v1/memories/utility/report', {
      scope, task_id: 'p15-cite-1',
      events: [{ fact_id: idleId, event_type: 'cited' }],
    });
    expect(citeRep.status).toBe(200);

    const tri = await req('POST', '/internal/v1/consolidation/triage', { scope, fact_ids: [idleId] });
    expect(tri.status).toBe(200);
    expect(tri.json.kept_ids).toContain(idleId);
    expect(tri.json.cold_archived_ids).not.toContain(idleId);
    const idleDecision = tri.json.decisions.find((d: any) => d.fact_id === idleId);
    expect(idleDecision?.reason).toBe('cited_in_work');

    // P1-6: withdrawn supporting_refs & counterexample_refs are stripped from dialectic peer_profiles.
    const supFact = await req('POST', '/internal/v1/memories/write', {
      scope, request_id: randomUUID(), reconcile: false,
      fact: 'P16_WITHDRAWN_SUPPORT_REF evidence for peer profile.',
      provenance: 'audit/p16-sup',
    });
    const ctrFact = await req('POST', '/internal/v1/memories/write', {
      scope, request_id: randomUUID(), reconcile: false, is_counterexample: true,
      fact: 'P16_WITHDRAWN_COUNTER_REF counterexample for peer profile.',
      provenance: 'audit/p16-ctr',
    });
    const supId = String(supFact.json.fact_id);
    const ctrId = String(ctrFact.json.fact_id);

    const up = await req('POST', '/internal/v1/peers/profile/upsert', {
      scope, peer_role: 'self', summary: 'P16 peer profile self check',
      supporting_refs: [`fact:${supId}`],
      counterexample_refs: [`fact:${ctrId}`],
    });
    expect(up.status).toBe(200);
    const profileId = String(up.json.profile.id);

    await req('POST', '/internal/v1/memories/withdraw', { scope, fact_id: supId, request_id: randomUUID() });
    await req('POST', '/internal/v1/memories/withdraw', { scope, fact_id: ctrId, request_id: randomUUID() });

    const dia = await req('POST', '/internal/v1/memories/dialectic', {
      scope, query: 'P16 peer profile self check',
    });
    expect(dia.status).toBe(200);
    const prof = dia.json.peer_profiles.find((p: any) => p.id === profileId);
    expect(prof).toBeTruthy();
    expect(prof.supporting_refs).not.toContain(`fact:${supId}`);
    expect(prof.counterexample_refs).not.toContain(`fact:${ctrId}`);
  }, 30_000);
});
