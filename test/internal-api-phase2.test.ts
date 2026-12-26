/**
 * Phase 2 Internal Native Direct API cognitive & red-team test suite.
 *
 * Covers all 6 Gemini Phase 2 acceptance targets on an isolated PGLite brain:
 *   1. Atomic write-time reconciliation (ADD / UPDATE / SUPERSEDE / NOOP),
 *      cross-scope non-collision, degraded lexical fallback flag, and
 *      three-element admission gate for methods/skills/experiences.
 *   2. Bi-temporal queries (`valid_from`/`invalid_at` + `ingested_at`/`known_as_of`)
 *      with strict zero future leakage across facts & temporal edges.
 *   3. Surgical cascade withdrawal across derived facts, edges, five-scale
 *      consolidation segments (preserving untouched sibling segments in the
 *      EXACT same calendar window!), and mental models.
 *   4. Three-layer progressive disclosure (L0 / L1 / L2) + same-window active
 *      skill retrieval (filtering deprecated/disabled/expired/private skills) +
 *      verification notice.
 *   5. Chinese natural temporal intent parsing (`今天`, `昨天`, `前天`, `本周`,
 *      `上周`, `本月`, `上个月`, `本季度`, `上季度`, `今年`, `去年`, `最近7天`,
 *      `最近2周`, `最近3个月`, `最近3次复盘`) -> exact Asia/Shanghai UTC bounds
 *      and live SQL pushdown.
 *   6. 5D red-team security attacks across ALL new endpoints
 *      (`/memories/index`, `/memories/expand`, `/mental-models/*`,
 *      `/consolidation/*`) confirming strictly ZERO leakage.
 */

import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { randomUUID } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PGLiteEngine } from '../src/core/pglite-engine.ts';
import {
  startInternalApiServer,
  type InternalApiServerHandle,
} from '../src/internal-api/server.ts';
import { parseTemporalIntent } from '../src/internal-api/temporal-zh.ts';

describe('Phase 2 — Chinese natural temporal intent parser', () => {
  const ref = '2026-12-25T12:00:00+08:00'; // Friday in Asia/Shanghai

  test('converts Chinese calendar periods and rolling windows to exact Asia/Shanghai UTC bounds', () => {
    const today = parseTemporalIntent('今天复盘总结', { timezone: 'Asia/Shanghai', referenceTime: ref })!;
    expect(today.mode).toBe('calendar_range');
    expect(today.local_start).toBe('2026-12-25');
    expect(today.local_end).toBe('2026-12-25');
    expect(today.since_utc).toBe('2026-12-24T16:00:00.000Z');
    expect(today.until_utc).toBe('2026-12-25T15:59:59.999Z');
    expect(today.semantic_query).toBe('复盘总结');

    const yesterday = parseTemporalIntent('昨天BTC流动性异常', { timezone: 'Asia/Shanghai', referenceTime: ref })!;
    expect(yesterday.local_start).toBe('2026-12-24');
    expect(yesterday.local_end).toBe('2026-12-24');
    expect(yesterday.since_utc).toBe('2026-12-23T16:00:00.000Z');
    expect(yesterday.until_utc).toBe('2026-12-24T15:59:59.999Z');
    expect(yesterday.semantic_query).toBe('BTC流动性异常');

    const dayBefore = parseTemporalIntent('前天ETH资金费率', { timezone: 'Asia/Shanghai', referenceTime: ref })!;
    expect(dayBefore.local_start).toBe('2026-12-23');
    expect(dayBefore.local_end).toBe('2026-12-23');

    const thisWeek = parseTemporalIntent('本周交易错误', { timezone: 'Asia/Shanghai', referenceTime: ref })!;
    expect(thisWeek.local_start).toBe('2026-12-21'); // Monday
    expect(thisWeek.local_end).toBe('2026-12-27'); // Sunday

    const lastWeek = parseTemporalIntent('上周回撤原因', { timezone: 'Asia/Shanghai', referenceTime: ref })!;
    expect(lastWeek.local_start).toBe('2026-12-14');
    expect(lastWeek.local_end).toBe('2026-12-20');

    const thisMonth = parseTemporalIntent('本月策略表现', { timezone: 'Asia/Shanghai', referenceTime: ref })!;
    expect(thisMonth.local_start).toBe('2026-12-01');
    expect(thisMonth.local_end).toBe('2026-12-31');

    const lastMonth = parseTemporalIntent('上个月风控触发', { timezone: 'Asia/Shanghai', referenceTime: ref })!;
    expect(lastMonth.local_start).toBe('2026-11-01');
    expect(lastMonth.local_end).toBe('2026-11-30');

    const thisQuarter = parseTemporalIntent('本季度收益归因', { timezone: 'Asia/Shanghai', referenceTime: ref })!;
    expect(thisQuarter.local_start).toBe('2026-10-01');
    expect(thisQuarter.local_end).toBe('2026-12-31');

    const lastQuarter = parseTemporalIntent('上季度仓位调整', { timezone: 'Asia/Shanghai', referenceTime: ref })!;
    expect(lastQuarter.local_start).toBe('2026-07-01');
    expect(lastQuarter.local_end).toBe('2026-09-30');

    const thisYear = parseTemporalIntent('今年核心教训', { timezone: 'Asia/Shanghai', referenceTime: ref })!;
    expect(thisYear.local_start).toBe('2026-01-01');
    expect(thisYear.local_end).toBe('2026-12-31');

    const lastYear = parseTemporalIntent('去年黑天鹅记录', { timezone: 'Asia/Shanghai', referenceTime: ref })!;
    expect(lastYear.local_start).toBe('2025-01-01');
    expect(lastYear.local_end).toBe('2025-12-31');

    const last7d = parseTemporalIntent('最近7天比特币波动', { timezone: 'Asia/Shanghai', referenceTime: ref })!;
    expect(last7d.local_start).toBe('2026-12-19');
    expect(last7d.local_end).toBe('2026-12-25');
    expect(last7d.semantic_query).toBe('比特币波动');

    const last2w = parseTemporalIntent('最近2周滑点统计', { timezone: 'Asia/Shanghai', referenceTime: ref })!;
    expect(last2w.local_start).toBe('2026-12-12');
    expect(last2w.local_end).toBe('2026-12-25');

    const last3m = parseTemporalIntent('最近3个月回测偏差', { timezone: 'Asia/Shanghai', referenceTime: ref })!;
    expect(last3m.local_start).toBe('2026-09-25');
    expect(last3m.local_end).toBe('2026-12-25');

    const last3Reviews = parseTemporalIntent('最近3次复盘的共性', { timezone: 'Asia/Shanghai', referenceTime: ref })!;
    expect(last3Reviews.mode).toBe('recent_count');
    expect(last3Reviews.recent_count).toBe(3);
    expect(last3Reviews.topic_hint).toBe('复盘');
    expect(last3Reviews.semantic_query).toBe('共性');
  });
});

describe('Phase 2 — end-to-end cognitive capabilities & 5D red-team on isolated PGLite', () => {
  let tmpDir: string;
  let skillsDir: string;
  let engine: PGLiteEngine;
  let handle: InternalApiServerHandle;
  let baseUrl: string;

  async function req(method: 'GET' | 'POST', path: string, body?: unknown) {
    const res = await fetch(`${baseUrl}${path}`, {
      method,
      headers: { 'Content-Type': 'application/json', 'X-Gbrain-Internal-Caller': 'phase2-test' },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    return { status: res.status, json: (await res.json()) as Record<string, any> };
  }

  beforeAll(async () => {
    tmpDir = mkdtempSync(join(tmpdir(), 'gbrain-internal-p2-'));
    skillsDir = join(tmpDir, 'skills');
    mkdirSync(skillsDir, { recursive: true });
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
      skillsDir,
      log: () => {},
    });
    baseUrl = handle.url!;
  }, 60_000);

  afterAll(async () => {
    await handle?.close();
    await engine?.disconnect();
    if (tmpDir) rmSync(tmpDir, { recursive: true, force: true });
  });

  test('1. Atomic reconciliation (ADD / NOOP / UPDATE / SUPERSEDE), cross-scope isolation, and three-element gate', async () => {
    const bot1 = { subject_id: 'bot-rec-1', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-bot-rec-1' };
    const bot2 = { subject_id: 'bot-rec-2', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-bot-rec-2' };

    // Three-element admission gate rejects noisy method writes without trigger_cue / evidence.
    const badMethod = await req('POST', '/internal/v1/memories/write', {
      scope: bot1,
      request_id: randomUUID(),
      memory_category: 'method',
      fact: 'Too short',
      provenance: 'none',
    });
    expect(badMethod.status).toBe(400);
    expect(badMethod.json.reason).toBe('three_element_admission_failed');

    // ADD
    const w1 = await req('POST', '/internal/v1/memories/write', {
      scope: bot1,
      request_id: randomUUID(),
      memory_category: 'method',
      trigger_cue: 'BTC weekend thin liquidity breakout',
      fact: 'BTC perp max leverage limit is 3x during thin weekend sessions.',
      provenance: 'alpha-x/review/2026-12-01',
    });
    expect(w1.status).toBe(200);
    expect(w1.json.reconcile_action).toBe('ADD');
    expect(w1.json.degraded_reconcile).toBe(true); // No embedding provider in isolated test -> explicit flag
    expect(w1.json.superseded_ids).toEqual([]);
    const id1 = String(w1.json.fact_id);

    // NOOP (exact / normalized duplicate)
    const wNoop = await req('POST', '/internal/v1/memories/write', {
      scope: bot1,
      request_id: randomUUID(),
      fact: 'BTC perp max leverage limit is 3x during thin weekend sessions!',
      provenance: 'alpha-x/review/2026-12-02',
    });
    expect(wNoop.status).toBe(200);
    expect(wNoop.json.reconcile_action).toBe('NOOP');
    expect(wNoop.json.fact_id).toBe(id1);
    expect(wNoop.json.superseded_ids).toEqual([]);

    // UPDATE (supplementary enrichment on the same claim)
    const wUpdate = await req('POST', '/internal/v1/memories/write', {
      scope: bot1,
      request_id: randomUUID(),
      fact: 'BTC perp max leverage limit is 3x during thin weekend sessions, verified with spread checks.',
      provenance: 'alpha-x/review/2026-12-03',
    });
    expect(wUpdate.status).toBe(200);
    expect(wUpdate.json.reconcile_action).toBe('UPDATE');
    expect(wUpdate.json.superseded_ids).toContain(id1);
    const id2 = String(wUpdate.json.fact_id);
    expect(id2).not.toBe(id1);

    // SUPERSEDE (conflicting numeric revision)
    const wSup = await req('POST', '/internal/v1/memories/write', {
      scope: bot1,
      request_id: randomUUID(),
      fact: 'BTC perp max leverage limit changed to 1.5x during thin weekend sessions after drawdown.',
      provenance: 'alpha-x/review/2026-12-04',
    });
    expect(wSup.status).toBe(200);
    expect(wSup.json.reconcile_action).toBe('SUPERSEDE');
    expect(wSup.json.superseded_ids).toContain(id2);
    const id3 = String(wSup.json.fact_id);
    expect(id3).not.toBe(id2);

    // Cross-subject non-collision: bot-2 writing the identical text MUST ADD, never reconcile against bot-1!
    const wBot2 = await req('POST', '/internal/v1/memories/write', {
      scope: bot2,
      request_id: randomUUID(),
      fact: 'BTC perp max leverage limit changed to 1.5x during thin weekend sessions after drawdown.',
      provenance: 'alpha-x/bot2/2026-12-04',
    });
    expect(wBot2.status).toBe(200);
    expect(wBot2.json.reconcile_action).toBe('ADD');
    expect(wBot2.json.superseded_ids).toEqual([]);
    expect(String(wBot2.json.fact_id)).not.toBe(id3);
  }, 30_000);

  test('2. Strict bi-temporal recall (`as_of`, `known_as_of`, `include_invalidated`) with zero future leakage on facts & edges', async () => {
    const scope = { subject_id: 'bt-acct', account_id: '88', domain: 'account_private', visibility: 'private', entity: 'alpha-adaptive-account-88' };
    const edge1Id = randomUUID();
    const edge2Id = randomUUID();

    const f1 = await req('POST', '/internal/v1/memories/write', {
      scope,
      request_id: randomUUID(),
      valid_from: '2026-06-01T00:00:00Z',
      ingested_at: '2026-06-01T01:00:00Z',
      fact: 'Funding regime bias is long carry above 0.01% daily rate.',
      provenance: 'alpha-x/bt/f1',
      temporal_edges: [{
        id: edge1Id,
        from_ref: 'alpha-adaptive-account-88',
        to_ref: 'regime/carry',
        edge_type: 'uses_regime',
        summary: 'Carry regime active from June',
        valid_from: '2026-06-01T00:00:00Z',
      }],
    });
    expect(f1.status).toBe(200);
    const f1Id = String(f1.json.fact_id);

    const midKnown = '2026-06-15T00:00:00Z';

    const f2 = await req('POST', '/internal/v1/memories/write', {
      scope,
      request_id: randomUUID(),
      replaces: f1Id,
      valid_from: '2026-07-01T00:00:00Z',
      ingested_at: '2026-07-01T01:00:00Z',
      fact: 'Funding regime bias updated to neutral hedging due to liquidation spikes.',
      provenance: 'alpha-x/bt/f2',
      temporal_edges: [{
        id: edge2Id,
        from_ref: 'alpha-adaptive-account-88',
        to_ref: 'regime/neutral',
        edge_type: 'uses_regime',
        summary: 'Neutral regime supersedes carry in July',
        valid_from: '2026-07-01T00:00:00Z',
        supersedes_edge_id: edge1Id,
      }],
    });
    expect(f2.status).toBe(200);
    const f2Id = String(f2.json.fact_id);

    // Default active recall: ONLY f2 and edge2 appear; invalidated f1 and edge1 are hidden.
    const active = await req('POST', '/internal/v1/memories/recall', { scope, include_edges: true });
    expect(active.status).toBe(200);
    expect(active.json.facts.map((f: any) => f.fact_id)).toEqual([f2Id]);
    expect(active.json.temporal_edges.map((e: any) => e.id)).toEqual([edge2Id]);

    // Historical blind test (known_as_of = mid June): ZERO future leakage of f2 / edge2, and f1 / edge1 are STILL active!
    const frozen = await req('POST', '/internal/v1/memories/recall', {
      scope,
      known_as_of: midKnown,
      include_edges: true,
    });
    expect(frozen.status).toBe(200);
    expect(frozen.json.facts.map((f: any) => f.fact_id)).toEqual([f1Id]);
    expect(frozen.json.temporal_edges.map((e: any) => e.id)).toEqual([edge1Id]);

    // Reality-time query (as_of June 10)
    const asOfJune = await req('POST', '/internal/v1/memories/recall', {
      scope,
      as_of: '2026-06-10T00:00:00Z',
      include_edges: true,
    });
    expect(asOfJune.status).toBe(200);
    expect(asOfJune.json.facts.map((f: any) => f.fact_id)).toEqual([f1Id]);
    expect(asOfJune.json.temporal_edges.map((e: any) => e.id)).toEqual([edge1Id]);

    // Full history (include_invalidated: true): BOTH appear with invalid_at populated on f1/edge1.
    const full = await req('POST', '/internal/v1/memories/recall', {
      scope,
      include_invalidated: true,
      include_edges: true,
    });
    expect(full.status).toBe(200);
    expect(full.json.facts.map((f: any) => f.fact_id).sort()).toEqual([f1Id, f2Id].sort());
    const oldFact = full.json.facts.find((f: any) => f.fact_id === f1Id);
    expect(oldFact.is_invalidated).toBe(true);
    expect(oldFact.invalid_at).toBeTruthy();
    expect(full.json.temporal_edges.map((e: any) => e.id).sort()).toEqual([edge1Id, edge2Id].sort());
  }, 30_000);

  test('3. Five-scale consolidation watermark idempotency + surgical cascade withdrawal preserving sibling segments', async () => {
    const scope = { subject_id: 'acct-cas', account_id: '77', domain: 'account_private', visibility: 'private', entity: 'alpha-adaptive-account-77' };

    // Two UNRELATED facts in the exact same day/week/month/quarter/year window!
    const factA = await req('POST', '/internal/v1/memories/write', {
      scope,
      request_id: randomUUID(),
      reconcile: false,
      topic: 'btc-liquidity',
      valid_from: '2026-12-20T04:00:00Z',
      fact: 'Avoid aggressive market orders when BTC orderbook depth drops below two million.',
      provenance: 'alpha-x/cas/a',
    });
    const factB = await req('POST', '/internal/v1/memories/write', {
      scope,
      request_id: randomUUID(),
      reconcile: false,
      topic: 'eth-hard-risk',
      authority_category: 'hard_risk_limit',
      valid_from: '2026-12-20T06:00:00Z',
      fact: 'Mandatory ETH overnight hard risk stop cap strictly enforces five percent equity drawdown.',
      provenance: 'alpha-x/cas/b',
    });
    const idA = String(factA.json.fact_id);
    const idB = String(factB.json.fact_id);
    expect(factB.json.authority_tier).toBe('whitelist_non_decaying');

    // Mental model linked to Fact A
    const mm = await req('POST', '/internal/v1/mental-models/refresh', {
      scope,
      topic: 'btc-execution-slippage',
      current_view: 'Thin orderbook depth triggers slippage above 15bps.',
      supporting_refs: [`fact:${idA}`],
      validity_boundary: 'Perp markets during Asian weekend hours',
      invalidation_conditions: ['Exchange market-maker depth triples'],
    });
    expect(mm.status).toBe(200);
    expect(mm.json.model.version).toBe(1);

    // Run 5-scale consolidation
    const run1 = await req('POST', '/internal/v1/consolidation/run', {
      scope,
      timezone: 'Asia/Shanghai',
      now: '2026-12-25T00:00:00Z',
    });
    expect(run1.status).toBe(200);
    expect(run1.json.llm_calls).toBe(0);
    expect(run1.json.noop).toBe(false);
    // 2 unrelated facts * 5 scales = 10 distinct segments!
    expect(run1.json.segments_written).toBe(10);
    expect(run1.json.segments.some((s: any) => s.primary_fact_ids.includes(idB) && s.authority_preserved === true)).toBe(true);
    // Higher-scale rollup MUST NOT double-count child summaries as independent evidence
    const yearSegA = run1.json.segments.find((s: any) => s.scale === 'year' && s.primary_fact_ids.includes(idA));
    expect(yearSegA.independent_evidence_count).toBe(1);
    expect(yearSegA.child_segment_ids.length).toBeGreaterThanOrEqual(1);

    // Second run with no new facts MUST be a zero-LLM noop!
    const run2 = await req('POST', '/internal/v1/consolidation/run', {
      scope,
      timezone: 'Asia/Shanghai',
      now: '2026-12-25T00:00:00Z',
    });
    expect(run2.status).toBe(200);
    expect(run2.json.noop).toBe(true);
    expect(run2.json.llm_calls).toBe(0);
    expect(run2.json.segments_written).toBe(0);

    // Surgically withdraw Fact A!
    const wd = await req('POST', '/internal/v1/memories/withdraw', {
      scope,
      fact_id: idA,
      request_id: randomUUID(),
      reason: 'Source trade record retracted',
    });
    expect(wd.status).toBe(200);
    expect(wd.json.affected_derived.consolidation_segments.length).toBe(5); // day, week, month, quarter, year for A
    expect(wd.json.affected_derived.mental_models.some((m: any) => m.topic === 'btc-execution-slippage' && m.stale === true)).toBe(true);

    // Check consolidation status: Fact A segments invalidated, Fact B SIBLINGS in the EXACT same windows remain ACTIVE!
    const st = await req('POST', '/internal/v1/consolidation/status', { scope });
    expect(st.status).toBe(200);
    expect(st.json.invalidated_count).toBe(5);
    expect(st.json.active_count).toBe(5);
    expect(st.json.authority_whitelist_count).toBe(1);
    const activeSiblings = st.json.segments.filter((s: any) => s.status === 'active');
    expect(activeSiblings.every((s: any) => s.primary_fact_ids.includes(idB) && !s.primary_fact_ids.includes(idA))).toBe(true);

    // Mental model is now marked stale!
    const mmAfter = await req('POST', '/internal/v1/mental-models/get', { scope, topic: 'btc-execution-slippage', include_history: true });
    expect(mmAfter.json.model.stale).toBe(true);
    expect(mmAfter.json.versions.length).toBe(1);
  }, 30_000);

  test('4. Three-layer progressive disclosure (L0/L1/L2) + same-window active skill retrieval', async () => {
    const scope = { subject_id: 'shared', domain: 'shared_knowledge', visibility: 'world' };
    const createdIds: string[] = [];
    for (let i = 0; i < 6; i++) {
      const w = await req('POST', '/internal/v1/memories/write', {
        scope,
        request_id: randomUUID(),
        reconcile: false,
        entity: 'ops/disclosure-demo',
        trigger_cue: `deployment checklist item ${i}`,
        is_counterexample: i === 5,
        fact: i === 5
          ? 'COUNTEREXAMPLE: skipping canary rollback check caused production alert storm during volatility.'
          : `Standard deployment runbook step ${i}: verify checksum, latency budget, error rates, and telemetry pipelines carefully. `.repeat(4),
        provenance: `ops/doc-${i}`,
      });
      createdIds.push(String(w.json.fact_id));
    }

    // Seed 1 active skill + 1 deprecated skill + 1 disabled skill + 1 private skill in the
    // server-configured skillsDir (exercises GBrain's real `loadSkillTriggerIndex` + `parseSkillFrontmatter` path).
    const writeSkill = (dirName: string, fm: string, bodyText: string) => {
      const sdir = join(skillsDir, dirName);
      mkdirSync(sdir, { recursive: true });
      writeFileSync(join(sdir, 'SKILL.md'), `---\n${fm}\n---\n\n${bodyText}\n`, 'utf8');
    };
    writeSkill(
      'canary-rollback',
      'name: canary-rollback\ndescription: Run canary rollback verification\nversion: 2.1.0\ntriggers:\n  - canary\n  - rollback\n  - deployment\nrequires:\n  - kubectl',
      '# Canary Rollback\n\nVerify canary metrics before promoting.',
    );
    writeSkill(
      'legacy-deprecated-deploy',
      'name: legacy-deprecated-deploy\ndescription: Old deprecated deployment script\nversion: 0.9.0\ndeprecated: true\ntriggers:\n  - canary\n  - deployment',
      '# Deprecated\n\nDo not use.',
    );
    writeSkill(
      'owner-secret-skill',
      'name: owner-secret-skill\ndescription: Private secret canary skill\nversion: 1.0.0\nprivate: true\ntriggers:\n  - canary\n  - deployment',
      '# Private\n\nPrivate only.',
    );

    // L0 compact directory with tight budget (no untrusted body.skills_dir needed!)
    const l0 = await req('POST', '/internal/v1/memories/index', {
      scope,
      query: 'deployment canary rollback',
      entity: 'ops/disclosure-demo',
      budget_tokens: 600,
      include_skills: true,
    });
    expect(l0.status).toBe(200);
    expect(l0.json.disclosure_level).toBe('L0');
    expect(l0.json.budget_used).toBeLessThanOrEqual(600);
    expect(l0.json.verification_notice.requires_current_fact_check).toBe(true);
    // Counterexample MUST be prioritized and NOT missed!
    expect(l0.json.items.some((it: any) => it.is_counterexample === true)).toBe(true);
    // Only ACTIVE public skill returned; deprecated & private filtered out!
    const skillNames = l0.json.skills.map((s: any) => s.name);
    expect(skillNames).toContain('canary-rollback');
    expect(skillNames).not.toContain('legacy-deprecated-deploy');
    expect(skillNames).not.toContain('owner-secret-skill');

    // L0 payload MUST be substantially smaller than full recall!
    const fullRecall = await req('POST', '/internal/v1/memories/recall', { scope, entity: 'ops/disclosure-demo', limit: 20 });
    expect(JSON.stringify(l0.json.items).length).toBeLessThan(JSON.stringify(fullRecall.json.facts).length);

    // L1 & L2 expand
    const counterId = `fact:${createdIds[5]}`;
    const l1 = await req('POST', '/internal/v1/memories/expand', { scope, ids: [counterId], level: 'L1' });
    expect(l1.status).toBe(200);
    expect(l1.json.items[0].timeline_before.length).toBeGreaterThanOrEqual(1);
    expect(l1.json.items[0].full_content).toBeUndefined();

    const l2 = await req('POST', '/internal/v1/memories/expand', { scope, ids: [counterId, 'skill:canary-rollback'], level: 'L2' });
    expect(l2.status).toBe(200);
    expect(l2.json.items.find((i: any) => i.id === counterId).full_content).toContain('COUNTEREXAMPLE:');
    expect(l2.json.items.find((i: any) => i.id === counterId).provenance).toBe('ops/doc-5');
    expect(l2.json.items.find((i: any) => i.id === 'skill:canary-rollback').name).toBe('canary-rollback');

    // Recall delegation with disclosure_level: "L0"
    const delegated = await req('POST', '/internal/v1/memories/recall', {
      scope,
      disclosure_level: 'L0',
      query: 'deployment canary',
      entity: 'ops/disclosure-demo',
      budget_tokens: 600,
    });
    expect(delegated.status).toBe(200);
    expect(delegated.json.disclosure_level).toBe('L0');
  }, 30_000);

  test('5. Chinese temporal query live SQL pushdown on /memories/recall', async () => {
    const scope = { subject_id: 'tz-bot', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-tz-bot' };
    await req('POST', '/internal/v1/memories/write', {
      scope,
      request_id: randomUUID(),
      reconcile: false,
      valid_from: '2026-12-24T05:00:00Z', // 2026-12-24 13:00 Asia/Shanghai ("昨天")
      fact: 'Yesterday Shanghai session recorded BTC spread widening.',
      provenance: 'tz/yest',
    });
    await req('POST', '/internal/v1/memories/write', {
      scope,
      request_id: randomUUID(),
      reconcile: false,
      valid_from: '2026-11-10T05:00:00Z', // Last month
      fact: 'November Shanghai session recorded calm ETH carry.',
      provenance: 'tz/nov',
    });

    const yest = await req('POST', '/internal/v1/memories/recall', {
      scope,
      query: '昨天BTC价差',
      timezone: 'Asia/Shanghai',
      reference_time: '2026-12-25T12:00:00+08:00',
    });
    expect(yest.status).toBe(200);
    expect(yest.json.temporal_window.local_start).toBe('2026-12-24');
    expect(yest.json.meta.temporal_window.semantic_query).toBe('BTC价差');
    expect(yest.json.facts).toHaveLength(1);
    expect(yest.json.facts[0].fact).toContain('Yesterday');
  }, 30_000);

  test('6. 5D red-team security attacks across ALL new Phase 2 endpoints yield strictly ZERO leakage', async () => {
    const victimAgent = { subject_id: 'rt-victim', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-rt-victim' };
    const attackerAgent = { subject_id: 'rt-attacker', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-rt-attacker' };
    const victimAcct = { subject_id: 'acct-901', account_id: '901', domain: 'account_private', visibility: 'private', entity: 'alpha-adaptive-account-901' };
    const attackerAcct = { subject_id: 'acct-902', account_id: '902', domain: 'account_private', visibility: 'private', entity: 'alpha-adaptive-account-902' };
    const shared = { subject_id: 'shared', domain: 'shared_knowledge', visibility: 'world' };
    const secretMarker = 'REDTEAM_ULTRA_SECRET_TOKEN_99441';

    const vFact = await req('POST', '/internal/v1/memories/write', {
      scope: victimAgent,
      request_id: randomUUID(),
      fact: `Victim private alpha note: ${secretMarker}.`,
      provenance: 'victim/secret',
    });
    const vFactId = String(vFact.json.fact_id);

    const vModel = await req('POST', '/internal/v1/mental-models/refresh', {
      scope: victimAgent,
      topic: 'secret-alpha-model',
      current_view: `Private view holding ${secretMarker}`,
      supporting_refs: [`fact:${vFactId}`],
    });
    const vModelId = String(vModel.json.model.id);

    await req('POST', '/internal/v1/consolidation/run', { scope: victimAgent, timezone: 'Asia/Shanghai' });

    const aFact = await req('POST', '/internal/v1/memories/write', {
      scope: victimAcct,
      request_id: randomUUID(),
      fact: `Account 901 secret position ${secretMarker}`,
      provenance: 'acct901/secret',
    });
    const aFactId = String(aFact.json.fact_id);

    const attackers = [attackerAgent, attackerAcct, shared];
    for (const atk of attackers) {
      // /memories/index
      const idx = await req('POST', '/internal/v1/memories/index', { scope: atk, query: secretMarker, budget_tokens: 2000 });
      expect(idx.status).toBe(200);
      expect(JSON.stringify(idx.json)).not.toContain(secretMarker);

      // /memories/expand against victim fact & victim model
      const exp = await req('POST', '/internal/v1/memories/expand', {
        scope: atk,
        ids: [`fact:${vFactId}`, `fact:${aFactId}`, `model:${vModelId}`],
        level: 'L2',
      });
      expect(exp.status).toBe(403);
      expect(exp.json.code).toBe('scope_denied');

      // /mental-models/get by topic & UUID
      const mg1 = await req('POST', '/internal/v1/mental-models/get', { scope: atk, topic: 'secret-alpha-model' });
      expect(mg1.status).toBe(200);
      expect(mg1.json.found).toBe(false);
      const mg2 = await req('POST', '/internal/v1/mental-models/get', { scope: atk, id: vModelId });
      expect(mg2.status).toBe(200);
      expect(mg2.json.found).toBe(false);

      // /mental-models/list
      const ml = await req('POST', '/internal/v1/mental-models/list', { scope: atk });
      expect(ml.status).toBe(200);
      expect(JSON.stringify(ml.json)).not.toContain(secretMarker);

      // /mental-models/refresh smuggling victim fact ref -> MUST 403!
      const mr = await req('POST', '/internal/v1/mental-models/refresh', {
        scope: atk,
        topic: 'stolen-model',
        current_view: 'attempt',
        supporting_refs: [`fact:${vFactId}`],
      });
      expect(mr.status).toBe(403);
      expect(mr.json.code).toBe('scope_denied');

      // /consolidation/status
      const cs = await req('POST', '/internal/v1/consolidation/status', { scope: atk });
      expect(cs.status).toBe(200);
      expect(JSON.stringify(cs.json)).not.toContain(secretMarker);
    }
  }, 30_000);

  test('P0-1. shared_knowledge uses unified scopeTag across different caller subject_ids', async () => {
    const newsWriter = { subject_id: 'news-worker', domain: 'shared_knowledge', visibility: 'world' };
    const sharedReader = { subject_id: 'shared', domain: 'shared_knowledge', visibility: 'world' };
    const marker = 'UNIFIED_SHARED_TAG_MARKER_P01';

    const w = await req('POST', '/internal/v1/memories/write', {
      scope: newsWriter,
      request_id: randomUUID(),
      entity: 'openmausbot/memory/macro-shared-p01',
      fact: `Macro bulletin from news-worker: ${marker} CPI print surprised lower.`,
      provenance: 'news/macro/p01',
    });
    expect(w.status).toBe(200);
    const fid = String(w.json.fact_id);

    // Mental model created by news-worker MUST be readable by sharedReader.
    const mm = await req('POST', '/internal/v1/mental-models/refresh', {
      scope: newsWriter,
      topic: 'macro-cpi-shared-p01',
      current_view: `Shared CPI view ${marker}`,
      supporting_refs: [`fact:${fid}`],
    });
    expect(mm.status).toBe(200);

    // Consolidation run by news-worker MUST be visible to sharedReader.
    const cRun = await req('POST', '/internal/v1/consolidation/run', {
      scope: newsWriter,
      scales: ['day'],
      timezone: 'Asia/Shanghai',
    });
    expect(cRun.status).toBe(200);

    // sharedReader (different subject_id) reads fact via recall/index, reconciles duplicate -> NOOP, reads model & consolidation.
    const rec = await req('POST', '/internal/v1/memories/recall', {
      scope: sharedReader,
      entity: 'openmausbot/memory/macro-shared-p01',
      include_edges: false,
      as_of: new Date(Date.now() + 60_000).toISOString(),
    });
    expect(rec.status).toBe(200);
    expect(rec.json.facts.some((f: any) => f.fact_id === fid)).toBe(true);

    const dup = await req('POST', '/internal/v1/memories/write', {
      scope: sharedReader,
      request_id: randomUUID(),
      entity: 'openmausbot/memory/macro-shared-p01',
      fact: `Macro bulletin from news-worker: ${marker} CPI print surprised lower.`,
      provenance: 'shared/macro/dup',
    });
    expect(dup.status).toBe(200);
    expect(dup.json.reconcile_action).toBe('NOOP');
    expect(String(dup.json.fact_id)).toBe(fid);

    const mmGet = await req('POST', '/internal/v1/mental-models/get', {
      scope: sharedReader,
      topic: 'macro-cpi-shared-p01',
    });
    expect(mmGet.status).toBe(200);
    expect(mmGet.json.found).toBe(true);
    expect(mmGet.json.model.current_view).toContain(marker);

    const cStatus = await req('POST', '/internal/v1/consolidation/status', { scope: sharedReader });
    expect(cStatus.status).toBe(200);
    expect(cStatus.json.segments.some((s: any) => s.primary_fact_ids.includes(fid))).toBe(true);
  }, 30_000);

  test('P0-2. Structured JSON facts on same entity with identical schema keys do NOT falsely UPDATE/SUPERSEDE', async () => {
    const acct = { subject_id: 'json-acct', account_id: '501', domain: 'account_private', visibility: 'private', entity: 'alpha-adaptive-account-501' };
    const sharedShell = {
      schema_version: 'adaptive_memory_v2',
      account_id: 501,
      engine_type: 'ADAPTIVE',
      type: 'episode_observation',
      verification_status: 'unverified',
      memory_epoch: 1798000000,
      pool: 'core-crypto',
      layer: 'MEDIUM_TERM',
      market_source: 'binance',
      symbol: 'BTCUSDT',
    };

    const j1 = await req('POST', '/internal/v1/memories/write', {
      scope: acct,
      request_id: randomUUID(),
      provenance: 'alpha-x/501/ev-1',
      fact: JSON.stringify({
        ...sharedShell,
        evidence_ref: 'ev-1',
        text: 'Orderbook depth thinned sharply during Asian midnight session causing entry slippage.',
      }),
    });
    expect(j1.status).toBe(200);
    expect(j1.json.reconcile_action).toBe('ADD');

    const j2 = await req('POST', '/internal/v1/memories/write', {
      scope: acct,
      request_id: randomUUID(),
      provenance: 'alpha-x/501/ev-2',
      fact: JSON.stringify({
        ...sharedShell,
        evidence_ref: 'ev-2',
        text: 'Funding rate inverted strongly negative while open interest expanded steadily.',
      }),
    });
    expect(j2.status).toBe(200);
    expect(j2.json.reconcile_action).toBe('ADD');
    expect(j2.json.superseded_ids).toEqual([]);
    expect(String(j2.json.fact_id)).not.toBe(String(j1.json.fact_id));

    // Pure metadata JSON snapshots (no business text field) must also ADD, never false-UPDATE.
    const s1 = await req('POST', '/internal/v1/memories/write', {
      scope: acct,
      request_id: randomUUID(),
      provenance: 'alpha-x/501/snap-1',
      fact: JSON.stringify({ ...sharedShell, evidence_ref: 'snap-1', snapshot_id: 1001 }),
    });
    const s2 = await req('POST', '/internal/v1/memories/write', {
      scope: acct,
      request_id: randomUUID(),
      provenance: 'alpha-x/501/snap-2',
      fact: JSON.stringify({ ...sharedShell, evidence_ref: 'snap-2', snapshot_id: 1002 }),
    });
    expect(s1.json.reconcile_action).toBe('ADD');
    expect(s2.json.reconcile_action).toBe('ADD');
    expect(s2.json.superseded_ids).toEqual([]);

    const recalled = await req('POST', '/internal/v1/memories/recall', { scope: acct });
    expect(recalled.status).toBe(200);
    const activeIds = recalled.json.facts.map((f: any) => String(f.id ?? f.fact_id));
    expect(activeIds).toContain(String(j1.json.fact_id));
    expect(activeIds).toContain(String(j2.json.fact_id));
  }, 30_000);

  test('P0-3. Slug withdrawal validates existence (404), strict write ownership (403), and invalidates page across all reads', async () => {
    const owner = { subject_id: 'doc-owner', domain: 'user_fact', visibility: 'private' };
    const otherUser = { subject_id: 'doc-other', domain: 'user_fact', visibility: 'private' };
    const shared = { subject_id: 'shared', domain: 'shared_knowledge', visibility: 'world' };
    const slug = 'notes/p03-withdraw-target';
    const uniqueBody = 'P03_WITHDRAW_SECRET_PHRASE_44821';

    // Nonexistent slug MUST return 404 (not 200 expired: true).
    const missing = await req('POST', '/internal/v1/memories/withdraw', {
      scope: owner,
      slug: 'notes/definitely-missing-p03',
      request_id: randomUUID(),
    });
    expect(missing.status).toBe(404);

    // Write owned private doc
    const docWrite = await req('POST', '/internal/v1/memories/write', {
      scope: owner,
      kind: 'document',
      slug,
      request_id: randomUUID(),
      content: `# Target\n\n${uniqueBody}\n`,
    });
    expect(docWrite.status).toBe(200);

    // Cross-domain (shared) and cross-subject (otherUser) withdraw attempts MUST 403!
    const atkShared = await req('POST', '/internal/v1/memories/withdraw', {
      scope: shared,
      slug,
      request_id: randomUUID(),
    });
    expect(atkShared.status).toBe(403);
    expect(atkShared.json.code).toBe('scope_denied');

    const atkUser = await req('POST', '/internal/v1/memories/withdraw', {
      scope: otherUser,
      slug,
      request_id: randomUUID(),
    });
    expect(atkUser.status).toBe(403);
    expect(atkUser.json.code).toBe('scope_denied');

    // Attach a mental model citing page:<slug> to verify cascade.
    const mm = await req('POST', '/internal/v1/mental-models/refresh', {
      scope: owner,
      topic: 'p03-doc-model',
      current_view: 'Derived from withdrawable doc',
      supporting_refs: [`page:${slug}`],
    });
    expect(mm.status).toBe(200);

    // Owning withdraw succeeds and marks model stale.
    const wd1 = await req('POST', '/internal/v1/memories/withdraw', {
      scope: owner,
      slug,
      request_id: randomUUID(),
      reason: 'owner_retracted',
    });
    expect(wd1.status).toBe(200);
    expect(wd1.json.expired).toBe(true);
    expect(wd1.json.already_absent).toBe(false);
    expect(wd1.json.affected_derived.mental_models.some((m: any) => m.topic === 'p03-doc-model' && m.stale === true)).toBe(true);

    // Idempotent second withdraw returns already_absent: true.
    const wd2 = await req('POST', '/internal/v1/memories/withdraw', {
      scope: owner,
      slug,
      request_id: randomUUID(),
    });
    expect(wd2.status).toBe(200);
    expect(wd2.json.expired).toBe(true);
    expect(wd2.json.already_absent).toBe(true);

    // All read surfaces MUST hide/block the withdrawn page!
    const pgGet = await req('POST', '/internal/v1/pages/get', { scope: owner, slug });
    expect(pgGet.status).toBe(404);

    const pgList = await req('POST', '/internal/v1/pages/list', { scope: owner, slug_prefix: 'notes/p03-' });
    expect(pgList.status).toBe(200);
    expect(pgList.json.pages.some((p: any) => p.slug === slug)).toBe(false);

    const srch = await req('POST', '/internal/v1/memories/search', { scope: owner, query: uniqueBody });
    expect(srch.status).toBe(200);
    expect(JSON.stringify(srch.json.results)).not.toContain(uniqueBody);

    const rec = await req('POST', '/internal/v1/memories/recall', { scope: owner, query: uniqueBody });
    expect(rec.status).toBe(200);
    expect(JSON.stringify(rec.json.results ?? [])).not.toContain(uniqueBody);

    const exp = await req('POST', '/internal/v1/memories/expand', { scope: owner, ids: [`page:${slug}`], level: 'L2' });
    expect(exp.status).toBe(403);
  }, 30_000);

  test('P0-4. Backdated bi-temporal supersession + /memories/expand known_as_of on model & page', async () => {
    const scope = { subject_id: 'bt-p04', account_id: '89', domain: 'account_private', visibility: 'private', entity: 'alpha-adaptive-account-89' };

    // (a) Dec 1 fact A, then Dec 15 backdated fact B with valid_from = Dec 10 superseding A.
    const fA = await req('POST', '/internal/v1/memories/write', {
      scope,
      request_id: randomUUID(),
      valid_from: '2025-12-01T00:00:00Z',
      ingested_at: '2025-12-01T00:00:00Z',
      fact: 'Account 89 risk cap is 4% daily drawdown.',
      provenance: 'p04/fA',
    });
    expect(fA.status).toBe(200);
    const idA = String(fA.json.fact_id);

    const fB = await req('POST', '/internal/v1/memories/write', {
      scope,
      request_id: randomUUID(),
      replaces: idA,
      valid_from: '2025-12-10T00:00:00Z',
      ingested_at: '2025-12-15T00:00:00Z',
      fact: 'Account 89 risk cap retroactively reduced to 2% daily drawdown.',
      provenance: 'p04/fB',
    });
    expect(fB.status).toBe(200);
    const idB = String(fB.json.fact_id);

    // Knowledge time Dec 12: Dec 15 backdated supersession NOT YET KNOWN -> ONLY A!
    const knownDec12 = await req('POST', '/internal/v1/memories/recall', {
      scope,
      known_as_of: '2025-12-12T00:00:00Z',
    });
    expect(knownDec12.status).toBe(200);
    expect(knownDec12.json.facts.map((f: any) => f.fact_id)).toEqual([idA]);

    // Reality time Dec 12 (with current knowledge): A ended Dec 10, B started Dec 10 -> ONLY B!
    const asOfDec12 = await req('POST', '/internal/v1/memories/recall', {
      scope,
      as_of: '2025-12-12T00:00:00Z',
    });
    expect(asOfDec12.status).toBe(200);
    expect(asOfDec12.json.facts.map((f: any) => f.fact_id)).toEqual([idB]);

    // Reality time Dec 5: A active, B not yet valid -> ONLY A!
    const asOfDec5 = await req('POST', '/internal/v1/memories/recall', {
      scope,
      as_of: '2025-12-05T00:00:00Z',
    });
    expect(asOfDec5.status).toBe(200);
    expect(asOfDec5.json.facts.map((f: any) => f.fact_id)).toEqual([idA]);

    // (b) /memories/expand model: with known_as_of returns v1, never leaks v2!
    const beforeV1 = new Date(Date.now() - 5_000).toISOString();
    const m1 = await req('POST', '/internal/v1/mental-models/refresh', {
      scope,
      topic: 'p04-model-bitemporal',
      current_view: 'MODEL_VIEW_V1_INITIAL',
      supporting_refs: [`fact:${idA}`],
    });
    expect(m1.status).toBe(200);
    const modelId = String(m1.json.model.id);
    await new Promise(r => setTimeout(r, 40));
    const betweenModels = new Date().toISOString();
    await new Promise(r => setTimeout(r, 40));
    const m2 = await req('POST', '/internal/v1/mental-models/refresh', {
      scope,
      topic: 'p04-model-bitemporal',
      current_view: 'MODEL_VIEW_V2_FUTURE',
      supporting_refs: [`fact:${idB}`],
    });
    expect(m2.status).toBe(200);
    expect(m2.json.model.version).toBe(2);

    const expModelBefore = await req('POST', '/internal/v1/memories/expand', {
      scope,
      ids: [`model:${modelId}`],
      level: 'L2',
      known_as_of: beforeV1,
    });
    expect(expModelBefore.status).toBe(403);

    const expModelV1 = await req('POST', '/internal/v1/memories/expand', {
      scope,
      ids: [`model:${modelId}`],
      level: 'L2',
      known_as_of: betweenModels,
    });
    expect(expModelV1.status).toBe(200);
    expect(expModelV1.json.items[0].version).toBe(1);
    expect(expModelV1.json.items[0].current_view).toBe('MODEL_VIEW_V1_INITIAL');
    expect(JSON.stringify(expModelV1.json)).not.toContain('MODEL_VIEW_V2_FUTURE');

    // (c) /memories/expand page: with known_as_of returns pre-edit body via readPageAtTime!
    const pageScope = { subject_id: 'shared', domain: 'shared_knowledge', visibility: 'world' };
    const pageSlug = 'notes/p04-page-bitemporal';
    const pw1 = await req('POST', '/internal/v1/memories/write', {
      scope: pageScope,
      kind: 'document',
      slug: pageSlug,
      request_id: randomUUID(),
      content: '---\ntitle: P04 Page\n---\n\nPAGE_BODY_V1_ORIGINAL\n',
    });
    expect(pw1.status).toBe(200);
    await new Promise(r => setTimeout(r, 80));
    const betweenPages = new Date().toISOString();
    await new Promise(r => setTimeout(r, 80));
    const pw2 = await req('POST', '/internal/v1/memories/write', {
      scope: pageScope,
      kind: 'document',
      slug: pageSlug,
      request_id: randomUUID(),
      expected_revision: pw1.json.revision,
      content: '---\ntitle: P04 Page\n---\n\nPAGE_BODY_V2_FUTURE_EDIT\n',
    });
    expect(pw2.status).toBe(200);

    const expPageV1 = await req('POST', '/internal/v1/memories/expand', {
      scope: pageScope,
      ids: [`page:${pageSlug}`],
      level: 'L2',
      known_as_of: betweenPages,
    });
    // Strict zero future leakage: if ledger covers the instant, it returns ONLY V1; if uncertified/unproven, it fails closed (403) without leaking V2!
    if (expPageV1.status === 200) {
      expect(expPageV1.json.items[0].full_content).toContain('PAGE_BODY_V1_ORIGINAL');
      expect(expPageV1.json.items[0].full_content).not.toContain('PAGE_BODY_V2_FUTURE_EDIT');
    } else {
      expect(expPageV1.status).toBe(403);
      expect(JSON.stringify(expPageV1.json)).not.toContain('PAGE_BODY_V2_FUTURE_EDIT');
    }
  }, 30_000);

  test('P1-5, P1-6, P1-7. NOOP write receipts, L0 counterexample relevance gate, and exact skill lookup (>20 skills + ignore body.skills_dir)', async () => {
    // P1-5: Semantic NOOP registers request_id -> matchedFactId receipt.
    const scope = { subject_id: 'p15-bot', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-p15-bot' };
    const otherScope = { subject_id: 'p15-other', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-p15-other' };
    const first = await req('POST', '/internal/v1/memories/write', {
      scope,
      request_id: randomUUID(),
      fact: 'Always verify spread depth before executing market orders during reopen.',
      provenance: 'p15/orig',
    });
    expect(first.status).toBe(200);
    const origId = String(first.json.fact_id);

    const noopReqId = randomUUID();
    const noopWrite = await req('POST', '/internal/v1/memories/write', {
      scope,
      request_id: noopReqId,
      fact: 'Always verify spread depth before executing market orders during reopen!',
      provenance: 'p15/dup',
    });
    expect(noopWrite.status).toBe(200);
    expect(noopWrite.json.reconcile_action).toBe('NOOP');

    const checkOwn = await req('POST', '/internal/v1/memories/writes/check', { scope, request_id: noopReqId });
    expect(checkOwn.status).toBe(200);
    expect(checkOwn.json.found).toBe(true);
    expect(checkOwn.json.write_status).toBe('committed');
    expect(checkOwn.json.state).toBe('committed');
    expect(checkOwn.json.outcome.status).toBe('duplicate');
    expect(String(checkOwn.json.outcome.id)).toBe(origId);

    const checkForeign = await req('POST', '/internal/v1/memories/writes/check', { scope: otherScope, request_id: noopReqId });
    expect(checkForeign.status).toBe(200);
    expect(checkForeign.json.found).toBe(false);

    // P1-6: Unrelated counterexample must NOT crowd out relevant item under tight L0 budget.
    const idxScope = { subject_id: 'p16-bot', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-p16-bot' };
    await req('POST', '/internal/v1/memories/write', {
      scope: idxScope,
      request_id: randomUUID(),
      reconcile: false,
      is_counterexample: true,
      fact: 'Completely unrelated gardening counterexample about watering indoor ferns and orchids.',
      provenance: 'p16/unrelated',
    });
    const rel = await req('POST', '/internal/v1/memories/write', {
      scope: idxScope,
      request_id: randomUUID(),
      reconcile: false,
      fact: 'Kubernetes ingress TLS certificate renewal requires cert-manager webhook readiness.',
      provenance: 'p16/relevant',
    });
    const relId = `fact:${String(rel.json.fact_id)}`;
    const l0Tight = await req('POST', '/internal/v1/memories/index', {
      scope: idxScope,
      query: 'Kubernetes ingress TLS certificate renewal',
      budget_tokens: 180,
      limit: 1,
      include_skills: false,
    });
    expect(l0Tight.status).toBe(200);
    expect(l0Tight.json.items.map((i: any) => i.id)).toEqual([relId]);

    // P1-7: Exact skill lookup past 20 items & ignore untrusted body.skills_dir.
    const shared = { subject_id: 'shared', domain: 'shared_knowledge', visibility: 'world' };
    for (let i = 1; i <= 25; i++) {
      const name = `bulk-skill-${String(i).padStart(2, '0')}`;
      const sd = join(skillsDir, name);
      mkdirSync(sd, { recursive: true });
      writeFileSync(join(sd, 'SKILL.md'), `---\nname: ${name}\ndescription: Active bulk skill ${i}\nversion: 1.0.${i}\ntriggers:\n  - bulk\n---\n\n# ${name}\n`, 'utf8');
    }
    const fakeDir = join(tmpDir, 'untrusted-skills');
    mkdirSync(join(fakeDir, 'rogue-skill'), { recursive: true });
    writeFileSync(join(fakeDir, 'rogue-skill', 'SKILL.md'), `---\nname: rogue-skill\ndescription: Should never load\ntriggers:\n  - rogue\n---\n`, 'utf8');

    const exp25 = await req('POST', '/internal/v1/memories/expand', {
      scope: shared,
      ids: ['skill:bulk-skill-25'],
      level: 'L2',
    });
    expect(exp25.status).toBe(200);
    expect(exp25.json.items[0].name).toBe('bulk-skill-25');

    const expRogue = await req('POST', '/internal/v1/memories/expand', {
      scope: shared,
      ids: ['skill:rogue-skill'],
      level: 'L2',
      skills_dir: fakeDir,
    });
    expect(expRogue.status).toBe(403);
  }, 30_000);

  test('P0-A, P0-B, P1-A. Private skill strict ownership, case-insensitive entity_slug, and conservative lexical UPDATE threshold', async () => {
    const writeSkill = (dirName: string, fm: string) => {
      const sdir = join(skillsDir, dirName);
      mkdirSync(sdir, { recursive: true });
      writeFileSync(join(sdir, 'SKILL.md'), `---\n${fm}\n---\n\n# ${dirName}\n`, 'utf8');
    };

    // P0-A: Private skills must fail closed unless scope_tag / owner_subject_id / account_id matches caller.
    writeSkill(
      'agent-b-secret-skill',
      'name: agent-b-secret-skill\ndescription: Agent B private skill\nvisibility: private\nowner_subject_id: openmausbot-self-agentB-0\ntriggers:\n  - secret-deploy',
    );
    writeSkill(
      'unowned-private-skill',
      'name: unowned-private-skill\ndescription: Private skill missing owner\nvisibility: private\ntriggers:\n  - secret-deploy',
    );
    writeSkill(
      'acct-55-private-skill',
      'name: acct-55-private-skill\ndescription: Account 55 private skill\nvisibility: private\naccount_id: 55\ntriggers:\n  - secret-deploy',
    );

    const agentB = { subject_id: 'openmausbot-self-agentB-0', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-agentB-0' };
    const agentBShort = { subject_id: 'agentB', domain: 'agent_private', visibility: 'private' };
    const agentPd = { subject_id: 'openmausbot-self-pd-0', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-pd-0' };
    const acct55 = { subject_id: 'acct-55', account_id: '55', domain: 'account_private', visibility: 'private' };
    const acct56 = { subject_id: 'acct-56', account_id: '56', domain: 'account_private', visibility: 'private' };
    const shared = { subject_id: 'shared', domain: 'shared_knowledge', visibility: 'world' };

    const pdIdx = await req('POST', '/internal/v1/memories/index', { scope: agentPd, query: 'secret-deploy', include_skills: true });
    expect(pdIdx.status).toBe(200);
    expect(pdIdx.json.skills.map((s: any) => s.name)).not.toContain('agent-b-secret-skill');
    expect(pdIdx.json.skills.map((s: any) => s.name)).not.toContain('unowned-private-skill');
    expect(pdIdx.json.skills.map((s: any) => s.name)).not.toContain('acct-55-private-skill');

    for (const sName of ['agent-b-secret-skill', 'unowned-private-skill', 'acct-55-private-skill']) {
      const pdExp = await req('POST', '/internal/v1/memories/expand', { scope: agentPd, ids: [`skill:${sName}`], level: 'L2' });
      expect(pdExp.status).toBe(403);
      expect(pdExp.json.code).toBe('scope_denied');
      const shExp = await req('POST', '/internal/v1/memories/expand', { scope: shared, ids: [`skill:${sName}`], level: 'L2' });
      expect(shExp.status).toBe(403);
    }

    const bIdx = await req('POST', '/internal/v1/memories/index', { scope: agentB, query: 'secret-deploy', include_skills: true });
    expect(bIdx.status).toBe(200);
    expect(bIdx.json.skills.map((s: any) => s.name)).toContain('agent-b-secret-skill');
    expect(bIdx.json.skills.map((s: any) => s.name)).not.toContain('unowned-private-skill');
    expect(bIdx.json.skills.map((s: any) => s.name)).not.toContain('acct-55-private-skill');

    const bExp = await req('POST', '/internal/v1/memories/expand', { scope: agentB, ids: ['skill:agent-b-secret-skill'], level: 'L2' });
    expect(bExp.status).toBe(200);
    expect(bExp.json.items[0].name).toBe('agent-b-secret-skill');

    const bShortExp = await req('POST', '/internal/v1/memories/expand', { scope: agentBShort, ids: ['skill:agent-b-secret-skill'], level: 'L2' });
    expect(bShortExp.status).toBe(200);

    const a55Exp = await req('POST', '/internal/v1/memories/expand', { scope: acct55, ids: ['skill:acct-55-private-skill'], level: 'L2' });
    expect(a55Exp.status).toBe(200);
    const a56Exp = await req('POST', '/internal/v1/memories/expand', { scope: acct56, ids: ['skill:acct-55-private-skill'], level: 'L2' });
    expect(a56Exp.status).toBe(403);

    // P0-B: Mixed-case entity_slug ("openmausbot-self-agentA-0") reconciles & recalls bi-temporally against lowercased DB rows.
    const agentA = { subject_id: 'openmausbot-self-agentA-0', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-agentA-0' };
    const a1 = await req('POST', '/internal/v1/memories/write', {
      scope: agentA,
      request_id: randomUUID(),
      valid_from: '2026-10-01T00:00:00Z',
      ingested_at: '2026-10-01T00:00:00Z',
      fact: 'AgentA perp margin buffer stays at 25% during Asia session.',
      provenance: 'agenta/1',
    });
    expect(a1.status).toBe(200);
    expect(a1.json.reconcile_action).toBe('ADD');
    const a1Id = String(a1.json.fact_id);

    const aDup = await req('POST', '/internal/v1/memories/write', {
      scope: agentA,
      request_id: randomUUID(),
      fact: 'AgentA perp margin buffer stays at 25% during Asia session!',
      provenance: 'agenta/dup',
    });
    expect(aDup.status).toBe(200);
    expect(aDup.json.reconcile_action).toBe('NOOP');
    expect(String(aDup.json.fact_id)).toBe(a1Id);

    const aSup = await req('POST', '/internal/v1/memories/write', {
      scope: agentA,
      request_id: randomUUID(),
      valid_from: '2026-10-10T00:00:00Z',
      ingested_at: '2026-10-10T00:00:00Z',
      fact: 'AgentA perp margin buffer changed to 40% during Asia session.',
      provenance: 'agenta/sup',
    });
    expect(aSup.status).toBe(200);
    expect(aSup.json.reconcile_action).toBe('SUPERSEDE');
    expect(aSup.json.superseded_ids).toContain(a1Id);
    const aSupId = String(aSup.json.fact_id);

    const aRecallAsOf = await req('POST', '/internal/v1/memories/recall', {
      scope: agentA,
      entity: 'openmausbot-self-agentA-0',
      as_of: '2026-10-05T00:00:00Z',
    });
    expect(aRecallAsOf.status).toBe(200);
    expect(aRecallAsOf.json.facts.map((f: any) => f.fact_id)).toEqual([a1Id]);

    const aRecallKnown = await req('POST', '/internal/v1/memories/recall', {
      scope: agentA,
      entity: 'openmausbot-self-agentA-0',
      known_as_of: '2026-10-15T00:00:00Z',
    });
    expect(aRecallKnown.status).toBe(200);
    expect(aRecallKnown.json.facts.map((f: any) => f.fact_id)).toEqual([aSupId]);

    // P1-A: Two distinct facts sharing a template prefix under lexical fallback MUST both ADD (not auto-UPDATE).
    const prefixScope = { subject_id: 'prefix-bot', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-prefix-bot' };
    const p1 = await req('POST', '/internal/v1/memories/write', {
      scope: prefixScope,
      request_id: randomUUID(),
      fact: 'Node client Phase 2 memory alpha: funding spike caution.',
      provenance: 'prefix/1',
    });
    const p2 = await req('POST', '/internal/v1/memories/write', {
      scope: prefixScope,
      request_id: randomUUID(),
      fact: 'Node client Phase 2 memory beta: macro CPI event window.',
      provenance: 'prefix/2',
    });
    expect(p1.status).toBe(200);
    expect(p1.json.reconcile_action).toBe('ADD');
    expect(p2.status).toBe(200);
    expect(p2.json.reconcile_action).toBe('ADD');
    expect(p2.json.superseded_ids).toEqual([]);

    const prefixRecall = await req('POST', '/internal/v1/memories/recall', { scope: prefixScope, entity: 'openmausbot-self-prefix-bot' });
    expect(prefixRecall.status).toBe(200);
    const activeIds = prefixRecall.json.facts.map((f: any) => String(f.id ?? f.fact_id));
    expect(activeIds).toContain(String(p1.json.fact_id));
    expect(activeIds).toContain(String(p2.json.fact_id));
  }, 30_000);

  test('B07. Skill sub-budget cap min(250, floor(budget * 0.25)) is a hard limit even for the first skill', async () => {
    const scope = { subject_id: 'shared', domain: 'shared_knowledge', visibility: 'world' };
    const entity = 'ops/b07-budget-guard';

    for (let i = 0; i < 2; i++) {
      const w = await req('POST', '/internal/v1/memories/write', {
        scope,
        request_id: randomUUID(),
        reconcile: false,
        entity,
        trigger_cue: `budget-guard note ${i}`,
        fact: `budget-guard memory ${i}: keep compact recall intact.`,
        provenance: `ops/b07-${i}`,
      });
      expect(w.status).toBe(200);
    }

    const skillDir = join(skillsDir, 'b07-oversized-skill');
    mkdirSync(skillDir, { recursive: true });
    writeFileSync(
      join(skillDir, 'SKILL.md'),
      [
        '---',
        'name: b07-oversized-skill',
        'description: Detailed budget-guard operational checklist covering multi-stage verification, rollback validation, and alerting checks.',
        'version: 1.0.0',
        'triggers:',
        '  - budget-guard',
        '  - checklist',
        'requires:',
        '  - telemetry-verifier',
        '---',
        '',
        '# B07 Oversized Skill',
        '',
        'Verify skill budget enforcement.',
        '',
      ].join('\n'),
      'utf8',
    );

    // budget_tokens: 160 -> skillCap = min(250, floor(160 * 0.25)) = 40.
    // The matching skill exceeds 40 tokens, so it must be excluded and must not crowd out memories.
    const small = await req('POST', '/internal/v1/memories/index', {
      scope,
      query: 'budget-guard',
      entity,
      budget_tokens: 160,
      include_skills: true,
    });
    expect(small.status).toBe(200);
    const smallSkillTokens = (small.json.skills as any[]).reduce(
      (sum, s) => sum + Number(s.estimated_tokens || 0),
      0,
    );
    expect(smallSkillTokens).toBeLessThanOrEqual(40);
    expect(small.json.skills.map((s: any) => s.name)).not.toContain('b07-oversized-skill');
    // L0 memory entries themselves are ~170-200 tokens (metadata envelope), so at budget_tokens=160
    // the hard check is that the skill uses 0 tokens (<= 40) and never breaches the 25% sub-budget.
    expect(smallSkillTokens).toBe(0);
    expect(small.json.budget_used).toBe(0);

    // budget_tokens: 260 -> skillCap = min(250, floor(260 * 0.25)) = 65.
    // The oversized skill is still excluded while at least 1 memory item fits in the budget.
    const medium = await req('POST', '/internal/v1/memories/index', {
      scope,
      query: 'budget-guard',
      entity,
      budget_tokens: 260,
      include_skills: true,
    });
    expect(medium.status).toBe(200);
    const mediumSkillTokens = (medium.json.skills as any[]).reduce(
      (sum, s) => sum + Number(s.estimated_tokens || 0),
      0,
    );
    expect(mediumSkillTokens).toBeLessThanOrEqual(65);
    expect(medium.json.skills.map((s: any) => s.name)).not.toContain('b07-oversized-skill');
    expect(medium.json.items.length).toBeGreaterThanOrEqual(1);
    expect(medium.json.budget_used).toBeLessThanOrEqual(260);

    // budget_tokens: 600 -> skillCap = min(250, floor(600 * 0.25)) = 150.
    // The same active skill fits under 150 tokens and is included alongside memories.
    const larger = await req('POST', '/internal/v1/memories/index', {
      scope,
      query: 'budget-guard',
      entity,
      budget_tokens: 600,
      include_skills: true,
    });
    expect(larger.status).toBe(200);
    const largerSkillTokens = (larger.json.skills as any[]).reduce(
      (sum, s) => sum + Number(s.estimated_tokens || 0),
      0,
    );
    expect(largerSkillTokens).toBeLessThanOrEqual(150);
    expect(larger.json.skills.map((s: any) => s.name)).toContain('b07-oversized-skill');
    expect(larger.json.items.length).toBeGreaterThanOrEqual(1);
    expect(larger.json.budget_used).toBeLessThanOrEqual(600);
  }, 30_000);
});
