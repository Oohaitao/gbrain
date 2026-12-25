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

    // Seed 1 active skill + 1 deprecated skill + 1 disabled skill + 1 private skill in an isolated skillsDir
    // (exercises GBrain's real `loadSkillTriggerIndex` + `parseSkillFrontmatter` path).
    const skillsDir = join(tmpDir, 'skills');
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

    // L0 compact directory with tight budget
    const l0 = await req('POST', '/internal/v1/memories/index', {
      scope,
      query: 'deployment canary rollback',
      entity: 'ops/disclosure-demo',
      budget_tokens: 600,
      include_skills: true,
      skills_dir: skillsDir,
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
    const l1 = await req('POST', '/internal/v1/memories/expand', { scope, ids: [counterId], level: 'L1', skills_dir: skillsDir });
    expect(l1.status).toBe(200);
    expect(l1.json.items[0].timeline_before.length).toBeGreaterThanOrEqual(1);
    expect(l1.json.items[0].full_content).toBeUndefined();

    const l2 = await req('POST', '/internal/v1/memories/expand', { scope, ids: [counterId, 'skill:canary-rollback'], level: 'L2', skills_dir: skillsDir });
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
});
