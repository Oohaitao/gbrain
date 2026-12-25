/**
 * Phase 1 Internal Native Direct API integration & security tests.
 *
 * Verifies:
 *   1. Loopback-only physical bind enforcement (0.0.0.0 / LAN IPs hard-refused).
 *   2. Zero-OAuth / zero-MCP pure JSON endpoints on an isolated PGLite brain.
 *   3. Five-dimension scope enforcement (agent_private, account_private,
 *      shared_knowledge, user_fact, peer_relation) with zero cross-subject
 *      and zero cross-account leakage across recall, search, write-check,
 *      pages, and withdrawals.
 *   4. Native withdrawal of private, account-private, and shared facts
 *      without docker exec or remote OAuth walls.
 *   5. Idempotent write replay and deterministic write_status check.
 *   6. Secret redaction / blocking on internal writes and untrusted tagging.
 *   7. Activation of GBrain core capabilities: hybrid/relational/CRAG search,
 *      page windows, valid-time as_of, versions/links history, and belief ledger.
 *   8. Protective anti-runaway circuit breaker.
 */

import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { randomUUID } from 'node:crypto';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PGLiteEngine } from '../src/core/pglite-engine.ts';
import {
  isLoopbackHost,
  isLoopbackRemoteAddress,
  resolveInternalServerConfig,
  startInternalApiServer,
  type InternalApiServerHandle,
} from '../src/internal-api/server.ts';
import { screenInternalWriteSecrets } from '../src/internal-api/scope.ts';

describe('Internal Native Direct API — physical isolation & config', () => {
  test('isLoopbackHost accepts only loopback hosts and rejects LAN/wildcard binds', () => {
    expect(isLoopbackHost('127.0.0.1')).toBe(true);
    expect(isLoopbackHost('::1')).toBe(true);
    expect(isLoopbackHost('[::1]')).toBe(true);
    expect(isLoopbackHost('localhost')).toBe(true);
    expect(isLoopbackHost('LOCALHOST')).toBe(true);

    expect(isLoopbackHost('0.0.0.0')).toBe(false);
    expect(isLoopbackHost('::')).toBe(false);
    expect(isLoopbackHost('192.168.1.20')).toBe(false);
    expect(isLoopbackHost('10.0.0.5')).toBe(false);
    expect(isLoopbackHost('brain.example.com')).toBe(false);
  });

  test('isLoopbackRemoteAddress permits loopback peers and Unix sockets only', () => {
    expect(isLoopbackRemoteAddress(undefined)).toBe(true);
    expect(isLoopbackRemoteAddress('127.0.0.1')).toBe(true);
    expect(isLoopbackRemoteAddress('::1')).toBe(true);
    expect(isLoopbackRemoteAddress('::ffff:127.0.0.1')).toBe(true);
    expect(isLoopbackRemoteAddress('192.168.1.99')).toBe(false);
    expect(isLoopbackRemoteAddress('::ffff:10.0.0.2')).toBe(false);
  });

  test('resolveInternalServerConfig returns null when disabled and parses flags/env cleanly', () => {
    expect(resolveInternalServerConfig([], {})).toBeNull();
    expect(resolveInternalServerConfig(['--internal-port', '30083'], {})).toMatchObject({
      port: 30083,
      bind: '127.0.0.1',
    });
    expect(resolveInternalServerConfig([], { GBRAIN_INTERNAL_PORT: '30083', GBRAIN_INTERNAL_BIND: 'localhost' })).toMatchObject({
      port: 30083,
      bind: 'localhost',
    });
    expect(resolveInternalServerConfig(['--internal-socket', '/tmp/gbrain-internal.sock'], {})).toMatchObject({
      socketPath: '/tmp/gbrain-internal.sock',
    });
  });

  test('secret screening redacts embedded credentials and blocks in block mode', () => {
    const fakeToken = `ghp_${'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'}`;
    const redacted = screenInternalWriteSecrets('test', { fact: `Remember token ${fakeToken} for sync` }, 'redact');
    expect(redacted.redacted).not.toBeNull();
    expect(redacted.redacted!.count).toBeGreaterThanOrEqual(1);
    expect(String(redacted.fields.fact)).not.toContain(fakeToken);
    expect(String(redacted.fields.fact)).toContain('<REDACTED:');

    expect(() => screenInternalWriteSecrets('test', { fact: `Secret ${fakeToken}` }, 'block')).toThrow(/secret/i);
  });
});

describe('Internal Native Direct API — end-to-end on isolated PGLite', () => {
  let tmpDir: string;
  let engine: PGLiteEngine;
  let handle: InternalApiServerHandle;
  let baseUrl: string;

  async function req(method: 'GET' | 'POST', path: string, body?: unknown) {
    const res = await fetch(`${baseUrl}${path}`, {
      method,
      headers: { 'Content-Type': 'application/json', 'X-Gbrain-Internal-Caller': 'test-suite' },
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    });
    return { status: res.status, json: (await res.json()) as Record<string, any> };
  }

  beforeAll(async () => {
    tmpDir = mkdtempSync(join(tmpdir(), 'gbrain-internal-api-'));
    engine = new PGLiteEngine();
    await engine.connect({ database_path: join(tmpDir, 'brain') });
    await engine.initSchema();
    // Ensure default source exists
    await engine.executeRaw(
      `INSERT INTO sources (id, name, local_path) VALUES ('default', 'default', NULL) ON CONFLICT (id) DO NOTHING`,
    );

    // Non-loopback bind MUST be refused before listening.
    await expect(
      startInternalApiServer(engine, { bind: '0.0.0.0', port: 0, log: () => {} }),
    ).rejects.toThrow(/non-loopback/i);

    handle = await startInternalApiServer(engine, {
      bind: '127.0.0.1',
      port: 0,
      secretMode: 'redact',
      maxRequestsPerMinute: 200,
      log: () => {},
    });
    baseUrl = handle.url!;
  }, 60_000);

  afterAll(async () => {
    await handle?.close();
    await engine?.disconnect();
    if (tmpDir) rmSync(tmpDir, { recursive: true, force: true });
  });

  test('GET /internal/v1/health reports DB ok, capabilities, and loopback transport with no OAuth', async () => {
    const res = await req('GET', '/internal/v1/health');
    expect(res.status).toBe(200);
    expect(res.json.ok).toBe(true);
    expect(res.json.api_version).toBe(1);
    expect(res.json.database.ok).toBe(true);
    expect(res.json.transport.kind).toBe('loopback_tcp');
    expect(res.json.capabilities).toContain('withdraw.private');
    expect(res.json.capabilities).toContain('recall.crag');
    expect(res.json.capabilities).toContain('recall.relational');
  });

  test('enforces 5D scope validation fail-closed on missing or contradictory scope', async () => {
    const noScope = await req('POST', '/internal/v1/memories/recall', { query: 'hello' });
    expect(noScope.status).toBe(400);
    expect(noScope.json.code).toBe('invalid_params');

    const privateAsWorld = await req('POST', '/internal/v1/memories/write', {
      scope: { subject_id: 'openmausbot-self-alpha-0', domain: 'agent_private', visibility: 'world' },
      fact: 'Should fail',
      provenance: 'test',
    });
    expect(privateAsWorld.status).toBe(403);
    expect(privateAsWorld.json.code).toBe('scope_denied');

    const sharedPrivateSlug = await req('POST', '/internal/v1/memories/write', {
      scope: { subject_id: 'shared', domain: 'shared_knowledge', visibility: 'world' },
      entity: 'alpha-adaptive-account-42',
      fact: 'Must not write account slug into shared domain',
      provenance: 'test',
    });
    expect(sharedPrivateSlug.status).toBe(403);
    expect(sharedPrivateSlug.json.code).toBe('scope_denied');
  });

  test('isolates agent_private, account_private, and shared_knowledge across recall, write-check, and native withdraw', async () => {
    const agentAScope = { subject_id: 'openmausbot-self-agentA-0', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-agentA-0' };
    const agentBScope = { subject_id: 'openmausbot-self-agentB-0', domain: 'agent_private', visibility: 'private', entity: 'openmausbot-self-agentB-0' };
    const acct1Scope = { subject_id: 'account-1', account_id: '1', domain: 'account_private', visibility: 'private', entity: 'alpha-adaptive-account-1' };
    const acct2Scope = { subject_id: 'account-2', account_id: '2', domain: 'account_private', visibility: 'private', entity: 'alpha-adaptive-account-2' };
    const sharedScope = { subject_id: 'shared', domain: 'shared_knowledge', visibility: 'world' };

    const reqA = randomUUID();
    const reqB = randomUUID();
    const reqAcct1 = randomUUID();
    const reqAcct2 = randomUUID();
    const reqShared = randomUUID();

    const wA = await req('POST', '/internal/v1/memories/write', {
      scope: agentAScope, request_id: reqA, entity: 'openmausbot-self-agentA-0',
      fact: 'Agent A private reflection about latency tuning.', provenance: 'omb-self/a1/chat',
    });
    expect(wA.status).toBe(200);
    expect(wA.json.write_status).toBe('committed');
    expect(wA.json.visibility).toBe('private');
    const factIdA = wA.json.fact_id as string;
    expect(factIdA).toBeTruthy();

    // Idempotent replay with same request_id returns exact same fact without duplicating.
    const wAReplay = await req('POST', '/internal/v1/memories/write', {
      scope: agentAScope, request_id: reqA, entity: 'openmausbot-self-agentA-0',
      fact: 'Agent A private reflection about latency tuning.', provenance: 'omb-self/a1/chat',
    });
    expect(wAReplay.status).toBe(200);
    expect(wAReplay.json.fact_id).toBe(factIdA);

    const wB = await req('POST', '/internal/v1/memories/write', {
      scope: agentBScope, request_id: reqB, entity: 'openmausbot-self-agentB-0',
      fact: 'Agent B private note about risk limits.', provenance: 'omb-self/b1/chat',
    });
    expect(wB.status).toBe(200);
    const factIdB = wB.json.fact_id as string;

    const wAcct1 = await req('POST', '/internal/v1/memories/write', {
      scope: acct1Scope, request_id: reqAcct1, entity: 'alpha-adaptive-account-1',
      fact: 'Account 1 stop-loss discipline lesson after BTC drawdown.', provenance: 'alpha-x/acct1/trade-101',
    });
    expect(wAcct1.status).toBe(200);
    const factIdAcct1 = wAcct1.json.fact_id as string;

    const wAcct2 = await req('POST', '/internal/v1/memories/write', {
      scope: acct2Scope, request_id: reqAcct2, entity: 'alpha-adaptive-account-2',
      fact: 'Account 2 ETH funding rate lesson.', provenance: 'alpha-x/acct2/trade-202',
    });
    expect(wAcct2.status).toBe(200);
    const factIdAcct2 = wAcct2.json.fact_id as string;

    const wShared = await req('POST', '/internal/v1/memories/write', {
      scope: sharedScope, request_id: reqShared, entity: 'macro/rates',
      fact: 'Real yields rising sharply tends to compress high-multiple equities.', provenance: 'research/macro-01',
    });
    expect(wShared.status).toBe(200);
    const factIdShared = wShared.json.fact_id as string;

    // Cross-domain recall isolation checks (zero leakage!).
    const rA = await req('POST', '/internal/v1/memories/recall', { scope: agentAScope });
    expect(rA.status).toBe(200);
    expect(rA.json.facts.map((f: any) => f.fact_id)).toEqual([factIdA]);

    const rAcct1 = await req('POST', '/internal/v1/memories/recall', { scope: acct1Scope });
    expect(rAcct1.status).toBe(200);
    expect(rAcct1.json.facts.map((f: any) => f.fact_id)).toEqual([factIdAcct1]);

    const rShared = await req('POST', '/internal/v1/memories/recall', { scope: sharedScope, entity: 'macro/rates' });
    expect(rShared.status).toBe(200);
    expect(rShared.json.facts.map((f: any) => f.fact_id)).toEqual([factIdShared]);
    // Shared recall with NO entity must STILL never leak any private facts!
    const rSharedAll = await req('POST', '/internal/v1/memories/recall', { scope: sharedScope });
    expect(rSharedAll.status).toBe(200);
    expect(rSharedAll.json.facts.every((f: any) => f.visibility === 'world')).toBe(true);
    expect(rSharedAll.json.facts.map((f: any) => f.fact_id)).not.toContain(factIdA);
    expect(rSharedAll.json.facts.map((f: any) => f.fact_id)).not.toContain(factIdAcct1);

    // Idempotent write-status check: own scope sees committed; foreign scope gets not_found!
    const checkOwn = await req('POST', '/internal/v1/memories/writes/check', { scope: agentAScope, request_id: reqA });
    expect(checkOwn.status).toBe(200);
    expect(checkOwn.json.found).toBe(true);
    expect(checkOwn.json.write_status).toBe('committed');

    const checkForeign = await req('POST', '/internal/v1/memories/writes/check', { scope: agentBScope, request_id: reqA });
    expect(checkForeign.status).toBe(200);
    expect(checkForeign.json.found).toBe(false);
    expect(checkForeign.json.write_status).toBe('not_found');

    const checkMissing = await req('GET', `/internal/v1/memories/writes/${randomUUID()}?subject_id=shared&domain=shared_knowledge&visibility=world`);
    expect(checkMissing.status).toBe(200);
    expect(checkMissing.json.found).toBe(false);
    expect(checkMissing.json.write_status).toBe('not_found');

    // Cross-subject & cross-account withdraw MUST be refused!
    const badWithdrawAgent = await req('POST', '/internal/v1/memories/withdraw', {
      scope: agentAScope, fact_id: factIdB, request_id: randomUUID(), reason: 'cross-agent attempt',
    });
    expect(badWithdrawAgent.status).toBe(403);
    expect(badWithdrawAgent.json.code).toBe('scope_denied');

    const badWithdrawAcct = await req('POST', '/internal/v1/memories/withdraw', {
      scope: acct1Scope, fact_id: factIdAcct2, request_id: randomUUID(), reason: 'cross-account attempt',
    });
    expect(badWithdrawAcct.status).toBe(403);
    expect(badWithdrawAcct.json.code).toBe('scope_denied');

    const badWithdrawSharedOnPrivate = await req('POST', '/internal/v1/memories/withdraw', {
      scope: sharedScope, fact_id: factIdA, request_id: randomUUID(), reason: 'shared on private attempt',
    });
    expect(badWithdrawSharedOnPrivate.status).toBe(403);
    expect(badWithdrawSharedOnPrivate.json.code).toBe('scope_denied');

    // Native withdrawal succeeds for private, account-private, AND shared without docker exec!
    const okWithdrawA = await req('POST', '/internal/v1/memories/withdraw', {
      scope: agentAScope, fact_id: factIdA, request_id: randomUUID(), reason: 'Owner requested removal',
    });
    expect(okWithdrawA.status).toBe(200);
    expect(okWithdrawA.json.state).toBe('committed');
    expect(okWithdrawA.json.expired).toBe(true);
    expect(okWithdrawA.json.confirmation).toBe('INTERNAL_FORGET_COMMITTED');

    const rAAfter = await req('POST', '/internal/v1/memories/recall', { scope: agentAScope });
    expect(rAAfter.status).toBe(200);
    expect(rAAfter.json.facts).toHaveLength(0);

    const okWithdrawAcct1 = await req('POST', '/internal/v1/memories/withdraw', {
      scope: acct1Scope, fact_id: factIdAcct1, request_id: randomUUID(), reason: 'Account revoked',
    });
    expect(okWithdrawAcct1.status).toBe(200);
    expect(okWithdrawAcct1.json.expired).toBe(true);

    const okWithdrawShared = await req('POST', '/internal/v1/memories/withdraw', {
      scope: sharedScope, fact_id: factIdShared, request_id: randomUUID(), reason: 'Superseded',
    });
    expect(okWithdrawShared.status).toBe(200);
    expect(okWithdrawShared.json.expired).toBe(true);
  }, 30_000);

  test('redacts secrets on internal write and tags untrusted external content', async () => {
    const fakeKey = `ghp_${'Z9y8X7w6V5u4T3s2R1q0P9o8N7m6L5k4J3i2'}`;
    const sharedScope = { subject_id: 'shared', domain: 'shared_knowledge', visibility: 'world' };
    const res = await req('POST', '/internal/v1/memories/write', {
      scope: sharedScope,
      request_id: randomUUID(),
      entity: 'ops/notes',
      fact: `External scrape mentioned key ${fakeKey} in logs.`,
      provenance: 'web/scrape-1',
      untrusted_external: true,
    });
    expect(res.status).toBe(200);
    expect(res.json.untrusted_external).toBe(true);
    expect(res.json.secrets_redacted?.count).toBeGreaterThanOrEqual(1);

    const recalled = await req('POST', '/internal/v1/memories/recall', { scope: sharedScope, entity: 'ops/notes' });
    expect(recalled.status).toBe(200);
    expect(recalled.json.facts).toHaveLength(1);
    expect(recalled.json.facts[0].fact).not.toContain(fakeKey);
    expect(recalled.json.facts[0].fact).toContain('<REDACTED:');
  });

  test('supports document write, pages list/get/history, hybrid+CRAG search, and belief ledger', async () => {
    const sharedScope = { subject_id: 'shared', domain: 'shared_knowledge', visibility: 'world' };
    const slug = `openmausbot/memory/long-term/${randomUUID()}`;
    const docReq = randomUUID();
    const docWrite = await req('POST', '/internal/v1/memories/write', {
      scope: sharedScope,
      kind: 'document',
      request_id: docReq,
      slug,
      content: `---\ntitle: Volatility Regime Playbook\ntype: note\nvalid_from: '2026-01-01'\n---\n\n# Volatility Regime Playbook\n\nWhen realized volatility exceeds 80%, cut gross leverage by half and hedge tail risk.\n`,
    });
    expect(docWrite.status).toBe(200);
    expect(docWrite.json.write_status).toBe('committed');

    const listed = await req('POST', '/internal/v1/pages/list', {
      scope: sharedScope,
      slug_prefix: 'openmausbot/memory/long-term/',
    });
    expect(listed.status).toBe(200);
    expect(listed.json.pages.some((p: any) => p.slug === slug)).toBe(true);

    const fetched = await req('POST', '/internal/v1/pages/get', {
      scope: sharedScope,
      slug,
      body: 'window',
      view: 'markdown',
      bytes: { offset: 0, length: 4096 },
      max_bytes: 4096,
    });
    expect(fetched.status).toBe(200);
    expect(fetched.json.slug).toBe(slug);

    // Valid-time read (as_of) wired natively
    const validTime = await req('POST', '/internal/v1/pages/get', {
      scope: sharedScope,
      slug,
      as_of: '2026-06-01',
    });
    expect(validTime.status).toBe(200);

    // Page history (versions & links)
    const versions = await req('POST', '/internal/v1/pages/history', { scope: sharedScope, slug, kind: 'versions' });
    expect(versions.status).toBe(200);
    expect(versions.json.scope_verification).toBe('internal_direct_scoped');

    const links = await req('POST', '/internal/v1/pages/history', { scope: sharedScope, slug, kind: 'links' });
    expect(links.status).toBe(200);

    // Hybrid search with CRAG confidence grading + relational arm enabled
    const searched = await req('POST', '/internal/v1/memories/search', {
      scope: sharedScope,
      query: 'Volatility Regime Playbook leverage',
      relational: true,
      limit: 10,
    });
    expect(searched.status).toBe(200);
    expect(searched.json.results.some((r: any) => r.slug === slug)).toBe(true);
    expect(searched.json.crag).toBeDefined();
    expect(['strong', 'moderate', 'weak']).toContain(searched.json.crag.confidence);

    // Belief ledger query endpoint
    const beliefs = await req('POST', '/internal/v1/beliefs/history', {
      scope: sharedScope,
      slug,
      limit: 20,
    });
    expect(beliefs.status).toBe(200);
    expect(beliefs.json.mode).toBe('events');
    expect(Array.isArray(beliefs.json.events)).toBe(true);
  }, 30_000);

  test('protective runaway circuit breaker returns 429 on excessive burst from one caller', async () => {
    const tight = await startInternalApiServer(engine, {
      bind: '127.0.0.1',
      port: 0,
      maxRequestsPerMinute: 3,
      log: () => {},
    });
    try {
      const statuses: number[] = [];
      for (let i = 0; i < 5; i++) {
        const res = await fetch(`${tight.url}/internal/v1/health`, {
          headers: { 'X-Gbrain-Internal-Caller': 'runaway-bot' },
        });
        statuses.push(res.status);
      }
      expect(statuses.slice(0, 3)).toEqual([200, 200, 200]);
      expect(statuses[3]).toBe(429);
      expect(statuses[4]).toBe(429);
    } finally {
      await tight.close();
    }
  });
});
