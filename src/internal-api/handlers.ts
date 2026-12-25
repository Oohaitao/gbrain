/**
 * Native Internal Direct API handlers (Phase 1).
 *
 * Dispatches directly into GBrain's in-process operations, hybrid search,
 * CRAG self-check, multi-hop relational graph, reranker, valid-time,
 * belief ledger, and durable persistence coordinator — with zero OAuth
 * token exchange, zero MCP JSON-RPC framing, and zero container exec hacks.
 */

import { randomUUID } from 'node:crypto';
import type { BrainEngine } from '../core/engine.ts';
import type { GBrainConfig } from '../core/config.ts';
import { operations, OperationError, opError, type Operation, type OperationContext } from '../core/operations.ts';
import { withEngineScope } from '../core/engine-scope.ts';
import { withRequestConfigSnapshot } from '../core/config-snapshot.ts';
import { readBeliefHistoryPage } from '../core/belief/history.ts';
import { parseKnownAsOf, readPageAtTime } from '../core/belief/page-at-time.ts';
import { isAvailable, getEmbeddingModel, getEmbeddingDimensions } from '../core/ai/gateway.ts';
import { embedQuery } from '../core/embedding.ts';
import { VERSION } from '../version.ts';
import {
  INTERNAL_API_VERSION,
  type InternalSecretMode,
  type InternalWriteStatus,
  type NormalizedScope,
} from './types.ts';
import {
  assertWriteBoundary,
  factVisibleInScope,
  isRestrictedPrivateSlug,
  pageVisibleInScope,
  screenInternalWriteSecrets,
  validateScope,
} from './scope.ts';

export interface InternalHandlerDeps {
  engine: BrainEngine;
  config: GBrainConfig;
  secretMode: InternalSecretMode;
  transport: { kind: 'loopback_tcp' | 'unix_socket'; bind: string };
  log: (line: string) => void;
}

const OP_MAP: ReadonlyMap<string, Operation> = new Map(operations.map(op => [op.name, op]));

const ALLOWED_INTERNAL_READ_OPS = new Set([
  'sources_list',
  'entity',
  'context_pack',
  'delta',
  'list_skills',
  'get_skill',
  'get_stats',
  'whoami',
]);

const CAPABILITIES = [
  'memories.write',
  'memories.write_check',
  'memories.withdraw',
  'memories.recall',
  'memories.search',
  'pages.list',
  'pages.get',
  'pages.get.valid_time',
  'pages.get.known_as_of',
  'pages.history',
  'beliefs.history',
  'feedback.rate',
  'ops.call',
  'recall.relational',
  'recall.crag',
  'recall.rerank',
  'withdraw.private',
  'withdraw.account',
  'withdraw.shared',
] as const;

const SILENT_LOGGER = {
  info: () => {},
  warn: () => {},
  error: () => {},
};

function requireOp(name: string): Operation {
  const op = OP_MAP.get(name);
  if (!op) throw opError('unavailable', `Internal operation "${name}" is not available.`, 'Check GBrain build version.');
  return op;
}

function buildInternalContext(
  deps: InternalHandlerDeps,
  scope: NormalizedScope,
  opts: { sessionId?: string; metaOut?: Record<string, unknown> } = {},
): OperationContext {
  return {
    engine: deps.engine,
    config: deps.config,
    logger: SILENT_LOGGER,
    dryRun: false,
    remote: false,
    admissionOrigin: 'interactive',
    sourceId: scope.sourceId,
    sessionId: opts.sessionId ?? scope.scopeTag,
    emitResponseMeta: opts.metaOut
      ? (key: string, value: unknown) => { opts.metaOut![key] = value; }
      : undefined,
  };
}

function asObj(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
  return value as Record<string, unknown>;
}

function nonEmptyString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : undefined;
}

function classifyWriteStatus(state: unknown): InternalWriteStatus {
  const s = typeof state === 'string' ? state : '';
  if (s === 'committed') return 'committed';
  if (s === 'queued' || s === 'running' || s === 'recovering' || s === 'deferred') return 'pending';
  if (s === 'failed' || s === 'conflict' || s === 'cancelled') return 'failed';
  return 'not_found';
}

function collectDegradedReasons(parts: Array<unknown>): string[] {
  const reasons = new Set<string>();
  const add = (v: unknown) => {
    if (!v) return;
    if (typeof v === 'string' && v.trim()) reasons.add(v.trim());
    else if (Array.isArray(v)) {
      for (const item of v) {
        if (typeof item === 'string' && item.trim()) reasons.add(item.trim());
        else if (item && typeof item === 'object') {
          const rec = item as Record<string, unknown>;
          const stage = typeof rec.stage === 'string' ? rec.stage : '';
          const reason = typeof rec.reason === 'string' ? rec.reason : '';
          if (stage && reason) reasons.add(`${stage}:${reason}`);
          else if (reason) reasons.add(reason);
          else if (stage) reasons.add(stage);
        }
      }
    } else if (typeof v === 'object') {
      const rec = v as Record<string, unknown>;
      if (typeof rec.reason === 'string' && rec.reason.trim()) reasons.add(rec.reason.trim());
    }
  };
  for (const part of parts) add(part);
  return [...reasons];
}

// ---------------------------------------------------------------------------
// 1. Health & Capabilities
// ---------------------------------------------------------------------------

export async function handleHealth(
  deps: InternalHandlerDeps,
  query: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const dbStart = Date.now();
  let dbOk = false;
  let dbError: string | undefined;
  try {
    await deps.engine.executeRaw('SELECT 1 AS ok');
    dbOk = true;
  } catch (err) {
    dbError = err instanceof Error ? err.message : String(err);
  }
  const dbLatencyMs = Date.now() - dbStart;

  let embedConfigured = false;
  let embedModel: string | undefined;
  let embedDims: number | undefined;
  try {
    embedConfigured = isAvailable('embedding');
    embedModel = getEmbeddingModel();
    embedDims = getEmbeddingDimensions();
  } catch {
    embedConfigured = false;
  }

  let embedReachable = embedConfigured;
  let embedDegraded = !embedConfigured;
  let embedReason: string | undefined = embedConfigured ? undefined : 'embedding_not_configured';

  const probeEmbedding = query.probe_embedding === '1' || query.probe_embedding === 'true' || query.probe_embedding === true;
  if (probeEmbedding && embedConfigured) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3_000);
      try {
        await embedQuery('health check', { abortSignal: controller.signal });
        embedReachable = true;
        embedDegraded = false;
        embedReason = undefined;
      } finally {
        clearTimeout(timer);
      }
    } catch (err) {
      embedReachable = false;
      embedDegraded = true;
      embedReason = err instanceof Error ? err.message.slice(0, 120) : 'embedding_unreachable';
    }
  }

  const degradedReasons: string[] = [];
  if (!dbOk) degradedReasons.push('database_unavailable');
  if (embedDegraded && embedReason) degradedReasons.push(embedReason);

  const statusLabel = !dbOk ? 'unavailable' : embedDegraded ? 'degraded' : 'ok';
  const httpStatus = dbOk ? 200 : 503;

  return {
    status: httpStatus,
    body: {
      ok: dbOk,
      api_version: INTERNAL_API_VERSION,
      status: statusLabel,
      version: VERSION,
      engine: deps.engine.kind,
      transport: deps.transport,
      database: { ok: dbOk, latency_ms: dbLatencyMs, ...(dbError ? { error: dbError } : {}) },
      embedding: {
        configured: embedConfigured,
        reachable: embedReachable,
        degraded: embedDegraded,
        ...(embedModel ? { model: embedModel } : {}),
        ...(embedDims ? { dimensions: embedDims } : {}),
        ...(embedReason ? { reason: embedReason } : {}),
      },
      degraded: degradedReasons.length > 0,
      degraded_reasons: degradedReasons,
      capabilities: [...CAPABILITIES],
      supported_tools: [
        'list_pages', 'get_page', 'put_page', 'get_write_request',
        'get_versions', 'get_links', 'recall', 'remember', 'forget',
        'sources_list', 'query', 'search', 'entity', 'context_pack', 'delta',
      ],
    },
  };
}

// ---------------------------------------------------------------------------
// 2. Memory Write (fact | document) with 5D scope + secret scanning
// ---------------------------------------------------------------------------

export async function handleMemoryWrite(
  deps: InternalHandlerDeps,
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  const writeKind = body.kind === 'document' ? 'document' : 'fact';
  const requestId = nonEmptyString(body.request_id) ?? randomUUID();
  const untrustedExternal = body.untrusted_external === true || body.content_origin === 'tool_output';
  const contentOrigin = untrustedExternal
    ? 'tool_output'
    : (body.content_origin === 'user_said' || body.content_origin === 'inferred' ? body.content_origin : 'inferred');

  if (writeKind === 'document') {
    const slug = nonEmptyString(body.slug);
    const content = typeof body.content === 'string' ? body.content : '';
    if (!slug || !content.trim()) {
      throw opError('invalid_params', 'Document write requires non-empty slug and content.', 'Pass slug and content strings.');
    }
    assertWriteBoundary(scope, { slug, visibility: typeof body.visibility === 'string' ? body.visibility : scope.visibility });
    const screened = screenInternalWriteSecrets('memories.write:document', { content }, deps.secretMode);
    const ctx = buildInternalContext(deps, scope);
    const putOp = requireOp('put_page');
    try {
      const result = asObj(await withEngineScope(deps.engine, () => putOp.handler(ctx, {
        slug,
        content: screened.fields.content,
        source_id: scope.sourceId,
        request_id: requestId,
        content_origin: contentOrigin,
        wait_ms: typeof body.wait_ms === 'number' ? body.wait_ms : 30_000,
        ...(typeof body.expected_revision === 'string' ? { expected_revision: body.expected_revision } : {}),
        ...(typeof body.reason === 'string' ? { reason: body.reason } : {}),
      })));
      const state = typeof result.state === 'string' ? result.state : 'committed';
      return {
        status: state === 'committed' ? 200 : 202,
        body: {
          ok: true,
          api_version: INTERNAL_API_VERSION,
          kind: 'document',
          write_status: classifyWriteStatus(state),
          ...result,
          source_id: result.source_id ?? scope.sourceId,
          request_id: result.request_id ?? requestId,
          client_request_id: result.client_request_id ?? requestId,
          untrusted_external: untrustedExternal,
          ...(screened.redacted ? { secrets_redacted: screened.redacted } : {}),
        },
      };
    } catch (err) {
      if (err instanceof OperationError && err.code === 'write_pending' && err.writeRequest) {
        return {
          status: 202,
          body: {
            ok: true,
            api_version: INTERNAL_API_VERSION,
            kind: 'document',
            write_status: 'pending',
            state: err.writeRequest.state ?? 'queued',
            slug,
            source_id: scope.sourceId,
            request_id: err.writeRequest.request_id ?? requestId,
            client_request_id: requestId,
            write_request: err.writeRequest,
            ...(screened.redacted ? { secrets_redacted: screened.redacted } : {}),
          },
        };
      }
      throw err;
    }
  }

  // kind === 'fact'
  const factText = typeof body.fact === 'string' ? body.fact : '';
  const provenance = nonEmptyString(body.provenance);
  const entity = nonEmptyString(body.entity) ?? scope.entity;
  const visibility = (body.visibility === 'private' || body.visibility === 'world') ? body.visibility : scope.visibility;
  if (!factText.trim()) {
    throw opError('invalid_params', 'Fact write requires a non-empty fact string.', 'Pass fact as a non-empty string.');
  }
  if (!provenance) {
    throw opError('provenance_required', 'Fact write requires non-empty provenance.', 'Pass provenance naming where this memory came from.');
  }
  assertWriteBoundary(scope, { entity: entity ?? null, visibility });
  const screened = screenInternalWriteSecrets('memories.write:fact', { fact: factText, provenance }, deps.secretMode);
  const ctx = buildInternalContext(deps, scope, { sessionId: nonEmptyString(body.session_id) ?? scope.scopeTag });
  const rememberOp = requireOp('remember');

  const rememberParams: Record<string, unknown> = {
    request_id: requestId,
    fact: screened.fields.fact,
    provenance: screened.fields.provenance,
    visibility,
    source_id: scope.sourceId,
    kind: nonEmptyString(body.fact_kind) ?? nonEmptyString(body.memory_kind) ?? 'belief',
    infer_entity: body.infer_entity === true,
    content_origin: contentOrigin,
    ...(entity ? { entity } : {}),
    ...(typeof body.valid_from === 'string' ? { valid_from: body.valid_from } : {}),
    ...(typeof body.ttl === 'string' ? { ttl: body.ttl } : {}),
    ...(body.replaces !== undefined && body.replaces !== null ? { replaces: String(body.replaces) } : {}),
  };

  try {
    const result = asObj(await withEngineScope(deps.engine, () => rememberOp.handler(ctx, rememberParams)));
    const state = typeof result.state === 'string' ? result.state : 'committed';
    const idStr = result.id !== undefined && result.id !== null ? String(result.id) : undefined;
    return {
      status: state === 'committed' ? 200 : 202,
      body: {
        ok: true,
        api_version: INTERNAL_API_VERSION,
        kind: 'fact',
        write_status: classifyWriteStatus(state),
        ...result,
        ...(idStr ? { id: idStr, fact_id: idStr } : {}),
        source_id: result.source_id ?? scope.sourceId,
        visibility,
        request_id: result.request_id ?? requestId,
        scope_domain: scope.domain,
        untrusted_external: untrustedExternal,
        ...(screened.redacted ? { secrets_redacted: screened.redacted } : {}),
      },
    };
  } catch (err) {
    if (err instanceof OperationError && err.code === 'write_pending' && err.writeRequest) {
      return {
        status: 202,
        body: {
          ok: true,
          api_version: INTERNAL_API_VERSION,
          kind: 'fact',
          write_status: 'pending',
          state: err.writeRequest.state ?? 'queued',
          source_id: scope.sourceId,
          request_id: err.writeRequest.request_id ?? requestId,
          client_request_id: requestId,
          write_request: err.writeRequest,
          ...(screened.redacted ? { secrets_redacted: screened.redacted } : {}),
        },
      };
    }
    throw err;
  }
}

// ---------------------------------------------------------------------------
// 3. Idempotent Write Status Check
// ---------------------------------------------------------------------------

export async function handleWriteCheck(
  deps: InternalHandlerDeps,
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  const requestId = nonEmptyString(body.request_id);
  if (!requestId) {
    throw opError('invalid_params', 'request_id is required.', 'Pass the request_id UUID from the original write.');
  }

  const ctx = buildInternalContext(deps, scope);
  const receiptOp = requireOp('get_write_request');
  let raw: Record<string, unknown>;
  try {
    raw = asObj(await withEngineScope(deps.engine, () => receiptOp.handler(ctx, {
      request_id: requestId,
      ...(body.applied === true ? { applied: true } : {}),
    })));
  } catch (err) {
    if (err instanceof OperationError && (err.code === 'not_found' || err.canonicalCode === 'not_found')) {
      return {
        status: 200,
        body: {
          ok: true,
          api_version: INTERNAL_API_VERSION,
          found: false,
          write_status: 'not_found',
          request_id: requestId,
          source_id: scope.sourceId,
        },
      };
    }
    throw err;
  }

  // Enforce scope isolation on the returned receipt so one subject/account
  // cannot read another's receipt by guessing a UUID.
  const receiptSource = typeof raw.source_id === 'string' ? raw.source_id : undefined;
  const receiptSlug = typeof raw.slug === 'string' ? raw.slug : undefined;
  const outcome = asObj(raw.outcome);
  const outcomeEntity = typeof outcome.entity_slug === 'string' ? outcome.entity_slug : receiptSlug;
  const intentRows = await deps.engine.executeRaw<{ intent: Record<string, unknown> | string | null }>(
    'SELECT intent FROM persistence_requests WHERE request_id = $1::uuid AND source_id = $2 LIMIT 1',
    [requestId, scope.sourceId],
  ).catch(() => []);
  const rawIntent = intentRows[0]?.intent;
  const intentObj = typeof rawIntent === 'string' ? asObj(JSON.parse(rawIntent)) : asObj(rawIntent);
  const intentSession = typeof intentObj.session_id === 'string' ? intentObj.session_id : null;
  const outcomeVis = typeof intentObj.visibility === 'string'
    ? intentObj.visibility
    : typeof outcome.visibility === 'string'
      ? outcome.visibility
      : (isRestrictedPrivateSlug(outcomeEntity) ? 'private' : 'world');

  const sourceMismatch = receiptSource !== undefined && receiptSource !== scope.sourceId;
  const visible = !sourceMismatch && (
    raw.operation === 'put_page'
      ? pageVisibleInScope(scope, { source_id: receiptSource, slug: receiptSlug, visibility: outcomeVis })
      : factVisibleInScope(scope, {
          source_id: receiptSource,
          entity_slug: outcomeEntity ?? null,
          source_markdown_slug: receiptSlug ?? null,
          visibility: outcomeVis,
          source_session: intentSession,
        })
  );

  if (!visible) {
    return {
      status: 200,
      body: {
        ok: true,
        api_version: INTERNAL_API_VERSION,
        found: false,
        write_status: 'not_found',
        request_id: requestId,
        source_id: scope.sourceId,
      },
    };
  }

  return {
    status: 200,
    body: {
      ok: true,
      api_version: INTERNAL_API_VERSION,
      found: true,
      write_status: classifyWriteStatus(raw.state),
      ...raw,
      source_id: receiptSource ?? scope.sourceId,
    },
  };
}

// ---------------------------------------------------------------------------
// 4. Unified Withdrawal (private + account + shared — NO docker exec)
// ---------------------------------------------------------------------------

interface FactOwnershipRow {
  id: number | string;
  source_id: string;
  entity_slug: string | null;
  source_markdown_slug: string | null;
  visibility: string;
  source: string | null;
  source_session: string | null;
  expired_at: string | Date | null;
}

export async function handleMemoryWithdraw(
  deps: InternalHandlerDeps,
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  const rawId = body.fact_id !== undefined && body.fact_id !== null
    ? String(body.fact_id).trim()
    : (body.id !== undefined && body.id !== null ? String(body.id).trim() : '');
  const numericId = Number(rawId);
  if (!rawId || !Number.isSafeInteger(numericId) || numericId <= 0) {
    throw opError('invalid_params', `Invalid fact_id "${rawId}".`, 'Pass the positive integer fact_id to withdraw.');
  }
  const requestId = nonEmptyString(body.request_id) ?? randomUUID();
  const reason = nonEmptyString(body.reason) ?? 'withdrawn';

  const rows = await deps.engine.executeRaw<FactOwnershipRow>(
    `SELECT id, source_id, entity_slug, source_markdown_slug, visibility, source, source_session, expired_at
       FROM facts WHERE id = $1 AND source_id = $2 LIMIT 1`,
    [numericId, scope.sourceId],
  );
  if (rows.length === 0) {
    throw opError('not_found', `No fact with id "${rawId}" in source "${scope.sourceId}".`, 'Verify fact_id and source_id before retrying.');
  }
  const target = rows[0]!;
  if (!factVisibleInScope(scope, target, { strictDomainOnly: true })) {
    throw opError(
      'scope_denied',
      `Fact #${rawId} is outside caller scope (${scope.domain}/${scope.subjectId}).`,
      'Withdraw only facts owned by the declared subject, domain, and visibility.',
    );
  }

  const ctx = buildInternalContext(deps, scope);
  const forgetOp = requireOp('forget');
  const result = asObj(await withEngineScope(deps.engine, () => forgetOp.handler(ctx, {
    fact_id: rawId,
    request_id: requestId,
    reason,
    semantic_review: body.semantic_review === true,
  })));

  const expired = result.expired === true || target.expired_at !== null;
  const state = typeof result.state === 'string' ? result.state : 'committed';
  return {
    status: 200,
    body: {
      ok: true,
      api_version: INTERNAL_API_VERSION,
      ...result,
      id: rawId,
      fact_id: rawId,
      source_id: scope.sourceId,
      visibility: target.visibility,
      domain: scope.domain,
      state,
      expired,
      already_absent: false,
      request_id: result.request_id ?? requestId,
      reason,
      confirmation: 'INTERNAL_FORGET_COMMITTED',
    },
  };
}

// ---------------------------------------------------------------------------
// 5. Recall (facts + hybrid search + relational + CRAG + rerank + 5D filter)
// ---------------------------------------------------------------------------

export async function handleMemoryRecall(
  deps: InternalHandlerDeps,
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  const entityParam = nonEmptyString(body.entity) ?? scope.entity;
  const queryText = nonEmptyString(body.query);
  const questionText = nonEmptyString(body.question);
  const since = nonEmptyString(body.since);
  const until = nonEmptyString(body.until);

  // Enforce entity boundary up front so a caller cannot even target a foreign entity.
  if (entityParam) {
    if (scope.domain === 'shared_knowledge' && isRestrictedPrivateSlug(entityParam)) {
      throw opError('scope_denied', `Entity "${entityParam}" is private and cannot be queried in shared_knowledge.`, 'Use the owning private scope.');
    }
    if (scope.domain === 'agent_private' && !factVisibleInScope(scope, { source_id: scope.sourceId, visibility: 'private', entity_slug: entityParam })) {
      throw opError('scope_denied', `Entity "${entityParam}" is outside agent_private subject "${scope.subjectId}".`, 'Query only entities belonging to this subject.');
    }
    if (scope.domain === 'account_private' && !factVisibleInScope(scope, { source_id: scope.sourceId, visibility: 'private', entity_slug: entityParam })) {
      throw opError('scope_denied', `Entity "${entityParam}" is outside account_private account "${scope.accountId}".`, 'Query only entities belonging to this account.');
    }
  }

  const recallMeta: Record<string, unknown> = {};
  const ctx = buildInternalContext(deps, scope, { metaOut: recallMeta });
  const recallOp = requireOp('recall');

  const recallParams: Record<string, unknown> = {
    source_id: scope.sourceId,
    ...(entityParam ? { entity: entityParam } : {}),
    ...(questionText ? { question: questionText } : {}),
    ...(queryText ? { query: queryText } : {}),
    ...(since ? { since } : {}),
    ...(typeof body.limit === 'number' ? { limit: body.limit } : {}),
    ...(typeof body.budget_tokens === 'number' ? { budget_tokens: body.budget_tokens } : {}),
    ...(typeof body.budget_policy === 'string' ? { budget_policy: body.budget_policy } : {}),
    ...(typeof body.return_unit === 'string' ? { return_unit: body.return_unit } : {}),
    ...(typeof body.return_window === 'number' ? { return_window: body.return_window } : {}),
    ...(typeof body.grep === 'string' ? { grep: body.grep } : {}),
    ...(typeof body.max_chars === 'number' ? { max_chars: body.max_chars } : {}),
    ...(body.include_expired === true ? { include_expired: true } : {}),
    ...(body.include_pending === true ? { include_pending: true } : {}),
    ...(body.include_undated === true ? { include_undated: true } : {}),
    include_meta: body.include_meta !== false,
  };

  const recallOut = asObj(await withEngineScope(deps.engine, () =>
    withRequestConfigSnapshot(deps.engine, () => recallOp.handler(ctx, recallParams)),
  ));

  const rawFacts = Array.isArray(recallOut.facts) ? recallOut.facts as Record<string, unknown>[] : [];
  // Fetch source_session tags in one batched read for strict 5D tag verification.
  const factIds = rawFacts
    .map(f => Number(f.id ?? f.fact_id))
    .filter(n => Number.isSafeInteger(n) && n > 0);
  const sessionById = new Map<number, string | null>();
  if (factIds.length > 0) {
    const tagRows = await deps.engine.executeRaw<{ id: number | string; source_session: string | null }>(
      'SELECT id, source_session FROM facts WHERE source_id = $1 AND id = ANY($2::bigint[])',
      [scope.sourceId, factIds],
    ).catch(() => []);
    for (const row of tagRows) sessionById.set(Number(row.id), row.source_session);
  }

  const filteredFacts = rawFacts.filter(f => {
    const idNum = Number(f.id ?? f.fact_id);
    return factVisibleInScope(scope, {
      source_id: typeof f.source_id === 'string' ? f.source_id : scope.sourceId,
      visibility: typeof f.visibility === 'string' ? f.visibility : 'world',
      entity_slug: typeof f.entity_slug === 'string' ? f.entity_slug : null,
      source: typeof f.provenance === 'string' ? f.provenance : (typeof f.source === 'string' ? f.source : null),
      source_session: sessionById.get(idNum) ?? (typeof f.source_session === 'string' ? f.source_session : null),
    });
  });

  let filteredResults = (Array.isArray(recallOut.results) ? recallOut.results as Record<string, unknown>[] : []).filter(r =>
    pageVisibleInScope(scope, {
      source_id: typeof r.source_id === 'string' ? r.source_id : scope.sourceId,
      slug: typeof r.slug === 'string' ? r.slug : null,
      visibility: typeof r.visibility === 'string' ? r.visibility : undefined,
    }),
  );

  // Optional enriched hybrid/relational/CRAG/temporal search leg when requested
  // (activates GBrain's dormant multi-hop relational, temporal bounds, CRAG self-check & rerank).
  let cragMeta: unknown;
  let relationalMeta: unknown;
  let queryRetrievalMeta: Record<string, unknown> | undefined;
  const runEnrichedQuery = Boolean(queryText) && (
    body.crag === true || body.relational === true || body.rerank === true || Boolean(until) || Array.isArray(body.types)
  );
  if (runEnrichedQuery && queryText) {
    const qMeta: Record<string, unknown> = {};
    const qCtx = buildInternalContext(deps, scope, { metaOut: qMeta });
    const queryOp = requireOp('query');
    const qRows = await withEngineScope(deps.engine, () =>
      withRequestConfigSnapshot(deps.engine, () => queryOp.handler(qCtx, {
        query: queryText,
        source_id: scope.sourceId,
        limit: typeof body.limit === 'number' ? body.limit : 20,
        ...(since ? { since } : {}),
        ...(until ? { until } : {}),
        ...(typeof body.return_unit === 'string' ? { return_unit: body.return_unit } : {}),
        ...(typeof body.return_window === 'number' ? { return_window: body.return_window } : {}),
        ...(typeof body.budget_tokens === 'number' ? { token_budget: body.budget_tokens } : {}),
        ...(Array.isArray(body.types) ? { types: body.types } : {}),
        ...(typeof body.detail === 'string' ? { detail: body.detail } : {}),
        relational: body.relational !== false,
        include_meta: true,
        fields: 'full',
      })),
    );
    queryRetrievalMeta = asObj(qMeta.retrieval);
    cragMeta = queryRetrievalMeta.crag;
    relationalMeta = queryRetrievalMeta.relational;
    if (Array.isArray(qRows) && qRows.length > 0 && (Boolean(until) || Array.isArray(body.types) || filteredResults.length === 0)) {
      filteredResults = (qRows as Record<string, unknown>[])
        .filter(r => pageVisibleInScope(scope, {
          source_id: typeof r.source_id === 'string' ? r.source_id : scope.sourceId,
          slug: typeof r.slug === 'string' ? r.slug : null,
          visibility: typeof r.visibility === 'string' ? r.visibility : undefined,
        }))
        .map(r => ({
          slug: r.slug,
          title: r.title ?? null,
          chunk: r.chunk_text ?? r.chunk ?? null,
          evidence: r.evidence ?? 'weak_semantic',
          create_safety: r.create_safety ?? 'exists',
          provenance: r.slug,
          source_id: r.source_id ?? scope.sourceId,
          ...(r.delivered !== undefined ? { delivered: r.delivered } : {}),
          ...(r.relational !== undefined ? { relational: r.relational } : {}),
          ...(typeof r.rerank_score === 'number' ? { rerank_score: r.rerank_score } : {}),
          ...(typeof r.score === 'number' ? { score: r.score } : {}),
        }));
    }
  }

  const degradedReasons = collectDegradedReasons([
    recallOut.facts_degraded,
    recallOut.search_degraded,
    queryRetrievalMeta?.degraded,
  ]);

  return {
    status: 200,
    body: {
      ok: true,
      api_version: INTERNAL_API_VERSION,
      ...recallOut,
      source_id: scope.sourceId,
      facts: filteredFacts,
      total: filteredFacts.length,
      ...(queryText ? { results: filteredResults } : {}),
      ...(cragMeta !== undefined ? { crag: cragMeta } : {}),
      ...(relationalMeta !== undefined ? { relational: relationalMeta } : {}),
      degraded: degradedReasons.length > 0,
      degraded_reasons: degradedReasons,
      ...(Object.keys(recallMeta).length > 0 || queryRetrievalMeta ? { meta: { ...recallMeta, ...(queryRetrievalMeta ? { retrieval: queryRetrievalMeta } : {}) } } : {}),
    },
  };
}

// ---------------------------------------------------------------------------
// 6. Advanced Hybrid Search (query op: vector + CJK FTS + relational + CRAG + rerank)
// ---------------------------------------------------------------------------

export async function handleMemorySearch(
  deps: InternalHandlerDeps,
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  const queryText = nonEmptyString(body.query);
  if (!queryText) {
    throw opError('invalid_params', 'query must be a non-empty string.', 'Pass query text to search.');
  }
  const metaOut: Record<string, unknown> = {};
  const ctx = buildInternalContext(deps, scope, { metaOut });
  const queryOp = requireOp('query');
  const rawRows = await withEngineScope(deps.engine, () =>
    withRequestConfigSnapshot(deps.engine, () => queryOp.handler(ctx, {
      query: queryText,
      source_id: scope.sourceId,
      ...(typeof body.limit === 'number' ? { limit: body.limit } : {}),
      ...(typeof body.offset === 'number' ? { offset: body.offset } : {}),
      ...(typeof body.since === 'string' ? { since: body.since } : {}),
      ...(typeof body.until === 'string' ? { until: body.until } : {}),
      ...(Array.isArray(body.types) ? { types: body.types } : {}),
      ...(body.where && typeof body.where === 'object' ? { where: body.where } : {}),
      ...(typeof body.detail === 'string' ? { detail: body.detail } : {}),
      ...(typeof body.return_unit === 'string' ? { return_unit: body.return_unit } : {}),
      ...(typeof body.return_window === 'number' ? { return_window: body.return_window } : {}),
      ...(typeof body.token_budget === 'number' ? { token_budget: body.token_budget } : {}),
      ...(typeof body.snippet_chars === 'number' ? { snippet_chars: body.snippet_chars } : {}),
      ...(typeof body.recency === 'string' ? { recency: body.recency } : {}),
      ...(typeof body.salience === 'string' ? { salience: body.salience } : {}),
      ...(typeof body.autocut === 'boolean' ? { autocut: body.autocut } : {}),
      relational: body.relational !== false,
      explain: body.explain === true,
      include_meta: true,
      fields: 'full',
    })),
  );

  const retrievalMeta = asObj(metaOut.retrieval);
  const rows = (Array.isArray(rawRows) ? rawRows as Record<string, unknown>[] : []).filter(r =>
    pageVisibleInScope(scope, {
      source_id: typeof r.source_id === 'string' ? r.source_id : scope.sourceId,
      slug: typeof r.slug === 'string' ? r.slug : null,
      visibility: typeof r.visibility === 'string' ? r.visibility : undefined,
    }),
  );
  const degradedReasons = collectDegradedReasons([retrievalMeta.degraded]);

  return {
    status: 200,
    body: {
      ok: true,
      api_version: INTERNAL_API_VERSION,
      source_id: scope.sourceId,
      results: rows,
      total: rows.length,
      ...(retrievalMeta.crag !== undefined ? { crag: retrievalMeta.crag } : {}),
      ...(retrievalMeta.relational !== undefined ? { relational: retrievalMeta.relational } : {}),
      degraded: degradedReasons.length > 0,
      degraded_reasons: degradedReasons,
      meta: retrievalMeta,
    },
  };
}

// ---------------------------------------------------------------------------
// 7. Pages: list / get (window, valid-time as_of, recorded-time known_as_of) / history
// ---------------------------------------------------------------------------

function assertSlugReadable(scope: NormalizedScope, slug: string): void {
  if (!pageVisibleInScope(scope, { source_id: scope.sourceId, slug, visibility: isRestrictedPrivateSlug(slug) ? 'private' : 'world' })) {
    throw opError('scope_denied', `Page "${slug}" is outside caller scope (${scope.domain}/${scope.subjectId}).`, 'Access only pages permitted by your declared scope.');
  }
}

export async function handlePagesList(
  deps: InternalHandlerDeps,
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  const ctx = buildInternalContext(deps, scope);
  const listOp = requireOp('list_pages');
  const raw = await withEngineScope(deps.engine, () => listOp.handler(ctx, {
    source_id: scope.sourceId,
    ...(typeof body.slug_prefix === 'string' ? { slug_prefix: body.slug_prefix } : {}),
    ...(typeof body.type === 'string' ? { type: body.type } : {}),
    ...(typeof body.sort === 'string' ? { sort: body.sort } : {}),
    ...(typeof body.limit === 'number' ? { limit: body.limit } : {}),
    ...(typeof body.offset === 'number' ? { offset: body.offset } : {}),
  }));
  const list = Array.isArray(raw) ? raw : ((asObj(raw).pages ?? asObj(raw).items ?? []) as unknown[]);
  const pages = (list as Record<string, unknown>[]).filter(row =>
    pageVisibleInScope(scope, {
      source_id: typeof row.source_id === 'string' ? row.source_id : scope.sourceId,
      slug: typeof row.slug === 'string' ? row.slug : null,
      visibility: typeof row.visibility === 'string' ? row.visibility : undefined,
      frontmatter: row.frontmatter && typeof row.frontmatter === 'object' ? row.frontmatter as Record<string, unknown> : null,
    }),
  );
  return {
    status: 200,
    body: { ok: true, api_version: INTERNAL_API_VERSION, source_id: scope.sourceId, pages, total: pages.length },
  };
}

export async function handlePagesGet(
  deps: InternalHandlerDeps,
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  const slug = nonEmptyString(body.slug);
  if (!slug) throw opError('invalid_params', 'slug is required.', 'Pass page slug.');
  assertSlugReadable(scope, slug);

  const ctx = buildInternalContext(deps, scope);
  const getOp = requireOp('get_page');
  const params: Record<string, unknown> = {
    slug,
    source_id: scope.sourceId,
    ...(typeof body.body === 'string' ? { body: body.body } : {}),
    ...(typeof body.view === 'string' ? { view: body.view } : {}),
    ...(typeof body.cursor === 'string' ? { cursor: body.cursor } : {}),
    ...(body.bytes && typeof body.bytes === 'object' ? { bytes: body.bytes } : {}),
    ...(typeof body.max_bytes === 'number' ? { max_bytes: body.max_bytes } : {}),
    ...(typeof body.as_of === 'string' ? { as_of: body.as_of } : {}),
    ...(typeof body.known_as_of === 'string' ? { known_as_of: body.known_as_of } : {}),
    ...(body.include_content === true ? { include_content: true } : {}),
    ...(body.include_deleted === true ? { include_deleted: true } : {}),
  };

  const result = asObj(await withEngineScope(deps.engine, () => getOp.handler(ctx, params)));
  const pageObj = asObj(result.page ?? result);
  if (!pageVisibleInScope(scope, {
    source_id: typeof pageObj.source_id === 'string' ? pageObj.source_id : scope.sourceId,
    slug: typeof pageObj.slug === 'string' ? pageObj.slug : slug,
    visibility: typeof pageObj.visibility === 'string' ? pageObj.visibility : undefined,
    frontmatter: pageObj.frontmatter && typeof pageObj.frontmatter === 'object' ? pageObj.frontmatter as Record<string, unknown> : null,
  })) {
    throw opError('scope_denied', `Page "${slug}" is private and not visible under scope "${scope.domain}".`, 'Use the appropriate private scope.');
  }

  return {
    status: 200,
    body: { ok: true, api_version: INTERNAL_API_VERSION, ...result, source_id: pageObj.source_id ?? scope.sourceId },
  };
}

export async function handlePagesHistory(
  deps: InternalHandlerDeps,
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  const slug = nonEmptyString(body.slug);
  const kind = body.kind === 'links' ? 'links' : body.kind === 'versions' ? 'versions' : null;
  if (!slug || !kind) {
    throw opError('invalid_params', 'slug and kind ("versions" | "links") are required.', 'Pass slug and kind.');
  }
  assertSlugReadable(scope, slug);

  const ctx = buildInternalContext(deps, scope);
  const op = requireOp(kind === 'versions' ? 'get_versions' : 'get_links');
  const hasKnownAsOf = typeof body.known_as_of === 'string' && body.known_as_of.trim().length > 0;
  const params: Record<string, unknown> = {
    slug,
    // get_versions accepts source_id only with known_as_of (otherwise reads ctx.sourceId).
    ...(kind === 'links' || hasKnownAsOf ? { source_id: scope.sourceId } : {}),
    ...(typeof body.limit === 'number' ? { limit: body.limit } : {}),
    ...(hasKnownAsOf ? { known_as_of: body.known_as_of } : {}),
    ...(hasKnownAsOf && body.diff === true ? { diff: true } : {}),
    ...(body.include_body === true ? { include_body: true } : {}),
    ...(typeof body.as_of === 'string' ? { as_of: body.as_of } : {}),
    ...(body.include_ended === true ? { include_ended: true } : {}),
  };

  const result = await withEngineScope(deps.engine, () => op.handler(ctx, params));
  return {
    status: 200,
    body: {
      ok: true,
      api_version: INTERNAL_API_VERSION,
      source_id: scope.sourceId,
      slug,
      kind,
      scope_verification: 'internal_direct_scoped',
      result,
    },
  };
}

// ---------------------------------------------------------------------------
// 8. Belief Ledger History & Page-at-Time
// ---------------------------------------------------------------------------

export async function handleBeliefsHistory(
  deps: InternalHandlerDeps,
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  const slug = nonEmptyString(body.slug);
  if (slug) assertSlugReadable(scope, slug);

  const knownAsOf = nonEmptyString(body.known_as_of);
  if (knownAsOf && slug) {
    const at = parseKnownAsOf(knownAsOf);
    const pageAtTime = await readPageAtTime(deps.engine, {
      sourceId: scope.sourceId,
      slug,
      at,
      history: body.include_history === true,
      withBodies: body.include_body === true,
    });
    const filterInterval = (interval: (typeof pageAtTime.intervals)[number]) =>
      pageVisibleInScope(scope, {
        source_id: scope.sourceId,
        slug: interval.slug,
        visibility: interval.event.visibility,
        frontmatter: interval.page?.frontmatter ?? null,
      });
    const intervals = pageAtTime.intervals.filter(filterInterval);
    const current = pageAtTime.current && filterInterval(pageAtTime.current) ? pageAtTime.current : null;
    return {
      status: 200,
      body: {
        ok: true,
        api_version: INTERNAL_API_VERSION,
        mode: 'page_at_time',
        ...pageAtTime,
        current,
        intervals,
      },
    };
  }

  const page = await readBeliefHistoryPage(deps.engine, {
    sourceId: scope.sourceId,
    slug,
    subjectKey: nonEmptyString(body.subject_key),
    remote: scope.visibility === 'world',
    afterId: typeof body.after_id === 'number' ? body.after_id : undefined,
    beforeId: typeof body.before_id === 'number' ? body.before_id : undefined,
    limit: typeof body.limit === 'number' ? Math.min(Math.max(1, Math.floor(body.limit)), 500) : 100,
    recordedAfter: nonEmptyString(body.recorded_after),
    recordedUntil: nonEmptyString(body.recorded_until),
    descending: body.descending === true,
  });

  const events = page.rows.filter(e =>
    pageVisibleInScope(scope, { source_id: scope.sourceId, slug: e.slug, visibility: e.visibility }),
  );
  return {
    status: 200,
    body: {
      ok: true,
      api_version: INTERNAL_API_VERSION,
      mode: 'events',
      source_id: scope.sourceId,
      events,
      scanned: page.scanned,
      last_scanned_id: page.lastScannedId,
    },
  };
}

// ---------------------------------------------------------------------------
// 9. Retrieval Feedback
// ---------------------------------------------------------------------------

export async function handleFeedback(
  deps: InternalHandlerDeps,
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  const ctx = buildInternalContext(deps, scope);
  const rateOp = requireOp('rate_answer');
  const result = asObj(await withEngineScope(deps.engine, () => rateOp.handler(ctx, {
    answer_id: body.answer_id,
    ...(typeof body.rating === 'number' ? { rating: body.rating } : {}),
    ...(Array.isArray(body.pages) ? { pages: body.pages } : {}),
  })));
  return {
    status: 200,
    body: { ok: true, api_version: INTERNAL_API_VERSION, ...result },
  };
}

// ---------------------------------------------------------------------------
// 10. Allowlisted Read-Only Internal Ops Bridge
// ---------------------------------------------------------------------------

export async function handleOpsCall(
  deps: InternalHandlerDeps,
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  const opName = nonEmptyString(body.operation);
  if (!opName || !ALLOWED_INTERNAL_READ_OPS.has(opName)) {
    throw opError(
      'invalid_params',
      `Operation "${opName ?? ''}" is not allowed on /internal/v1/ops/call.`,
      `Allowed read operations: ${[...ALLOWED_INTERNAL_READ_OPS].join(', ')}. Use dedicated /internal/v1/memories/* endpoints for writes and withdrawals.`,
    );
  }
  const op = requireOp(opName);
  const args = asObj(body.arguments);
  const ctx = buildInternalContext(deps, scope);
  const result = await withEngineScope(deps.engine, () =>
    withRequestConfigSnapshot(deps.engine, () => op.handler(ctx, {
      ...args,
      ...(opName !== 'whoami' && opName !== 'sources_list' && args.source_id === undefined ? { source_id: scope.sourceId } : {}),
    })),
  );
  return {
    status: 200,
    body: { ok: true, api_version: INTERNAL_API_VERSION, operation: opName, source_id: scope.sourceId, result },
  };
}
