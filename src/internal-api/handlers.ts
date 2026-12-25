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
  HISTORICAL_VERIFICATION_NOTICE,
  INTERNAL_API_VERSION,
  type InternalSecretMode,
  type InternalTransportKind,
  type InternalWriteStatus,
  type NormalizedScope,
} from './types.ts';
import { ensureInternalCognitiveSchema } from './schema.ts';
import {
  asStringArray,
  assertThreeElementAdmission,
  classifyAuthorityTier,
  reconcileFactCandidate,
  recordTemporalEdges,
  upsertInternalMemoryMeta,
} from './reconcile.ts';
import {
  cascadeWithdrawDerived,
  loadScopedFactsBiTemporal,
  loadScopedTemporalEdges,
  parseOptionalIso,
} from './bitemporal.ts';
import { parseTemporalIntent } from './temporal-zh.ts';
import { handleMemoryExpand, handleMemoryIndex } from './disclosure.ts';
import { markAffectedMentalModelsStale } from './mental-models.ts';
import { loadUtilityMapForFacts } from './utility.ts';
import type { DialecticSynthesizerFn } from './types.ts';
import {
  agentPrivateRefMatchesSubject,
  assertWriteBoundary,
  ensurePrivateDocumentFrontmatter,
  factVisibleInScope,
  isAccountPrivateSlug,
  isAgentPrivateSlug,
  isRestrictedPrivateSlug,
  pageVisibleInScope,
  scopeTagEquals,
  screenInternalWriteSecrets,
  validateScope,
} from './scope.ts';

export interface InternalHandlerDeps {
  engine: BrainEngine;
  config: GBrainConfig;
  secretMode: InternalSecretMode;
  transport: { kind: InternalTransportKind; bind: string };
  skillsDir?: string;
  dialecticSynthesizer?: DialecticSynthesizerFn;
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
  'memories.reconcile',
  'memories.bitemporal',
  'memories.cascade_withdraw',
  'memories.disclosure',
  'memories.index',
  'memories.expand',
  'skills.same_window',
  'mental_models',
  'temporal.zh',
  'consolidation.five_scale',
  'consolidation.triage',
  'memories.utility',
  'peers.profile',
  'memories.dialectic',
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
// Batched DB-level visibility loaders (fail-closed, never assume world)
// ---------------------------------------------------------------------------

interface DbPageMeta {
  slug: string;
  frontmatter: Record<string, unknown> | null;
  pageReaders: string[] | null;
  createdAt: Date | null;
  ingestedAt: Date | null;
  withdrawn: boolean;
  withdrawnAt: Date | null;
}

interface DbFactMeta {
  id: number;
  source_id: string;
  visibility: string;
  entity_slug: string | null;
  source_markdown_slug: string | null;
  source: string | null;
  source_session: string | null;
}

function parseJsonObject(raw: unknown): Record<string, unknown> | null {
  if (!raw) return null;
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed as Record<string, unknown> : null;
    } catch {
      return null;
    }
  }
  if (typeof raw === 'object' && !Array.isArray(raw)) return raw as Record<string, unknown>;
  return null;
}

async function loadPageVisibilityMap(
  engine: BrainEngine,
  sourceId: string,
  slugs: Iterable<string | null | undefined>,
): Promise<Map<string, DbPageMeta>> {
  await ensureInternalCognitiveSchema(engine);
  const unique = [...new Set([...slugs].filter((s): s is string => typeof s === 'string' && s.trim().length > 0).map(s => s.trim()))];
  const map = new Map<string, DbPageMeta>();
  if (unique.length === 0) return map;
  const rows = await engine.executeRaw<{
    slug: string; frontmatter: unknown; page_readers: unknown; created_at: unknown; ingested_at: unknown; withdrawn_at: unknown;
  }>(
    `SELECT p.slug, p.frontmatter, p.page_readers, p.created_at, p.ingested_at, wp.withdrawn_at
       FROM pages p
       LEFT JOIN internal_withdrawn_pages wp ON wp.source_id = p.source_id AND wp.slug = p.slug
      WHERE p.source_id = $1 AND p.slug = ANY($2::text[]) AND p.deleted_at IS NULL`,
    [sourceId, unique],
  );
  for (const row of rows) {
    const cMs = row.created_at ? Date.parse(String(row.created_at)) : NaN;
    const iMs = row.ingested_at ? Date.parse(String(row.ingested_at)) : NaN;
    const wMs = row.withdrawn_at ? Date.parse(String(row.withdrawn_at)) : NaN;
    map.set(row.slug, {
      slug: row.slug,
      frontmatter: parseJsonObject(row.frontmatter),
      pageReaders: Array.isArray(row.page_readers) ? row.page_readers.filter((v): v is string => typeof v === 'string') : null,
      createdAt: Number.isFinite(cMs) ? new Date(cMs) : null,
      ingestedAt: Number.isFinite(iMs) ? new Date(iMs) : null,
      withdrawn: row.withdrawn_at !== null && row.withdrawn_at !== undefined,
      withdrawnAt: Number.isFinite(wMs) ? new Date(wMs) : null,
    });
  }
  return map;
}

async function loadFactVisibilityMap(
  engine: BrainEngine,
  sourceId: string,
  ids: Iterable<number>,
): Promise<Map<number, DbFactMeta>> {
  const unique = [...new Set([...ids].filter(n => Number.isSafeInteger(n) && n > 0))];
  const map = new Map<number, DbFactMeta>();
  if (unique.length === 0) return map;
  const rows = await engine.executeRaw<DbFactMeta & { id: number | string }>(
    `SELECT id, source_id, visibility, entity_slug, source_markdown_slug, source, source_session
       FROM facts
      WHERE source_id = $1 AND id = ANY($2::bigint[])`,
    [sourceId, unique],
  );
  for (const row of rows) {
    const idNum = Number(row.id);
    map.set(idNum, { ...row, id: idNum });
  }
  return map;
}

function pageRowVisibleInScope(
  scope: NormalizedScope,
  slug: string | null | undefined,
  rowSourceId: string | undefined,
  inlineRow: { visibility?: unknown; frontmatter?: unknown },
  visMap: ReadonlyMap<string, DbPageMeta>,
): boolean {
  if (rowSourceId && rowSourceId !== scope.sourceId) return false;
  const trimmedSlug = typeof slug === 'string' ? slug.trim() : '';
  if (!trimmedSlug) return false;
  const meta = visMap.get(trimmedSlug);
  // Fail-closed: never treat a missing or withdrawn DB row as visible.
  if (!meta || meta.withdrawn) return false;
  if (meta.pageReaders && meta.pageReaders.length > 0 && scope.visibility === 'world') return false;
  const fm = meta.frontmatter ?? parseJsonObject(inlineRow.frontmatter);
  const inlineVis = typeof inlineRow.visibility === 'string' && inlineRow.visibility.trim()
    ? inlineRow.visibility.trim()
    : undefined;
  return pageVisibleInScope(scope, {
    source_id: rowSourceId ?? scope.sourceId,
    slug: trimmedSlug,
    visibility: inlineVis,
    frontmatter: fm,
  });
}

function factRowVisibleInScope(
  scope: NormalizedScope,
  row: Record<string, unknown>,
  factMap: ReadonlyMap<number, DbFactMeta>,
  pageVisMap?: ReadonlyMap<string, DbPageMeta>,
): boolean {
  const idNum = Number(row.id ?? row.fact_id);
  const db = Number.isSafeInteger(idNum) && idNum > 0 ? factMap.get(idNum) : undefined;
  if (Number.isSafeInteger(idNum) && idNum > 0 && !db) return false;
  const effectiveSource = db?.source_id ?? (typeof row.source_id === 'string' ? row.source_id : scope.sourceId);
  const effectiveVis = db?.visibility ?? (typeof row.visibility === 'string' ? row.visibility : 'private');
  const effectiveEntity = db ? db.entity_slug : (typeof row.entity_slug === 'string' ? row.entity_slug : null);
  const effectiveMarkdownSlug = db ? db.source_markdown_slug : (typeof row.source_markdown_slug === 'string' ? row.source_markdown_slug : null);
  const ok = factVisibleInScope(scope, {
    source_id: effectiveSource,
    visibility: effectiveVis,
    entity_slug: effectiveEntity,
    source_markdown_slug: effectiveMarkdownSlug,
    source: db ? db.source : (typeof row.provenance === 'string' ? row.provenance : (typeof row.source === 'string' ? row.source : null)),
    source_session: db ? db.source_session : (typeof row.source_session === 'string' ? row.source_session : null),
  });
  if (!ok) return false;
  if (effectiveMarkdownSlug && pageVisMap && pageVisMap.has(effectiveMarkdownSlug)) {
    return pageRowVisibleInScope(scope, effectiveMarkdownSlug, effectiveSource, {}, pageVisMap);
  }
  return true;
}

function assertWorldDocumentNotPrivateFrontmatter(content: string, scope: NormalizedScope): void {
  if (scope.visibility !== 'world') return;
  const fmMatch = /^---[ \t]*\r?\n([\s\S]*?)\r?\n---(?=[ \t]*(?:\r?\n|$))/.exec(content);
  if (!fmMatch) return;
  const visLine = /^[ \t]*visibility[ \t]*:[ \t]*([^\r\n#]+)/m.exec(fmMatch[1]!);
  if (!visLine) return;
  const val = visLine[1]!.trim().replace(/^['"]|['"]$/g, '').toLowerCase();
  if (val === 'private') {
    throw opError(
      'scope_denied',
      `Document frontmatter visibility "private" conflicts with world scope "${scope.domain}".`,
      'Use a private scope (agent_private, account_private, or user_fact/private) to write private documents.',
    );
  }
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

async function handleDocumentWrite(
  deps: InternalHandlerDeps,
  scope: NormalizedScope,
  body: Record<string, unknown>,
  requestId: string,
  contentOrigin: 'user_said' | 'inferred' | 'tool_output',
  untrustedExternal: boolean,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const slug = nonEmptyString(body.slug);
  const content = typeof body.content === 'string' ? body.content : '';
  if (!slug || !content.trim()) {
    throw opError('invalid_params', 'Document write requires non-empty slug and content.', 'Pass slug and content strings.');
  }
  assertWriteBoundary(scope, { slug, visibility: typeof body.visibility === 'string' ? body.visibility : scope.visibility });
  assertWorldDocumentNotPrivateFrontmatter(content, scope);
  const screened = screenInternalWriteSecrets('memories.write:document', { content }, deps.secretMode);
  const contentToStore = ensurePrivateDocumentFrontmatter(screened.fields.content, scope);
  const ctx = buildInternalContext(deps, scope);
  const putOp = requireOp('put_page');
  try {
    const result = asObj(await withEngineScope(deps.engine, () => putOp.handler(ctx, {
      slug,
      content: contentToStore,
      source_id: scope.sourceId,
      request_id: requestId,
      content_origin: contentOrigin,
      wait_ms: typeof body.wait_ms === 'number' ? body.wait_ms : 30_000,
      ...(typeof body.expected_revision === 'string' ? { expected_revision: body.expected_revision } : {}),
      ...(typeof body.reason === 'string' ? { reason: body.reason } : {}),
    })));
    const state = typeof result.state === 'string' ? result.state : 'committed';
    if (state === 'committed') {
      await deps.engine.executeRaw(
        `DELETE FROM internal_withdrawn_pages WHERE source_id = $1 AND slug = $2`,
        [scope.sourceId, slug],
      );
    }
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

export async function handleMemoryWrite(
  deps: InternalHandlerDeps,
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  await ensureInternalCognitiveSchema(deps.engine);
  const writeKind = body.kind === 'document' ? 'document' : 'fact';
  const requestId = nonEmptyString(body.request_id) ?? randomUUID();
  const untrustedExternal = body.untrusted_external === true || body.content_origin === 'tool_output';
  const contentOrigin = untrustedExternal
    ? 'tool_output'
    : (body.content_origin === 'user_said' || body.content_origin === 'inferred' ? body.content_origin : 'inferred');

  if (writeKind === 'document') {
    return handleDocumentWrite(deps, scope, body, requestId, contentOrigin, untrustedExternal);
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
  assertThreeElementAdmission(body);

  const screened = screenInternalWriteSecrets('memories.write:fact', { fact: factText, provenance }, deps.secretMode);
  const ingestedAt = parseOptionalIso(body.ingested_at, 'ingested_at') ?? new Date();
  const validFromDate = parseOptionalIso(body.valid_from, 'valid_from');
  const authority = classifyAuthorityTier(body);
  const isCounterexample = body.is_counterexample === true;
  const evidenceStrength = nonEmptyString(body.evidence_strength) ?? (authority.tier === 'whitelist_non_decaying' ? 'authoritative' : 'standard');
  const triggerCue = nonEmptyString(body.trigger_cue) ?? null;
  const lessonSummary = nonEmptyString(body.lesson_summary) ?? null;
  const parentFactIds = asStringArray(body.parent_fact_ids);
  const parentSlugs = asStringArray(body.parent_slugs);
  const explicitReplaces = body.replaces !== undefined && body.replaces !== null ? String(body.replaces) : null;
  const reconcileEnabled = body.reconcile !== false;

  const recDecision = await reconcileFactCandidate(deps.engine, scope, {
    requestId,
    factText: screened.fields.fact,
    entity: entity ?? null,
    explicitReplaces,
    claimMetric: nonEmptyString(body.claim_metric) ?? null,
    claimValue: typeof body.claim_value === 'number' ? body.claim_value : null,
    claimUnit: nonEmptyString(body.claim_unit) ?? null,
    claimPeriod: nonEmptyString(body.claim_period) ?? null,
    reconcileEnabled,
  });

  if (!recDecision.alreadyCommitted && recDecision.action === 'NOOP' && recDecision.matchedFactId) {
    if (
      /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(requestId) &&
      /^\d+$/.test(recDecision.matchedFactId)
    ) {
      await deps.engine.executeRaw(
        `INSERT INTO internal_noop_receipts (source_id, request_id, scope_tag, fact_id, entity_slug, visibility)
         VALUES ($1, $2::uuid, $3, $4, $5, $6)
         ON CONFLICT (source_id, request_id) DO NOTHING`,
        [
          scope.sourceId,
          requestId,
          scope.scopeTag,
          Number(recDecision.matchedFactId),
          recDecision.entitySlug ?? entity ?? null,
          visibility,
        ],
      );
    }
    const edges = await recordTemporalEdges(deps.engine, scope, body.temporal_edges, {
      factId: recDecision.matchedFactId,
      defaultProvenance: screened.fields.provenance,
      defaultValidFrom: validFromDate,
      ingestedAt,
    });
    return {
      status: 200,
      body: {
        ok: true,
        api_version: INTERNAL_API_VERSION,
        kind: 'fact',
        write_status: 'committed',
        state: 'committed',
        status: 'duplicate',
        id: recDecision.matchedFactId,
        fact_id: recDecision.matchedFactId,
        entity_slug: recDecision.entitySlug ?? entity ?? null,
        source_id: scope.sourceId,
        visibility,
        request_id: requestId,
        scope_domain: scope.domain,
        reconcile_action: 'NOOP',
        reconcile_mode: recDecision.mode,
        superseded_ids: [],
        degraded_reconcile: recDecision.degraded,
        authority_tier: authority.tier,
        ...(authority.category ? { authority_category: authority.category } : {}),
        ...(edges.length ? { temporal_edges: edges } : {}),
        untrusted_external: untrustedExternal,
        ...(screened.redacted ? { secrets_redacted: screened.redacted } : {}),
      },
    };
  }

  const effectiveEntity = (recDecision.action === 'SUPERSEDE' || recDecision.action === 'UPDATE') && recDecision.entitySlug
    ? recDecision.entitySlug
    : entity;
  const effectiveReplaces = explicitReplaces ?? recDecision.targetId ?? null;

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
    ...(effectiveEntity ? { entity: effectiveEntity } : {}),
    ...(typeof body.valid_from === 'string' ? { valid_from: body.valid_from } : {}),
    ...(typeof body.ttl === 'string' ? { ttl: body.ttl } : {}),
    ...(effectiveReplaces ? { replaces: effectiveReplaces } : {}),
    ...(nonEmptyString(body.claim_metric) ? { claim_metric: nonEmptyString(body.claim_metric) } : {}),
    ...(typeof body.claim_value === 'number' ? { claim_value: body.claim_value } : {}),
    ...(nonEmptyString(body.claim_unit) ? { claim_unit: nonEmptyString(body.claim_unit) } : {}),
    ...(nonEmptyString(body.claim_period) ? { claim_period: nonEmptyString(body.claim_period) } : {}),
  };

  try {
    const result = asObj(await withEngineScope(deps.engine, () => rememberOp.handler(ctx, rememberParams)));
    const state = typeof result.state === 'string' ? result.state : 'committed';
    const idStr = result.id !== undefined && result.id !== null ? String(result.id) : undefined;
    const supersededIds = [...new Set([
      ...recDecision.supersededIds,
      ...(result.superseded_fact_id != null ? [String(result.superseded_fact_id)] : []),
    ])];

    if (idStr && state === 'committed') {
      const metaJson: Record<string, unknown> = {
        ...(body.meta && typeof body.meta === 'object' ? body.meta as Record<string, unknown> : {}),
        ...(nonEmptyString(body.topic) ? { topic: nonEmptyString(body.topic) } : {}),
        ...(nonEmptyString(body.memory_category ?? body.category) ? { memory_category: nonEmptyString(body.memory_category ?? body.category) } : {}),
        ...(Array.isArray(body.evidence_refs) ? { evidence_refs: asStringArray(body.evidence_refs) } : {}),
      };
      await upsertInternalMemoryMeta(deps.engine, scope, {
        factId: idStr,
        entitySlug: (typeof result.entity_slug === 'string' ? result.entity_slug : effectiveEntity) ?? null,
        triggerCue,
        lessonSummary,
        evidenceStrength,
        isCounterexample,
        authorityTier: authority.tier,
        authorityCategory: authority.category,
        parentFactIds,
        parentSlugs,
        reconcileAction: recDecision.alreadyCommitted ? 'NOOP' : recDecision.action,
        supersededIds,
        validFrom: validFromDate,
        ingestedAt,
        metaJson,
      });

      const edges = await recordTemporalEdges(deps.engine, scope, body.temporal_edges, {
        factId: idStr,
        defaultProvenance: screened.fields.provenance,
        defaultValidFrom: validFromDate,
        ingestedAt,
      });

      if (!recDecision.alreadyCommitted && (recDecision.action === 'SUPERSEDE' || isCounterexample || authority.category === 'owner_correction')) {
        await markAffectedMentalModelsStale(deps.engine, scope, {
          topicHint: nonEmptyString(body.topic) ?? triggerCue,
          entitySlug: effectiveEntity ?? null,
          reason: `${recDecision.action === 'SUPERSEDE' ? 'superseded' : isCounterexample ? 'counterexample' : 'owner_correction'}:fact:${idStr}`,
          refs: supersededIds,
        }).catch(() => {});
      }

      return {
        status: 200,
        body: {
          ok: true,
          api_version: INTERNAL_API_VERSION,
          kind: 'fact',
          write_status: classifyWriteStatus(state),
          ...result,
          id: idStr,
          fact_id: idStr,
          source_id: result.source_id ?? scope.sourceId,
          visibility,
          request_id: result.request_id ?? requestId,
          scope_domain: scope.domain,
          reconcile_action: recDecision.alreadyCommitted ? 'NOOP' : recDecision.action,
          reconcile_mode: recDecision.mode,
          superseded_ids: supersededIds,
          degraded_reconcile: recDecision.degraded,
          authority_tier: authority.tier,
          ...(authority.category ? { authority_category: authority.category } : {}),
          ...(validFromDate ? { valid_from: validFromDate.toISOString() } : {}),
          ingested_at: ingestedAt.toISOString(),
          ...(edges.length ? { temporal_edges: edges } : {}),
          untrusted_external: untrustedExternal,
          ...(screened.redacted ? { secrets_redacted: screened.redacted } : {}),
        },
      };
    }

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
        reconcile_action: recDecision.action,
        reconcile_mode: recDecision.mode,
        superseded_ids: supersededIds,
        degraded_reconcile: recDecision.degraded,
        authority_tier: authority.tier,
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
  await ensureInternalCognitiveSchema(deps.engine);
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
      if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(requestId)) {
        const noopRows = await deps.engine.executeRaw<{
          fact_id: number | string;
          entity_slug: string | null;
          visibility: string;
          scope_tag: string;
        }>(
          `SELECT fact_id, entity_slug, visibility, scope_tag
             FROM internal_noop_receipts
            WHERE source_id = $1 AND request_id = $2::uuid
            LIMIT 1`,
          [scope.sourceId, requestId],
        ).catch(() => []);
        const noopRow = noopRows[0];
        if (noopRow && scopeTagEquals(noopRow.scope_tag, scope)) {
          return {
            status: 200,
            body: {
              ok: true,
              api_version: INTERNAL_API_VERSION,
              found: true,
              write_status: 'committed',
              state: 'committed',
              operation: 'remember',
              request_id: requestId,
              client_request_id: requestId,
              source_id: scope.sourceId,
              reconcile_action: 'NOOP',
              outcome: {
                id: Number(noopRow.fact_id),
                entity_slug: noopRow.entity_slug ?? null,
                status: 'duplicate',
                visibility: noopRow.visibility,
                reconcile_action: 'NOOP',
              },
            },
          };
        }
      }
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

async function withdrawPageBySlug(
  deps: InternalHandlerDeps,
  scope: NormalizedScope,
  rawSlug: string,
  requestId: string,
  reason: string,
): Promise<{ status: number; body: Record<string, unknown> }> {
  assertSlugNamespaceReadable(scope, rawSlug);
  const rows = await deps.engine.executeRaw<{
    slug: string;
    frontmatter: unknown;
    page_readers: unknown;
    withdrawn_at: unknown;
  }>(
    `SELECT p.slug, p.frontmatter, p.page_readers, wp.withdrawn_at
       FROM pages p
       LEFT JOIN internal_withdrawn_pages wp ON wp.source_id = p.source_id AND wp.slug = p.slug
      WHERE p.source_id = $1 AND p.slug = $2 AND p.deleted_at IS NULL
      LIMIT 1`,
    [scope.sourceId, rawSlug],
  );
  if (rows.length === 0) {
    throw opError(
      'not_found',
      `Page "${rawSlug}" not found in source "${scope.sourceId}".`,
      'Verify slug and source_id before withdrawing.',
    );
  }
  const row = rows[0]!;
  const fm = parseJsonObject(row.frontmatter);
  const readers = Array.isArray(row.page_readers)
    ? row.page_readers.filter((v): v is string => typeof v === 'string')
    : null;
  if (readers && readers.length > 0 && scope.visibility === 'world') {
    throw opError(
      'scope_denied',
      `Page "${rawSlug}" is private and cannot be withdrawn under "${scope.domain}".`,
      'Withdraw only pages owned by the declared subject, domain, and visibility.',
    );
  }
  const fmVis = fm && typeof fm.visibility === 'string' && fm.visibility.trim()
    ? fm.visibility.trim().toLowerCase()
    : undefined;
  const effectiveVis = fmVis ?? (isRestrictedPrivateSlug(rawSlug) ? 'private' : 'world');
  assertWriteBoundary(scope, { slug: rawSlug, visibility: effectiveVis });
  if (!pageVisibleInScope(
    scope,
    { source_id: scope.sourceId, slug: rawSlug, visibility: effectiveVis, frontmatter: fm },
    { strictDomainOnly: true },
  )) {
    throw opError(
      'scope_denied',
      `Page "${rawSlug}" is outside caller scope (${scope.domain}/${scope.subjectId}).`,
      'Withdraw only pages owned by the declared subject, domain, and visibility.',
    );
  }

  if (row.withdrawn_at !== null && row.withdrawn_at !== undefined) {
    return {
      status: 200,
      body: {
        ok: true,
        api_version: INTERNAL_API_VERSION,
        slug: rawSlug,
        source_id: scope.sourceId,
        domain: scope.domain,
        state: 'committed',
        expired: true,
        already_absent: true,
        request_id: requestId,
        reason,
        affected_derived: { facts: [], consolidation_segments: [], mental_models: [], temporal_edges: [] },
        confirmation: 'INTERNAL_FORGET_COMMITTED',
      },
    };
  }

  await deps.engine.executeRaw(
    `INSERT INTO internal_withdrawn_pages (source_id, slug, scope_tag, withdrawn_at, request_id, reason)
     VALUES ($1, $2, $3, now(), $4, $5)
     ON CONFLICT (source_id, slug) DO NOTHING`,
    [scope.sourceId, rawSlug, scope.scopeTag, requestId, reason],
  );
  const ctx = buildInternalContext(deps, scope);
  const forgetOp = requireOp('forget');
  const affected = await cascadeWithdrawDerived(
    deps.engine,
    scope,
    { slug: rawSlug, requestId, reason },
    async (derivedFactId) => {
      await withEngineScope(deps.engine, () => forgetOp.handler(ctx, {
        fact_id: derivedFactId,
        request_id: randomUUID(),
        reason: `cascade:${reason}`,
        semantic_review: false,
      }));
    },
  );
  return {
    status: 200,
    body: {
      ok: true,
      api_version: INTERNAL_API_VERSION,
      slug: rawSlug,
      source_id: scope.sourceId,
      domain: scope.domain,
      state: 'committed',
      expired: true,
      already_absent: false,
      request_id: requestId,
      reason,
      affected_derived: affected,
      confirmation: 'INTERNAL_FORGET_COMMITTED',
    },
  };
}

export async function handleMemoryWithdraw(
  deps: InternalHandlerDeps,
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  await ensureInternalCognitiveSchema(deps.engine);
  const requestId = nonEmptyString(body.request_id) ?? randomUUID();
  const reason = nonEmptyString(body.reason) ?? 'withdrawn';
  const rawSlug = nonEmptyString(body.slug);
  const rawId = body.fact_id !== undefined && body.fact_id !== null
    ? String(body.fact_id).trim()
    : (body.id !== undefined && body.id !== null ? String(body.id).trim() : '');

  // Document/page cascade withdrawal path when `slug` is passed without `fact_id`.
  if (!rawId && rawSlug) {
    return withdrawPageBySlug(deps, scope, rawSlug, requestId, reason);
  }

  const numericId = Number(rawId);
  if (!rawId || !Number.isSafeInteger(numericId) || numericId <= 0) {
    throw opError('invalid_params', `Invalid fact_id "${rawId}".`, 'Pass the positive integer fact_id (or slug) to withdraw.');
  }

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

  // Phase 2 surgical cascade withdrawal across derived facts, edges, consolidation segments, and mental models.
  const affectedDerived = await cascadeWithdrawDerived(
    deps.engine,
    scope,
    { factId: rawId, requestId, reason },
    async (derivedFactId) => {
      await withEngineScope(deps.engine, () => forgetOp.handler(ctx, {
        fact_id: derivedFactId,
        request_id: randomUUID(),
        reason: `cascade:${reason}`,
        semantic_review: false,
      }));
    },
  );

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
      affected_derived: affectedDerived,
      confirmation: 'INTERNAL_FORGET_COMMITTED',
    },
  };
}

// ---------------------------------------------------------------------------
// 5. Recall (facts + hybrid search + relational + CRAG + rerank + 5D filter)
// ---------------------------------------------------------------------------

function filterAndEnrichRecallFacts(
  rawFacts: Record<string, unknown>[],
  scope: NormalizedScope,
  factMap: ReadonlyMap<number, DbFactMeta>,
  pageVisMap: ReadonlyMap<string, DbPageMeta>,
  utilityMap: ReadonlyMap<string, { lifecycle_state: string; authority_tier: string; shown_count: number; cited_count: number; refuted_count: number; independent_verified_count: number; utility_weight: number }>,
  includeCold: boolean,
): Record<string, unknown>[] {
  return rawFacts
    .filter(f => factRowVisibleInScope(scope, f, factMap, pageVisMap))
    .filter(f => {
      if (includeCold) return true;
      const u = utilityMap.get(String(f.id ?? f.fact_id ?? ''));
      if (!u) return true;
      return u.authority_tier === 'whitelist_non_decaying' || u.lifecycle_state !== 'cold_archived';
    })
    .map(f => {
      const u = utilityMap.get(String(f.id ?? f.fact_id ?? ''));
      if (!u) return f;
      return {
        ...f,
        lifecycle_state: u.lifecycle_state,
        shown_count: u.shown_count,
        cited_count: u.cited_count,
        refuted_count: u.refuted_count,
        independent_verified_count: u.independent_verified_count,
        utility_weight: u.utility_weight,
      };
    });
}

export async function handleMemoryRecall(
  deps: InternalHandlerDeps,
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  // Progressive disclosure delegation when caller uses disclosure_level on /memories/recall.
  if (body.disclosure_level === 'L0') {
    return handleMemoryIndex(deps, body);
  }
  if ((body.disclosure_level === 'L1' || body.disclosure_level === 'L2') && Array.isArray(body.ids)) {
    return handleMemoryExpand(deps, { ...body, level: body.disclosure_level });
  }

  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  await ensureInternalCognitiveSchema(deps.engine);
  const entityParam = nonEmptyString(body.entity) ?? scope.entity;
  const rawQueryText = nonEmptyString(body.query);
  const rawQuestionText = nonEmptyString(body.question);
  const asOf = parseOptionalIso(body.as_of, 'as_of');
  const knownAsOf = parseOptionalIso(body.known_as_of, 'known_as_of');
  const includeInvalidated = body.include_invalidated === true;
  const biTemporalMode = Boolean(asOf || knownAsOf || includeInvalidated);

  // Parse Chinese/English natural temporal intent (e.g. "昨天", "上周", "最近7天", "最近3次复盘").
  const temporalWindow = parseTemporalIntent(rawQueryText ?? rawQuestionText, {
    timezone: body.timezone,
    referenceTime: body.reference_time as Date | string | undefined,
  });
  const semanticQueryText = temporalWindow && rawQueryText
    ? (temporalWindow.semantic_query || undefined)
    : rawQueryText;
  const semanticQuestionText = temporalWindow && rawQuestionText
    ? (temporalWindow.semantic_query || undefined)
    : rawQuestionText;
  const since = nonEmptyString(body.since) ?? temporalWindow?.since_utc;
  const until = nonEmptyString(body.until) ?? temporalWindow?.until_utc;
  const windowSinceUtc = parseOptionalIso(since, 'since');
  const windowUntilUtc = parseOptionalIso(until, 'until');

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

  // Bi-temporal path: exact `as_of` / `known_as_of` / `include_invalidated` (zero future leakage).
  if (biTemporalMode || temporalWindow) {
    const factRows = await loadScopedFactsBiTemporal(deps.engine, scope, {
      asOf,
      knownAsOf,
      includeInvalidated,
      includeCold: body.include_cold === true,
      windowSinceUtc,
      windowUntilUtc,
      entity: entityParam ?? null,
      limit: typeof body.limit === 'number' ? body.limit : 100,
    });
    const finalFacts = temporalWindow?.mode === 'recent_count' && temporalWindow.recent_count
      ? factRows.slice(0, temporalWindow.recent_count)
      : factRows;

    let searchResults: Record<string, unknown>[] = [];
    let cragMeta: unknown;
    let relationalMeta: unknown;
    let queryRetrievalMeta: Record<string, unknown> | undefined;
    if (semanticQueryText) {
      const qMeta: Record<string, unknown> = {};
      const qCtx = buildInternalContext(deps, scope, { metaOut: qMeta });
      const queryOp = requireOp('query');
      const qRows = await withEngineScope(deps.engine, () =>
        withRequestConfigSnapshot(deps.engine, () => queryOp.handler(qCtx, {
          query: semanticQueryText,
          source_id: scope.sourceId,
          limit: typeof body.limit === 'number' ? body.limit : 20,
          ...(windowSinceUtc ? { since: windowSinceUtc.toISOString().slice(0, 10) } : {}),
          ...(windowUntilUtc ? { until: windowUntilUtc.toISOString().slice(0, 10) } : {}),
          relational: body.relational !== false,
          include_meta: true,
          fields: 'full',
        })),
      );
      queryRetrievalMeta = asObj(qMeta.retrieval);
      cragMeta = queryRetrievalMeta.crag;
      relationalMeta = queryRetrievalMeta.relational;
      const qList = Array.isArray(qRows) ? qRows as Record<string, unknown>[] : [];
      const qVisMap = await loadPageVisibilityMap(deps.engine, scope.sourceId, qList.map(r => (typeof r.slug === 'string' ? r.slug : null)));
      searchResults = qList.filter(r => {
        const slug = typeof r.slug === 'string' ? r.slug : null;
        if (!pageRowVisibleInScope(scope, slug, typeof r.source_id === 'string' ? r.source_id : scope.sourceId, r, qVisMap)) return false;
        const meta = slug ? qVisMap.get(slug) : undefined;
        if (knownAsOf && meta?.createdAt && meta.createdAt.getTime() > knownAsOf.getTime()) return false;
        return true;
      });
    }

    const temporalEdges = body.include_edges === true
      ? await loadScopedTemporalEdges(deps.engine, scope, { asOf, knownAsOf, includeInvalidated, ref: entityParam ?? null, limit: 50 })
      : undefined;

    return {
      status: 200,
      body: {
        ok: true,
        api_version: INTERNAL_API_VERSION,
        source_id: scope.sourceId,
        facts: finalFacts,
        total: finalFacts.length,
        ...(semanticQueryText || rawQueryText ? { results: searchResults } : {}),
        ...(temporalEdges ? { temporal_edges: temporalEdges } : {}),
        ...(cragMeta !== undefined ? { crag: cragMeta } : {}),
        ...(relationalMeta !== undefined ? { relational: relationalMeta } : {}),
        temporal_window: temporalWindow,
        verification_notice: HISTORICAL_VERIFICATION_NOTICE,
        degraded: false,
        degraded_reasons: [],
        meta: {
          temporal_window: temporalWindow,
          ...(asOf ? { as_of: asOf.toISOString() } : {}),
          ...(knownAsOf ? { known_as_of: knownAsOf.toISOString() } : {}),
          include_invalidated: includeInvalidated,
          ...(queryRetrievalMeta ? { retrieval: queryRetrievalMeta } : {}),
        },
      },
    };
  }

  const queryText = semanticQueryText;
  const questionText = semanticQuestionText;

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
  const rawResults = Array.isArray(recallOut.results) ? recallOut.results as Record<string, unknown>[] : [];
  // Fetch authoritative visibility, entity_slug, source_markdown_slug, and source_session
  // from DB in batched reads — never default missing fields to world.
  const factIds = rawFacts
    .map(f => Number(f.id ?? f.fact_id))
    .filter(n => Number.isSafeInteger(n) && n > 0);
  const factMap = await loadFactVisibilityMap(deps.engine, scope.sourceId, factIds);
  const recallSlugs: string[] = [];
  for (const r of rawResults) {
    if (typeof r.slug === 'string' && r.slug.trim()) recallSlugs.push(r.slug.trim());
  }
  for (const dbFact of factMap.values()) {
    if (dbFact.source_markdown_slug) recallSlugs.push(dbFact.source_markdown_slug);
  }
  const pageVisMap = await loadPageVisibilityMap(deps.engine, scope.sourceId, recallSlugs);

  const utilityMap = await loadUtilityMapForFacts(deps.engine, scope, factIds);
  const includeCold = body.include_cold === true || body.include_expired === true;
  const filteredFacts = filterAndEnrichRecallFacts(rawFacts, scope, factMap, pageVisMap, utilityMap, includeCold);

  let filteredResults = rawResults.filter(r =>
    pageRowVisibleInScope(
      scope,
      typeof r.slug === 'string' ? r.slug : null,
      typeof r.source_id === 'string' ? r.source_id : scope.sourceId,
      r,
      pageVisMap,
    ),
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
      const qList = qRows as Record<string, unknown>[];
      const qVisMap = await loadPageVisibilityMap(
        deps.engine,
        scope.sourceId,
        qList.map(r => (typeof r.slug === 'string' ? r.slug : null)),
      );
      filteredResults = qList
        .filter(r => pageRowVisibleInScope(
          scope,
          typeof r.slug === 'string' ? r.slug : null,
          typeof r.source_id === 'string' ? r.source_id : scope.sourceId,
          r,
          qVisMap,
        ))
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
  const temporalEdges = body.include_edges === true
    ? await loadScopedTemporalEdges(deps.engine, scope, { asOf: null, knownAsOf: null, includeInvalidated: false, ref: entityParam ?? null, limit: 50 })
    : undefined;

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
      ...(temporalEdges ? { temporal_edges: temporalEdges } : {}),
      ...(cragMeta !== undefined ? { crag: cragMeta } : {}),
      ...(relationalMeta !== undefined ? { relational: relationalMeta } : {}),
      temporal_window: temporalWindow,
      verification_notice: HISTORICAL_VERIFICATION_NOTICE,
      degraded: degradedReasons.length > 0,
      degraded_reasons: degradedReasons,
      ...(Object.keys(recallMeta).length > 0 || queryRetrievalMeta ? { meta: { ...recallMeta, temporal_window: temporalWindow, ...(queryRetrievalMeta ? { retrieval: queryRetrievalMeta } : {}) } } : { meta: { temporal_window: temporalWindow } }),
    },
  };
}

// ---------------------------------------------------------------------------
// 6. Advanced Hybrid Search (query op: vector + CJK FTS + relational + temporal + CRAG + rerank)
// ---------------------------------------------------------------------------

export async function handleMemorySearch(
  deps: InternalHandlerDeps,
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  await ensureInternalCognitiveSchema(deps.engine);
  const rawQueryText = nonEmptyString(body.query);
  if (!rawQueryText) {
    throw opError('invalid_params', 'query must be a non-empty string.', 'Pass query text to search.');
  }
  const knownAsOf = parseOptionalIso(body.known_as_of, 'known_as_of');
  const temporalWindow = parseTemporalIntent(rawQueryText, {
    timezone: body.timezone,
    referenceTime: body.reference_time as Date | string | undefined,
  });
  const effectiveQuery = (temporalWindow?.semantic_query || rawQueryText);
  const effectiveSince = typeof body.since === 'string' && body.since.trim()
    ? body.since.trim()
    : (temporalWindow?.since_utc ? temporalWindow.since_utc.slice(0, 10) : undefined);
  const effectiveUntil = typeof body.until === 'string' && body.until.trim()
    ? body.until.trim()
    : (temporalWindow?.until_utc ? temporalWindow.until_utc.slice(0, 10) : undefined);
  const windowSinceUtc = parseOptionalIso(typeof body.since === 'string' ? body.since : temporalWindow?.since_utc, 'since');
  const windowUntilUtc = parseOptionalIso(typeof body.until === 'string' ? body.until : temporalWindow?.until_utc, 'until');

  const metaOut: Record<string, unknown> = {};
  const ctx = buildInternalContext(deps, scope, { metaOut });
  const queryOp = requireOp('query');
  const rawRows = await withEngineScope(deps.engine, () =>
    withRequestConfigSnapshot(deps.engine, () => queryOp.handler(ctx, {
      query: effectiveQuery,
      source_id: scope.sourceId,
      ...(typeof body.limit === 'number' ? { limit: body.limit } : {}),
      ...(typeof body.offset === 'number' ? { offset: body.offset } : {}),
      ...(effectiveSince ? { since: effectiveSince } : {}),
      ...(effectiveUntil ? { until: effectiveUntil } : {}),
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
  const rawList = Array.isArray(rawRows) ? rawRows as Record<string, unknown>[] : [];
  const visMap = await loadPageVisibilityMap(
    deps.engine,
    scope.sourceId,
    rawList.map(r => (typeof r.slug === 'string' ? r.slug : null)),
  );
  const rows = rawList.filter(r => {
    const slug = typeof r.slug === 'string' ? r.slug : null;
    if (!pageRowVisibleInScope(scope, slug, typeof r.source_id === 'string' ? r.source_id : scope.sourceId, r, visMap)) {
      return false;
    }
    const meta = slug ? visMap.get(slug) : undefined;
    if (knownAsOf && meta?.createdAt && meta.createdAt.getTime() > knownAsOf.getTime()) return false;
    const pageTs = meta?.ingestedAt ?? meta?.createdAt;
    if (pageTs && windowSinceUtc && pageTs.getTime() < windowSinceUtc.getTime()) return false;
    if (pageTs && windowUntilUtc && pageTs.getTime() > windowUntilUtc.getTime()) return false;
    return true;
  });
  const degradedReasons = collectDegradedReasons([retrievalMeta.degraded]);

  return {
    status: 200,
    body: {
      ok: true,
      api_version: INTERNAL_API_VERSION,
      source_id: scope.sourceId,
      results: rows,
      total: rows.length,
      temporal_window: temporalWindow,
      verification_notice: HISTORICAL_VERIFICATION_NOTICE,
      ...(retrievalMeta.crag !== undefined ? { crag: retrievalMeta.crag } : {}),
      ...(retrievalMeta.relational !== undefined ? { relational: retrievalMeta.relational } : {}),
      degraded: degradedReasons.length > 0,
      degraded_reasons: degradedReasons,
      meta: { ...retrievalMeta, temporal_window: temporalWindow },
    },
  };
}

// ---------------------------------------------------------------------------
// 7. Pages: list / get (window, valid-time as_of, recorded-time known_as_of) / history
// ---------------------------------------------------------------------------

function assertSlugNamespaceReadable(scope: NormalizedScope, slug: string): void {
  if (scope.domain === 'shared_knowledge' && isRestrictedPrivateSlug(slug)) {
    throw opError('scope_denied', `Page "${slug}" is outside caller scope (${scope.domain}/${scope.subjectId}).`, 'Access only pages permitted by your declared scope.');
  }
  if (scope.domain === 'agent_private') {
    if (isAccountPrivateSlug(slug)) {
      throw opError('scope_denied', `Page "${slug}" is outside caller scope (${scope.domain}/${scope.subjectId}).`, 'Access only pages permitted by your declared scope.');
    }
    if (isAgentPrivateSlug(slug) && !agentPrivateRefMatchesSubject(slug, scope.subjectId)) {
      throw opError('scope_denied', `Page "${slug}" is outside caller scope (${scope.domain}/${scope.subjectId}).`, 'Access only pages permitted by your declared scope.');
    }
    return;
  }
  if (scope.domain === 'account_private') {
    if (isAgentPrivateSlug(slug)) {
      throw opError('scope_denied', `Page "${slug}" is outside caller scope (${scope.domain}/${scope.subjectId}).`, 'Access only pages permitted by your declared scope.');
    }
    if (isAccountPrivateSlug(slug) && !pageVisibleInScope(scope, { source_id: scope.sourceId, slug, visibility: 'private' })) {
      throw opError('scope_denied', `Page "${slug}" is outside caller scope (${scope.domain}/${scope.subjectId}).`, 'Access only pages permitted by your declared scope.');
    }
    return;
  }
  if (isRestrictedPrivateSlug(slug)) {
    throw opError('scope_denied', `Page "${slug}" is outside caller scope (${scope.domain}/${scope.subjectId}).`, 'Access only pages permitted by your declared scope.');
  }
}

async function assertDbPageReadable(
  deps: InternalHandlerDeps,
  scope: NormalizedScope,
  slug: string,
  opts: { includeWithdrawn?: boolean; knownAsOf?: Date | null } = {},
): Promise<void> {
  assertSlugNamespaceReadable(scope, slug);
  const visMap = await loadPageVisibilityMap(deps.engine, scope.sourceId, [slug]);
  const meta = visMap.get(slug);
  if (!meta) return; // let underlying op produce canonical not_found
  // Verify scope visibility BEFORE withdrawal status to avoid cross-scope existence probing.
  const worldBlockedByReaders = Boolean(meta.pageReaders && meta.pageReaders.length > 0 && scope.visibility === 'world');
  if (worldBlockedByReaders || !pageVisibleInScope(scope, { source_id: scope.sourceId, slug, frontmatter: meta.frontmatter })) {
    throw opError('scope_denied', `Page "${slug}" is outside caller scope (${scope.domain}/${scope.subjectId}).`, 'Access only pages permitted by your declared scope.');
  }
  if (meta.withdrawn && !opts.includeWithdrawn) {
    const beforeWithdrawal = Boolean(opts.knownAsOf && meta.withdrawnAt && opts.knownAsOf.getTime() < meta.withdrawnAt.getTime());
    if (!beforeWithdrawal) {
      throw opError(
        'page_not_found',
        `Page "${slug}" has been withdrawn.`,
        'Withdrawn documents are excluded from default reads; pass include_deleted or known_as_of before withdrawal to inspect history.',
      );
    }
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
  const list = (Array.isArray(raw) ? raw : ((asObj(raw).pages ?? asObj(raw).items ?? []) as unknown[])) as Record<string, unknown>[];
  const visMap = await loadPageVisibilityMap(
    deps.engine,
    scope.sourceId,
    list.map(row => (typeof row.slug === 'string' ? row.slug : null)),
  );
  const pages = list.filter(row =>
    pageRowVisibleInScope(
      scope,
      typeof row.slug === 'string' ? row.slug : null,
      typeof row.source_id === 'string' ? row.source_id : scope.sourceId,
      row,
      visMap,
    ),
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
  const knownAsOf = parseOptionalIso(body.known_as_of, 'known_as_of');
  await assertDbPageReadable(deps, scope, slug, {
    includeWithdrawn: body.include_deleted === true || body.include_invalidated === true,
    knownAsOf,
  });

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
  const resolvedSlug = typeof pageObj.slug === 'string' ? pageObj.slug : slug;
  const resolvedFm = parseJsonObject(pageObj.frontmatter);
  const visMap = resolvedFm ? null : await loadPageVisibilityMap(deps.engine, scope.sourceId, [resolvedSlug]);
  const finalFm = resolvedFm ?? visMap?.get(resolvedSlug)?.frontmatter ?? null;
  if (!pageVisibleInScope(scope, {
    source_id: typeof pageObj.source_id === 'string' ? pageObj.source_id : scope.sourceId,
    slug: resolvedSlug,
    visibility: typeof pageObj.visibility === 'string' ? pageObj.visibility : undefined,
    frontmatter: finalFm,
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
  await assertDbPageReadable(deps, scope, slug);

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
  const temporalEdges = kind === 'links'
    ? await (async () => {
        await ensureInternalCognitiveSchema(deps.engine);
        return loadScopedTemporalEdges(deps.engine, scope, {
          asOf: parseOptionalIso(body.as_of, 'as_of'),
          knownAsOf: parseOptionalIso(body.known_as_of, 'known_as_of'),
          includeInvalidated: body.include_invalidated === true || body.include_ended === true || body.status === 'all',
          ref: slug,
          limit: 50,
        });
      })()
    : undefined;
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
      ...(temporalEdges ? { temporal_edges: temporalEdges } : {}),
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
  if (slug) await assertDbPageReadable(deps, scope, slug);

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
// 10. Allowlisted Read-Only Internal Ops Bridge (5D pre-check + post-filter)
// ---------------------------------------------------------------------------

function parseStringOrCsvList(raw: unknown): string[] {
  if (Array.isArray(raw)) {
    return raw.filter((v): v is string => typeof v === 'string' && v.trim().length > 0).map(v => v.trim());
  }
  if (typeof raw === 'string' && raw.trim()) {
    return raw.split(',').map(s => s.trim()).filter(Boolean);
  }
  return [];
}

function precheckOpsCallArgs(scope: NormalizedScope, opName: string, args: Record<string, unknown>): Record<string, unknown> {
  const safeArgs: Record<string, unknown> = { ...args };
  if (opName !== 'whoami' && opName !== 'sources_list') {
    safeArgs.source_id = scope.sourceId;
    delete safeArgs.prefer_source_id;
  }

  if (opName === 'entity') {
    if (typeof safeArgs.name === 'string' && safeArgs.name.trim()) {
      assertSlugNamespaceReadable(scope, safeArgs.name.trim());
    }
    if (Array.isArray(safeArgs.names)) {
      for (const n of safeArgs.names) {
        if (typeof n === 'string' && n.trim()) assertSlugNamespaceReadable(scope, n.trim());
      }
    }
    return safeArgs;
  }

  if (opName === 'context_pack' || opName === 'delta') {
    for (const ent of parseStringOrCsvList(safeArgs.entities)) {
      assertSlugNamespaceReadable(scope, ent);
    }
    if (Array.isArray(safeArgs.entity_refs)) {
      for (const ref of safeArgs.entity_refs) {
        const obj = asObj(ref);
        if (typeof obj.source_id === 'string' && obj.source_id.trim() && obj.source_id.trim() !== scope.sourceId) {
          throw opError('scope_denied', `entity_refs source "${obj.source_id}" conflicts with scope.source_id "${scope.sourceId}".`, 'Query only within the declared source_id.');
        }
        if (typeof obj.slug === 'string' && obj.slug.trim()) {
          assertSlugNamespaceReadable(scope, obj.slug.trim());
        }
      }
    }
    if (typeof safeArgs.counterparty === 'string' && safeArgs.counterparty.trim()) {
      assertSlugNamespaceReadable(scope, safeArgs.counterparty.trim());
    }
    safeArgs.include_private = scope.visibility === 'private' && safeArgs.include_private === true;
    return safeArgs;
  }

  return safeArgs;
}

async function filterEntityOpResult(
  deps: InternalHandlerDeps,
  scope: NormalizedScope,
  rawResult: unknown,
): Promise<unknown> {
  const out = asObj(rawResult);
  // Batch mode (`names: [...]`)
  if (Array.isArray(out.results)) {
    const rows = out.results as Record<string, unknown>[];
    const visMap = await loadPageVisibilityMap(
      deps.engine,
      scope.sourceId,
      rows.map(r => (typeof r.slug === 'string' ? r.slug : null)),
    );
    const filtered = rows.map(r => {
      if (r.found !== true) return r;
      const slug = typeof r.slug === 'string' ? r.slug : null;
      const src = typeof r.source_id === 'string' ? r.source_id : scope.sourceId;
      if (!pageRowVisibleInScope(scope, slug, src, r, visMap)) {
        return { name: r.name, found: false };
      }
      return r;
    });
    return { ...out, results: filtered };
  }

  // Single entity card mode (`name: "..."`)
  const slugs: string[] = [];
  const card = out.card && typeof out.card === 'object' ? asObj(out.card) : null;
  const cardEntity = card ? asObj(card.entity) : null;
  if (cardEntity && typeof cardEntity.slug === 'string') slugs.push(cardEntity.slug);
  const collectRefSlugs = (arr: unknown) => {
    if (!Array.isArray(arr)) return;
    for (const item of arr) {
      const rec = asObj(item);
      if (typeof rec.slug === 'string') slugs.push(rec.slug);
      if (typeof rec.target === 'string') slugs.push(rec.target);
      if (typeof rec.to === 'string') slugs.push(rec.to);
      if (typeof rec.from === 'string') slugs.push(rec.from);
    }
  };
  if (card) {
    collectRefSlugs(card.edges);
    collectRefSlugs(card.referenced_by);
    collectRefSlugs(asObj(card.newer_mentions).rows);
    collectRefSlugs(asObj(card.identity_siblings).rows);
  }
  collectRefSlugs(out.suggestions);
  collectRefSlugs(out.text_mentions);

  const visMap = await loadPageVisibilityMap(deps.engine, scope.sourceId, slugs);
  const slugOk = (s: unknown, src?: unknown) =>
    typeof s === 'string' && pageRowVisibleInScope(scope, s, typeof src === 'string' ? src : scope.sourceId, {}, visMap);

  if (card && cardEntity && typeof cardEntity.slug === 'string') {
    const cardSource = typeof cardEntity.source_id === 'string' ? cardEntity.source_id : scope.sourceId;
    if (!pageRowVisibleInScope(scope, cardEntity.slug, cardSource, cardEntity, visMap)) {
      return { protocol_version: out.protocol_version ?? 1, found: false, latency_ms: out.latency_ms ?? 0 };
    }
  }

  const next: Record<string, unknown> = { ...out };
  if (card) {
    const nextCard: Record<string, unknown> = { ...card };
    if (Array.isArray(card.edges)) {
      nextCard.edges = (card.edges as Record<string, unknown>[]).filter(e => {
        const ref = typeof e.slug === 'string' ? e.slug : (typeof e.target === 'string' ? e.target : (typeof e.to === 'string' ? e.to : null));
        return ref ? slugOk(ref, e.source_id) : true;
      });
    }
    if (Array.isArray(card.referenced_by)) {
      nextCard.referenced_by = (card.referenced_by as Record<string, unknown>[]).filter(r => slugOk(r.slug, r.source_id));
    }
    if (card.newer_mentions && typeof card.newer_mentions === 'object') {
      const nm = asObj(card.newer_mentions);
      if (Array.isArray(nm.rows)) {
        nextCard.newer_mentions = { ...nm, rows: (nm.rows as Record<string, unknown>[]).filter(r => slugOk(r.slug, r.source_id)) };
      }
    }
    if (card.identity_siblings && typeof card.identity_siblings === 'object') {
      const sib = asObj(card.identity_siblings);
      if (Array.isArray(sib.rows)) {
        nextCard.identity_siblings = { ...sib, rows: (sib.rows as Record<string, unknown>[]).filter(r => slugOk(r.slug, r.source_id)) };
      }
    }
    next.card = nextCard;
  }
  if (Array.isArray(out.suggestions)) {
    next.suggestions = (out.suggestions as Record<string, unknown>[]).filter(s => slugOk(s.slug, s.source_id));
  }
  if (Array.isArray(out.text_mentions)) {
    next.text_mentions = (out.text_mentions as Record<string, unknown>[]).filter(m => slugOk(m.slug, m.source_id));
  }
  return next;
}

function renderFilteredLines(items: { pages?: Record<string, unknown>[]; cards?: Record<string, unknown>[]; facts?: Record<string, unknown>[]; threads?: Record<string, unknown>[] }): string {
  const lines: string[] = [];
  for (const p of items.pages ?? []) {
    lines.push(`- page: ${String(p.slug ?? '')}${p.title ? ` (${String(p.title)})` : ''}`);
  }
  for (const c of items.cards ?? []) {
    lines.push(`- entity: ${String(c.slug ?? '')}${c.title ? ` (${String(c.title)})` : ''}`);
  }
  for (const f of items.facts ?? []) {
    lines.push(`- fact: ${String(f.fact ?? '')}`);
  }
  for (const t of items.threads ?? []) {
    lines.push(`- thread: ${String(t.summary ?? t.title ?? t.slug ?? '')}`);
  }
  return lines.join('\n');
}

async function filterDeltaOpResult(
  deps: InternalHandlerDeps,
  scope: NormalizedScope,
  rawResult: unknown,
): Promise<unknown> {
  const out = asObj(rawResult);
  const rawPages = Array.isArray(out.pages) ? out.pages as Record<string, unknown>[] : [];
  const rawFacts = Array.isArray(out.facts) ? out.facts as Record<string, unknown>[] : [];
  const rawThreads = Array.isArray(out.threads) ? out.threads as Record<string, unknown>[] : [];
  const rawBeliefs = out.beliefs && typeof out.beliefs === 'object' ? asObj(out.beliefs) : null;
  const rawBeliefChanges = rawBeliefs && Array.isArray(rawBeliefs.changes) ? rawBeliefs.changes as Record<string, unknown>[] : [];

  const factIds = rawFacts.map(f => Number(f.id ?? f.fact_id)).filter(n => Number.isSafeInteger(n) && n > 0);
  const factMap = await loadFactVisibilityMap(deps.engine, scope.sourceId, factIds);

  const slugs: string[] = [];
  for (const p of rawPages) if (typeof p.slug === 'string') slugs.push(p.slug);
  for (const t of rawThreads) {
    if (typeof t.slug === 'string') slugs.push(t.slug);
    if (typeof t.entity_slug === 'string') slugs.push(t.entity_slug);
  }
  for (const c of rawBeliefChanges) if (typeof c.slug === 'string') slugs.push(c.slug);
  for (const dbFact of factMap.values()) {
    if (dbFact.source_markdown_slug) slugs.push(dbFact.source_markdown_slug);
  }

  const visMap = await loadPageVisibilityMap(deps.engine, scope.sourceId, slugs);

  const pages = rawPages.filter(p =>
    pageRowVisibleInScope(scope, typeof p.slug === 'string' ? p.slug : null, typeof p.source_id === 'string' ? p.source_id : scope.sourceId, p, visMap),
  );
  const facts = rawFacts.filter(f => factRowVisibleInScope(scope, f, factMap, visMap));
  const threads = rawThreads.filter(t => {
    const tSlug = typeof t.slug === 'string' ? t.slug : (typeof t.entity_slug === 'string' ? t.entity_slug : null);
    if (tSlug) return pageRowVisibleInScope(scope, tSlug, typeof t.source_id === 'string' ? t.source_id : scope.sourceId, t, visMap);
    return scope.visibility === 'private' || t.visibility !== 'private';
  });
  const beliefChanges = rawBeliefChanges.filter(c =>
    pageRowVisibleInScope(scope, typeof c.slug === 'string' ? c.slug : null, scope.sourceId, c, visMap),
  );

  const droppedAny =
    pages.length !== rawPages.length ||
    facts.length !== rawFacts.length ||
    threads.length !== rawThreads.length ||
    beliefChanges.length !== rawBeliefChanges.length;

  return {
    ...out,
    pages,
    facts,
    threads,
    ...(rawBeliefs ? { beliefs: { ...rawBeliefs, changes: beliefChanges } } : {}),
    text: droppedAny ? renderFilteredLines({ pages, facts, threads }) : (typeof out.text === 'string' ? out.text : ''),
  };
}

async function filterContextPackOpResult(
  deps: InternalHandlerDeps,
  scope: NormalizedScope,
  rawResult: unknown,
): Promise<unknown> {
  const out = asObj(rawResult);
  const rawCards = Array.isArray(out.cards) ? out.cards as Record<string, unknown>[] : [];
  const rawFacts = Array.isArray(out.facts) ? out.facts as Record<string, unknown>[] : [];
  const rawEntityFacts = Array.isArray(out.entity_facts) ? out.entity_facts as Record<string, unknown>[] : [];
  const rawThreads = Array.isArray(out.open_threads) ? out.open_threads as Record<string, unknown>[] : [];
  const rawCore = out.core && typeof out.core === 'object' ? asObj(out.core) : null;
  const rawCorePages = rawCore && Array.isArray(rawCore.pages) ? rawCore.pages as Record<string, unknown>[] : [];

  const factIds = [...rawFacts, ...rawEntityFacts]
    .map(f => Number(f.id ?? f.fact_id))
    .filter(n => Number.isSafeInteger(n) && n > 0);
  const factMap = await loadFactVisibilityMap(deps.engine, scope.sourceId, factIds);

  const slugs: string[] = [];
  for (const c of rawCards) {
    if (typeof c.slug === 'string') slugs.push(c.slug);
    if (Array.isArray(c.edges)) {
      for (const e of c.edges as Record<string, unknown>[]) {
        if (typeof e.slug === 'string') slugs.push(e.slug);
        if (typeof e.target === 'string') slugs.push(e.target);
        if (typeof e.to === 'string') slugs.push(e.to);
      }
    }
    const nm = asObj(c.newer_mentions);
    if (Array.isArray(nm.rows)) {
      for (const r of nm.rows as Record<string, unknown>[]) if (typeof r.slug === 'string') slugs.push(r.slug);
    }
  }
  for (const t of rawThreads) {
    if (typeof t.slug === 'string') slugs.push(t.slug);
    if (typeof t.entity_slug === 'string') slugs.push(t.entity_slug);
  }
  for (const cp of rawCorePages) {
    if (typeof cp.slug === 'string') slugs.push(cp.slug);
  }
  for (const dbFact of factMap.values()) {
    if (dbFact.source_markdown_slug) slugs.push(dbFact.source_markdown_slug);
  }

  const visMap = await loadPageVisibilityMap(deps.engine, scope.sourceId, slugs);

  const cards = rawCards
    .filter(c => pageRowVisibleInScope(scope, typeof c.slug === 'string' ? c.slug : null, typeof c.source_id === 'string' ? c.source_id : scope.sourceId, c, visMap))
    .map(c => {
      const next: Record<string, unknown> = { ...c };
      if (Array.isArray(c.edges)) {
        next.edges = (c.edges as Record<string, unknown>[]).filter(e => {
          const ref = typeof e.slug === 'string' ? e.slug : (typeof e.target === 'string' ? e.target : (typeof e.to === 'string' ? e.to : null));
          return ref ? pageRowVisibleInScope(scope, ref, typeof e.source_id === 'string' ? e.source_id : scope.sourceId, e, visMap) : true;
        });
      }
      if (c.newer_mentions && typeof c.newer_mentions === 'object') {
        const nm = asObj(c.newer_mentions);
        if (Array.isArray(nm.rows)) {
          next.newer_mentions = {
            ...nm,
            rows: (nm.rows as Record<string, unknown>[]).filter(r =>
              pageRowVisibleInScope(scope, typeof r.slug === 'string' ? r.slug : null, typeof r.source_id === 'string' ? r.source_id : scope.sourceId, r, visMap),
            ),
          };
        }
      }
      return next;
    });

  const facts = rawFacts.filter(f => factRowVisibleInScope(scope, f, factMap, visMap));
  const entityFacts = rawEntityFacts.filter(f => factRowVisibleInScope(scope, f, factMap, visMap));
  const openThreads = rawThreads.filter(t => {
    const tSlug = typeof t.slug === 'string' ? t.slug : (typeof t.entity_slug === 'string' ? t.entity_slug : null);
    if (tSlug) return pageRowVisibleInScope(scope, tSlug, typeof t.source_id === 'string' ? t.source_id : scope.sourceId, t, visMap);
    return scope.visibility === 'private' || t.visibility !== 'private';
  });
  const corePages = rawCorePages.filter(cp =>
    pageRowVisibleInScope(scope, typeof cp.slug === 'string' ? cp.slug : null, typeof cp.source_id === 'string' ? cp.source_id : scope.sourceId, cp, visMap),
  );

  const coreDropped = corePages.length !== rawCorePages.length;
  const droppedAny =
    coreDropped ||
    cards.length !== rawCards.length ||
    facts.length !== rawFacts.length ||
    entityFacts.length !== rawEntityFacts.length ||
    openThreads.length !== rawThreads.length;

  const next: Record<string, unknown> = {
    ...out,
    cards,
    open_threads: openThreads,
    facts,
    entity_facts: entityFacts,
    ...(rawCore ? { core: { ...rawCore, pages: corePages, ...(coreDropped ? { text: '' } : {}) } } : {}),
    text: droppedAny
      ? renderFilteredLines({ cards, facts: [...entityFacts, ...facts], threads: openThreads })
      : (typeof out.text === 'string' ? out.text : ''),
  };
  if (droppedAny) {
    delete next.brief;
    delete next.profile;
    delete next.at_risk;
  }
  return next;
}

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
  const safeArgs = precheckOpsCallArgs(scope, opName, asObj(body.arguments));
  const ctx = buildInternalContext(deps, scope);
  const rawResult = await withEngineScope(deps.engine, () =>
    withRequestConfigSnapshot(deps.engine, () => op.handler(ctx, safeArgs)),
  );

  let result = rawResult;
  if (opName === 'entity') {
    result = await filterEntityOpResult(deps, scope, rawResult);
  } else if (opName === 'delta') {
    result = await filterDeltaOpResult(deps, scope, rawResult);
  } else if (opName === 'context_pack') {
    result = await filterContextPackOpResult(deps, scope, rawResult);
  }

  return {
    status: 200,
    body: { ok: true, api_version: INTERNAL_API_VERSION, operation: opName, source_id: scope.sourceId, result },
  };
}
