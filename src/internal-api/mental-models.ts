/**
 * Phase 2 Topic-Level Mental Models & Explicit Causal Chains.
 *
 * Inspired by Hindsight's `mental_models` concept, strictly scoped by
 * `(source_id, scope_tag)` so private mental models can NEVER leak across
 * subjects, accounts, users, or into `shared_knowledge`.
 */

import { randomUUID } from 'node:crypto';
import type { BrainEngine } from '../core/engine.ts';
import { opError } from '../core/ops/contract.ts';
import { ensureInternalCognitiveSchema } from './schema.ts';
import { factVisibleInScope, isRestrictedPrivateSlug, pageVisibleInScope, scopeTagEquals, validateScope } from './scope.ts';
import { loadScopedFactsBiTemporal } from './bitemporal.ts';
import type {
  MentalModelCausalLink,
  MentalModelRecord,
  NormalizedScope,
} from './types.ts';

function nonEmptyString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : undefined;
}

function parseJsonArray<T>(raw: unknown): T[] {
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

function toIso(raw: unknown): string {
  if (raw instanceof Date) return raw.toISOString();
  const ms = Date.parse(String(raw ?? ''));
  return Number.isFinite(ms) ? new Date(ms).toISOString() : new Date().toISOString();
}

function rowToMentalModel(row: Record<string, unknown>): MentalModelRecord {
  return {
    id: String(row.id),
    source_id: String(row.source_id),
    scope_tag: String(row.scope_tag),
    domain: String(row.domain) as MentalModelRecord['domain'],
    subject_id: String(row.subject_id),
    account_id: typeof row.account_id === 'string' ? row.account_id : null,
    peer_id: typeof row.peer_id === 'string' ? row.peer_id : null,
    visibility: String(row.visibility) as MentalModelRecord['visibility'],
    topic: String(row.topic),
    prior_view: String(row.prior_view ?? ''),
    current_view: String(row.current_view ?? ''),
    causal_links: parseJsonArray<MentalModelCausalLink>(row.causal_links),
    supporting_refs: parseJsonArray<string>(row.supporting_refs),
    counterexample_refs: parseJsonArray<string>(row.counterexample_refs),
    validity_boundary: String(row.validity_boundary ?? ''),
    invalidation_conditions: parseJsonArray<string>(row.invalidation_conditions),
    version: Number(row.version ?? 1),
    stale: row.stale === true,
    stale_reason: typeof row.stale_reason === 'string' ? row.stale_reason : null,
    created_at: toIso(row.created_at),
    updated_at: toIso(row.updated_at),
  };
}

function normalizeStringList(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return [...new Set(raw.filter((v): v is string => typeof v === 'string' && v.trim().length > 0).map(v => v.trim()))];
}

function normalizeCausalLinks(raw: unknown): MentalModelCausalLink[] {
  if (!Array.isArray(raw)) return [];
  const validKinds = new Set(['counterexample', 'correction', 'validation', 'supersession', 'evidence']);
  const out: MentalModelCausalLink[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const rec = item as Record<string, unknown>;
    const ref = nonEmptyString(rec.ref);
    const reason = nonEmptyString(rec.reason);
    if (!ref || !reason) continue;
    const kindRaw = typeof rec.kind === 'string' ? rec.kind.trim() : 'evidence';
    out.push({
      ref,
      kind: (validKinds.has(kindRaw) ? kindRaw : 'evidence') as MentalModelCausalLink['kind'],
      reason,
      ...(typeof rec.at === 'string' && rec.at.trim() ? { at: rec.at.trim() } : {}),
    });
  }
  return out;
}

/**
 * Fail-closed verification that caller-supplied refs (`fact:<id>`, bare `<id>`,
 * or `page:<slug>`) all belong to caller's 5D scope. Prevents smuggling a
 * foreign subject's/account's fact or page into a mental model.
 */
export async function assertRefsWithinScope(engine: BrainEngine, scope: NormalizedScope, refs: string[]): Promise<void> {
  if (refs.length === 0) return;
  const factIds: number[] = [];
  const pageSlugs: string[] = [];

  for (const ref of refs) {
    if (ref.startsWith('fact:')) {
      const n = Number(ref.slice(5));
      if (Number.isSafeInteger(n) && n > 0) factIds.push(n);
    } else if (/^\d+$/.test(ref)) {
      const n = Number(ref);
      if (Number.isSafeInteger(n) && n > 0) factIds.push(n);
    } else if (ref.startsWith('page:')) {
      pageSlugs.push(ref.slice(5));
    } else if (isRestrictedPrivateSlug(ref)) {
      pageSlugs.push(ref);
    }
  }

  if (factIds.length > 0) {
    const uniqueIds = [...new Set(factIds)];
    const rows = await engine.executeRaw<{
      id: number | string;
      source_id: string;
      entity_slug: string | null;
      source_markdown_slug: string | null;
      visibility: string;
      source: string | null;
      source_session: string | null;
      meta_scope_tag: string | null;
    }>(
      `SELECT f.id, f.source_id, f.entity_slug, f.source_markdown_slug, f.visibility,
              f.source, f.source_session, m.scope_tag AS meta_scope_tag
         FROM facts f
         LEFT JOIN internal_memory_meta m ON m.source_id = f.source_id AND m.fact_id = f.id
        WHERE f.source_id = $1 AND f.id = ANY($2::bigint[])`,
      [scope.sourceId, uniqueIds],
    );
    const byId = new Map(rows.map(r => [Number(r.id), r]));
    for (const id of uniqueIds) {
      const row = byId.get(id);
      if (!row) {
        throw opError('scope_denied', `Referenced fact:${id} is missing or outside caller scope.`, 'Reference only facts within your declared 5D scope.');
      }
      const ok = factVisibleInScope(scope, row, { strictDomainOnly: true }) &&
        scopeTagEquals(row.meta_scope_tag, scope);
      if (!ok) {
        throw opError('scope_denied', `Referenced fact:${id} belongs to a different scope.`, 'Reference only facts within your declared 5D scope.');
      }
    }
  }

  if (pageSlugs.length > 0) {
    const uniqueSlugs = [...new Set(pageSlugs)];
    const rows = await engine.executeRaw<{ slug: string; frontmatter: unknown; withdrawn_at: unknown }>(
      `SELECT p.slug, p.frontmatter, wp.withdrawn_at
         FROM pages p
         LEFT JOIN internal_withdrawn_pages wp ON wp.source_id = p.source_id AND wp.slug = p.slug
        WHERE p.source_id = $1 AND p.slug = ANY($2::text[]) AND p.deleted_at IS NULL`,
      [scope.sourceId, uniqueSlugs],
    );
    const bySlug = new Map(rows.map(r => [r.slug, r]));
    for (const slug of uniqueSlugs) {
      const row = bySlug.get(slug);
      if (row && row.withdrawn_at !== null && row.withdrawn_at !== undefined) {
        throw opError('scope_denied', `Referenced page:${slug} has been withdrawn.`, 'Reference only active pages within your declared 5D scope.');
      }
      const fm = row?.frontmatter && typeof row.frontmatter === 'string'
        ? (() => { try { return JSON.parse(row.frontmatter as string); } catch { return null; } })()
        : (row?.frontmatter && typeof row.frontmatter === 'object' ? row.frontmatter as Record<string, unknown> : null);
      if (!pageVisibleInScope(scope, { source_id: scope.sourceId, slug, visibility: isRestrictedPrivateSlug(slug) && !fm?.visibility ? 'private' : undefined, frontmatter: fm })) {
        throw opError('scope_denied', `Referenced page:${slug} is outside caller scope.`, 'Reference only pages within your declared 5D scope.');
      }
    }
  }
}

export async function markAffectedMentalModelsStale(
  engine: BrainEngine,
  scope: NormalizedScope,
  opts: { topicHint?: string | null; entitySlug?: string | null; reason: string; refs?: string[] },
): Promise<Array<{ id: string; topic: string }>> {
  const rows = await engine.executeRaw<{
    id: string; topic: string; supporting_refs: unknown; counterexample_refs: unknown; causal_links: unknown;
  }>(
    `SELECT id, topic, supporting_refs, counterexample_refs, causal_links
       FROM internal_mental_models
      WHERE source_id = $1 AND scope_tag = $2`,
    [scope.sourceId, scope.scopeTag],
  );
  const marked: Array<{ id: string; topic: string }> = [];
  const topicLower = opts.topicHint?.trim().toLowerCase() || '';
  const entityLower = opts.entitySlug?.trim().toLowerCase() || '';
  const refSet = new Set((opts.refs ?? []).flatMap(r => [r, `fact:${r}`]));

  for (const row of rows) {
    const mTopic = row.topic.toLowerCase();
    const hitByTopic = Boolean(topicLower && (mTopic.includes(topicLower) || topicLower.includes(mTopic)));
    const hitByEntity = Boolean(entityLower && mTopic.includes(entityLower));
    const sup = parseJsonArray<string>(row.supporting_refs);
    const ctr = parseJsonArray<string>(row.counterexample_refs);
    const links = parseJsonArray<MentalModelCausalLink>(row.causal_links);
    const hitByRef = refSet.size > 0 && (
      sup.some(r => refSet.has(r)) ||
      ctr.some(r => refSet.has(r)) ||
      links.some(l => refSet.has(l.ref))
    );
    if (!hitByTopic && !hitByEntity && !hitByRef) continue;
    await engine.executeRaw(
      `UPDATE internal_mental_models
          SET stale = true, stale_reason = $3, updated_at = now()
        WHERE id = $1::uuid AND source_id = $2 AND scope_tag = $4`,
      [row.id, scope.sourceId, opts.reason, scope.scopeTag],
    );
    marked.push({ id: String(row.id), topic: row.topic });
  }
  return marked;
}

export async function handleMentalModelGet(
  deps: { engine: BrainEngine },
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  await ensureInternalCognitiveSchema(deps.engine);
  const topic = nonEmptyString(body.topic);
  const id = nonEmptyString(body.id);
  if (!topic && !id) {
    throw opError('invalid_params', 'Provide topic or id to read a mental model.', 'Pass topic (or id) within your scope.');
  }

  const rows = id && /^[0-9a-f-]{36}$/i.test(id)
    ? await deps.engine.executeRaw<Record<string, unknown>>(
        `SELECT * FROM internal_mental_models WHERE source_id = $1 AND scope_tag = $2 AND id = $3::uuid LIMIT 1`,
        [scope.sourceId, scope.scopeTag, id],
      )
    : await deps.engine.executeRaw<Record<string, unknown>>(
        `SELECT * FROM internal_mental_models WHERE source_id = $1 AND scope_tag = $2 AND topic = $3 LIMIT 1`,
        [scope.sourceId, scope.scopeTag, topic ?? id!],
      );

  if (rows.length === 0) {
    return {
      status: 200,
      body: { ok: true, api_version: 1, found: false, source_id: scope.sourceId, model: null },
    };
  }

  const model = rowToMentalModel(rows[0]!);
  let versions: Array<Record<string, unknown>> | undefined;
  if (body.include_history === true) {
    const vRows = await deps.engine.executeRaw<Record<string, unknown>>(
      `SELECT version, prior_view, current_view, causal_links, supporting_refs,
              counterexample_refs, validity_boundary, invalidation_conditions, trigger_event, recorded_at
         FROM internal_mental_model_versions
        WHERE model_id = $1::uuid AND source_id = $2 AND scope_tag = $3
        ORDER BY version DESC
        LIMIT 50`,
      [model.id, scope.sourceId, scope.scopeTag],
    );
    versions = vRows.map(v => ({
      version: Number(v.version),
      prior_view: String(v.prior_view ?? ''),
      current_view: String(v.current_view ?? ''),
      causal_links: parseJsonArray<MentalModelCausalLink>(v.causal_links),
      supporting_refs: parseJsonArray<string>(v.supporting_refs),
      counterexample_refs: parseJsonArray<string>(v.counterexample_refs),
      validity_boundary: String(v.validity_boundary ?? ''),
      invalidation_conditions: parseJsonArray<string>(v.invalidation_conditions),
      trigger_event: String(v.trigger_event ?? ''),
      recorded_at: toIso(v.recorded_at),
    }));
  }

  return {
    status: 200,
    body: {
      ok: true,
      api_version: 1,
      found: true,
      source_id: scope.sourceId,
      model,
      ...(versions ? { versions } : {}),
    },
  };
}

export async function handleMentalModelList(
  deps: { engine: BrainEngine },
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  await ensureInternalCognitiveSchema(deps.engine);
  const limit = Math.min(Math.max(1, Number(body.limit) || 50), 100);
  const offset = Math.max(0, Math.floor(Number(body.offset) || 0));
  const staleOnly = body.stale_only === true;
  const q = nonEmptyString(body.q)?.toLowerCase() ?? '';

  const rows = await deps.engine.executeRaw<Record<string, unknown>>(
    `SELECT * FROM internal_mental_models
      WHERE source_id = $1 AND scope_tag = $2
        AND ($3::boolean = false OR stale = true)
      ORDER BY updated_at DESC`,
    [scope.sourceId, scope.scopeTag, staleOnly],
  );
  const filtered = q
    ? rows.filter(r =>
        String(r.topic ?? '').toLowerCase().includes(q) ||
        String(r.current_view ?? '').toLowerCase().includes(q))
    : rows;
  const page = filtered.slice(offset, offset + limit).map(rowToMentalModel);

  return {
    status: 200,
    body: {
      ok: true,
      api_version: 1,
      source_id: scope.sourceId,
      models: page,
      total: filtered.length,
      limit,
      offset,
    },
  };
}

export async function handleMentalModelRefresh(
  deps: { engine: BrainEngine },
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  await ensureInternalCognitiveSchema(deps.engine);
  const topic = nonEmptyString(body.topic);
  if (!topic) {
    throw opError('invalid_params', 'topic is required to refresh a mental model.', 'Pass a non-empty topic string.');
  }

  let supportingRefs = normalizeStringList(body.supporting_refs);
  let counterexampleRefs = normalizeStringList(body.counterexample_refs);
  let causalLinks = normalizeCausalLinks(body.causal_links);
  const invalidationConditions = normalizeStringList(body.invalidation_conditions);
  const validityBoundary = typeof body.validity_boundary === 'string' ? body.validity_boundary.trim() : '';
  const triggerEvent = nonEmptyString(body.trigger_event) ?? 'manual_refresh';

  // Verify every caller-supplied reference belongs to caller's 5D scope.
  await assertRefsWithinScope(deps.engine, scope, [
    ...supportingRefs,
    ...counterexampleRefs,
    ...causalLinks.map(l => l.ref),
  ]);

  let currentView = typeof body.current_view === 'string' ? body.current_view.trim() : '';
  if (!currentView) {
    // Deterministic zero-LLM synthesis from active in-scope facts matching topic/entity.
    const facts = await loadScopedFactsBiTemporal(deps.engine, scope, {
      asOf: null,
      knownAsOf: null,
      includeInvalidated: false,
      entity: nonEmptyString(body.entity) ?? null,
      limit: 100,
    });
    const topicLower = topic.toLowerCase();
    const matched = facts.filter(f =>
      f.fact.toLowerCase().includes(topicLower) ||
      (f.trigger_cue?.toLowerCase().includes(topicLower) ?? false) ||
      (f.entity_slug?.toLowerCase().includes(topicLower) ?? false),
    );
    const useFacts = matched.length > 0 ? matched.slice(0, 12) : facts.slice(0, 5);
    const sup = useFacts.filter(f => !f.is_counterexample);
    const ctr = useFacts.filter(f => f.is_counterexample);
    if (supportingRefs.length === 0) supportingRefs = sup.map(f => `fact:${f.fact_id}`);
    if (counterexampleRefs.length === 0) counterexampleRefs = ctr.map(f => `fact:${f.fact_id}`);
    if (causalLinks.length === 0) {
      causalLinks = [
        ...ctr.map(f => ({ ref: `fact:${f.fact_id}`, kind: 'counterexample' as const, reason: f.fact.slice(0, 140), at: f.ingested_at })),
        ...sup.slice(0, 5).map(f => ({ ref: `fact:${f.fact_id}`, kind: 'evidence' as const, reason: f.fact.slice(0, 140), at: f.ingested_at })),
      ];
    }
    currentView = useFacts.length > 0
      ? useFacts.map(f => (f.is_counterexample ? `[反例] ${f.fact}` : f.fact)).join(' | ')
      : `No active scoped evidence yet for topic "${topic}".`;
  }

  const existingRows = await deps.engine.executeRaw<Record<string, unknown>>(
    `SELECT * FROM internal_mental_models WHERE source_id = $1 AND scope_tag = $2 AND topic = $3 LIMIT 1`,
    [scope.sourceId, scope.scopeTag, topic],
  );
  const existing = existingRows[0] ? rowToMentalModel(existingRows[0]) : null;
  const previousVersion = existing?.version ?? 0;
  const nextVersion = previousVersion + 1;
  const modelId = existing?.id ?? randomUUID();

  const priorView = existing
    ? (currentView !== existing.current_view ? existing.current_view : existing.prior_view)
    : (typeof body.prior_view === 'string' ? body.prior_view.trim() : '');

  const mergedCausal = existing && body.replace_causal_links !== true
    ? [...new Map([...existing.causal_links, ...causalLinks].map(l => [`${l.ref}:${l.kind}`, l])).values()]
    : causalLinks;

  const finalValidity = validityBoundary || existing?.validity_boundary || '';
  const finalInvalidation = invalidationConditions.length > 0
    ? invalidationConditions
    : (existing?.invalidation_conditions ?? []);

  if (!existing) {
    await deps.engine.executeRaw(
      `INSERT INTO internal_mental_models (
         id, source_id, scope_tag, domain, subject_id, account_id, peer_id, visibility,
         topic, prior_view, current_view, causal_links, supporting_refs, counterexample_refs,
         validity_boundary, invalidation_conditions, version, stale, stale_reason, created_at, updated_at
       ) VALUES (
         $1::uuid, $2, $3, $4, $5, $6, $7, $8,
         $9, $10, $11, $12::text::jsonb, $13::text::jsonb, $14::text::jsonb,
         $15, $16::text::jsonb, $17, false, NULL, now(), now()
       )`,
      [
        modelId, scope.sourceId, scope.scopeTag, scope.domain, scope.subjectId,
        scope.accountId ?? null, scope.peerId ?? null, scope.visibility,
        topic, priorView, currentView,
        JSON.stringify(mergedCausal),
        JSON.stringify(supportingRefs),
        JSON.stringify(counterexampleRefs),
        finalValidity,
        JSON.stringify(finalInvalidation),
        nextVersion,
      ],
    );
  } else {
    await deps.engine.executeRaw(
      `UPDATE internal_mental_models
          SET prior_view = $4,
              current_view = $5,
              causal_links = $6::text::jsonb,
              supporting_refs = $7::text::jsonb,
              counterexample_refs = $8::text::jsonb,
              validity_boundary = $9,
              invalidation_conditions = $10::text::jsonb,
              version = $11,
              stale = false,
              stale_reason = NULL,
              updated_at = now()
        WHERE id = $1::uuid AND source_id = $2 AND scope_tag = $3`,
      [
        modelId, scope.sourceId, scope.scopeTag,
        priorView, currentView,
        JSON.stringify(mergedCausal),
        JSON.stringify(supportingRefs),
        JSON.stringify(counterexampleRefs),
        finalValidity,
        JSON.stringify(finalInvalidation),
        nextVersion,
      ],
    );
  }

  await deps.engine.executeRaw(
    `INSERT INTO internal_mental_model_versions (
       model_id, source_id, scope_tag, topic, version, prior_view, current_view,
       causal_links, supporting_refs, counterexample_refs, validity_boundary,
       invalidation_conditions, trigger_event, recorded_at
     ) VALUES (
       $1::uuid, $2, $3, $4, $5, $6, $7,
       $8::text::jsonb, $9::text::jsonb, $10::text::jsonb, $11,
       $12::text::jsonb, $13, now()
     )`,
    [
      modelId, scope.sourceId, scope.scopeTag, topic, nextVersion, priorView, currentView,
      JSON.stringify(mergedCausal),
      JSON.stringify(supportingRefs),
      JSON.stringify(counterexampleRefs),
      finalValidity,
      JSON.stringify(finalInvalidation),
      triggerEvent,
    ],
  );

  const [saved] = await deps.engine.executeRaw<Record<string, unknown>>(
    `SELECT * FROM internal_mental_models WHERE id = $1::uuid AND source_id = $2 AND scope_tag = $3 LIMIT 1`,
    [modelId, scope.sourceId, scope.scopeTag],
  );
  return {
    status: 200,
    body: {
      ok: true,
      api_version: 1,
      refreshed: true,
      previous_version: previousVersion,
      model: rowToMentalModel(saved!),
    },
  };
}
