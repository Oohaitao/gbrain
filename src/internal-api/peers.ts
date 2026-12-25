/**
 * Phase 3 Symmetric Peer Representation (`owner` / `self` / `peer`).
 *
 * Inspired by Honcho's symmetric peer modeling:
 *   - Uses a single symmetric schema for Owner (long-term preferences & red lines),
 *     Self (own capabilities & weaknesses), and Peers (counterparty boundaries,
 *     collaboration agreements, reliability evidence & invalidation conditions).
 *   - Strict participant & provenance rules:
 *     * `peer_role === 'self'` MUST target caller's own `subject_id` (prevents
 *       rewriting a peer's experience as one's own).
 *     * `peer_relation` scopes use case-insensitive symmetric `scope_tag`
 *       (`a|b`), so A<->B share read access while third party C and
 *       `shared_knowledge` see strictly zero records.
 *     * Every cited ref (`supporting_refs`, `counterexample_refs`,
 *       `reliability_evidence[].ref`) is verified via `assertRefsWithinScope`.
 *   - Preserves immutable version history with `known_as_of` safe reads.
 */

import { randomUUID } from 'node:crypto';
import type { BrainEngine } from '../core/engine.ts';
import { opError } from '../core/ops/contract.ts';
import { ensureInternalCognitiveSchema } from './schema.ts';
import { canonicalAgentPrivateSubject, isRestrictedPrivateSlug, validateScope } from './scope.ts';
import { assertRefsWithinScope } from './mental-models.ts';
import { parseOptionalIso } from './bitemporal.ts';
import {
  PEER_ROLES,
  type NormalizedScope,
  type PeerProfileRecord,
  type PeerReliabilityEvidence,
  type PeerRole,
} from './types.ts';

function nonEmptyString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : undefined;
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

function normalizeStrList(raw: unknown): string[] {
  if (!Array.isArray(raw)) return [];
  return [...new Set(raw.filter((v): v is string => typeof v === 'string' && v.trim().length > 0).map(v => v.trim()))];
}

function normalizeReliabilityEvidence(raw: unknown): PeerReliabilityEvidence[] {
  if (!Array.isArray(raw)) return [];
  const validOutcomes = new Set(['supported', 'refuted', 'inconclusive']);
  const out: PeerReliabilityEvidence[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue;
    const rec = item as Record<string, unknown>;
    const ref = nonEmptyString(rec.ref);
    const note = nonEmptyString(rec.note) ?? '';
    if (!ref) continue;
    const outcomeRaw = typeof rec.outcome === 'string' ? rec.outcome.trim().toLowerCase() : 'inconclusive';
    out.push({
      ref,
      outcome: (validOutcomes.has(outcomeRaw) ? outcomeRaw : 'inconclusive') as PeerReliabilityEvidence['outcome'],
      note,
      ...(typeof rec.at === 'string' && rec.at.trim() ? { at: rec.at.trim() } : {}),
    });
  }
  return out;
}

function rowToPeerProfile(row: Record<string, unknown>): PeerProfileRecord {
  return {
    id: String(row.id),
    source_id: String(row.source_id),
    scope_tag: String(row.scope_tag),
    domain: String(row.domain) as PeerProfileRecord['domain'],
    subject_id: String(row.subject_id),
    authored_by: String(row.subject_id),
    peer_id: String(row.peer_id),
    peer_role: String(row.peer_role) as PeerRole,
    visibility: String(row.visibility) as PeerProfileRecord['visibility'],
    summary: String(row.summary ?? ''),
    preferences: parseJsonArr<string>(row.preferences),
    red_lines: parseJsonArr<string>(row.red_lines),
    capabilities: parseJsonArr<string>(row.capabilities),
    weaknesses: parseJsonArr<string>(row.weaknesses),
    collaboration_agreements: parseJsonArr<string>(row.collaboration_agreements),
    reliability_evidence: parseJsonArr<PeerReliabilityEvidence>(row.reliability_evidence),
    invalidation_conditions: parseJsonArr<string>(row.invalidation_conditions),
    supporting_refs: parseJsonArr<string>(row.supporting_refs),
    counterexample_refs: parseJsonArr<string>(row.counterexample_refs),
    version: Number(row.version ?? 1),
    stale: row.stale === true,
    stale_reason: typeof row.stale_reason === 'string' ? row.stale_reason : null,
    created_at: toIso(row.created_at),
    updated_at: toIso(row.updated_at),
  };
}

function resolveAndValidatePeerTarget(
  scope: NormalizedScope,
  rawRole: unknown,
  rawPeerId: unknown,
): { peerRole: PeerRole; targetPeerId: string } {
  const defaultRole: PeerRole = scope.domain === 'peer_relation' ? 'peer' : 'self';
  const roleStr = typeof rawRole === 'string' && rawRole.trim() ? rawRole.trim().toLowerCase() : defaultRole;
  if (!(PEER_ROLES as readonly string[]).includes(roleStr)) {
    throw opError('invalid_params', `peer_role must be one of: ${PEER_ROLES.join(', ')}.`, 'Pass owner, self, or peer.');
  }
  const peerRole = roleStr as PeerRole;
  const suppliedPeer = nonEmptyString(rawPeerId);

  if (peerRole === 'self') {
    const targetPeerId = suppliedPeer ?? scope.subjectId;
    if (canonicalAgentPrivateSubject(targetPeerId) !== canonicalAgentPrivateSubject(scope.subjectId)) {
      throw opError(
        'scope_denied',
        `Cannot attribute peer_role "self" profile to foreign peer "${targetPeerId}".`,
        'Use peer_role "peer" with peer_relation scope to model another agent, never rewrite a peer as self.',
      );
    }
    return { peerRole, targetPeerId: canonicalAgentPrivateSubject(scope.subjectId) };
  }

  if (peerRole === 'owner') {
    const targetPeerId = suppliedPeer ?? 'owner';
    if (scope.domain === 'shared_knowledge' && isRestrictedPrivateSlug(targetPeerId)) {
      throw opError('scope_denied', `Cannot write restricted owner profile "${targetPeerId}" under shared_knowledge.`, 'Use a private scope.');
    }
    return { peerRole, targetPeerId };
  }

  // peerRole === 'peer'
  if (scope.domain === 'peer_relation') {
    const targetPeerId = suppliedPeer ?? scope.peerId!;
    const canonicalTarget = canonicalAgentPrivateSubject(targetPeerId);
    const matchesParticipant =
      canonicalTarget === canonicalAgentPrivateSubject(scope.peerId ?? '') ||
      canonicalTarget === canonicalAgentPrivateSubject(scope.subjectId);
    if (!matchesParticipant) {
      throw opError(
        'scope_denied',
        `Target peer "${targetPeerId}" is outside peer_relation (${scope.subjectId} <-> ${scope.peerId}).`,
        'Model only participants declared in the symmetric peer_relation scope.',
      );
    }
    return { peerRole, targetPeerId: canonicalTarget };
  }

  if (!suppliedPeer) {
    throw opError('invalid_params', 'peer_id is required when peer_role is "peer".', 'Pass peer_id or use domain "peer_relation".');
  }
  if (scope.domain === 'shared_knowledge' && isRestrictedPrivateSlug(suppliedPeer)) {
    throw opError('scope_denied', `Restricted peer "${suppliedPeer}" cannot be stored under shared_knowledge.`, 'Use peer_relation with visibility "private".');
  }
  return { peerRole, targetPeerId: suppliedPeer };
}

export async function handlePeerProfileUpsert(
  deps: { engine: BrainEngine },
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  await ensureInternalCognitiveSchema(deps.engine);
  const { peerRole, targetPeerId } = resolveAndValidatePeerTarget(scope, body.peer_role, body.peer_id);

  const summary = typeof body.summary === 'string' ? body.summary.trim() : '';
  const preferences = normalizeStrList(body.preferences);
  const redLines = normalizeStrList(body.red_lines);
  const capabilities = normalizeStrList(body.capabilities);
  const weaknesses = normalizeStrList(body.weaknesses);
  const agreements = normalizeStrList(body.collaboration_agreements);
  const reliabilityEvidence = normalizeReliabilityEvidence(body.reliability_evidence);
  const invalidationConditions = normalizeStrList(body.invalidation_conditions);
  const supportingRefs = normalizeStrList(body.supporting_refs);
  const counterexampleRefs = normalizeStrList(body.counterexample_refs);
  const triggerEvent = nonEmptyString(body.trigger_event) ?? 'manual_upsert';

  // Fail-closed: verify every cited evidence ref belongs to caller's 5D scope.
  await assertRefsWithinScope(deps.engine, scope, [
    ...supportingRefs,
    ...counterexampleRefs,
    ...reliabilityEvidence.map(e => e.ref),
  ]);

  const existingRows = await deps.engine.executeRaw<Record<string, unknown>>(
    `SELECT * FROM internal_peer_profiles
      WHERE source_id = $1 AND LOWER(scope_tag) = LOWER($2)
        AND peer_role = $3 AND LOWER(peer_id) = LOWER($4)
      LIMIT 1`,
    [scope.sourceId, scope.scopeTag, peerRole, targetPeerId],
  );
  const existing = existingRows[0] ? rowToPeerProfile(existingRows[0]) : null;
  const previousVersion = existing?.version ?? 0;
  const nextVersion = previousVersion + 1;
  const profileId = existing?.id ?? randomUUID();

  const merged = {
    summary: summary || existing?.summary || '',
    preferences: preferences.length > 0 ? preferences : (existing?.preferences ?? []),
    redLines: redLines.length > 0 ? redLines : (existing?.red_lines ?? []),
    capabilities: capabilities.length > 0 ? capabilities : (existing?.capabilities ?? []),
    weaknesses: weaknesses.length > 0 ? weaknesses : (existing?.weaknesses ?? []),
    agreements: agreements.length > 0 ? agreements : (existing?.collaboration_agreements ?? []),
    reliabilityEvidence: reliabilityEvidence.length > 0 ? reliabilityEvidence : (existing?.reliability_evidence ?? []),
    invalidationConditions: invalidationConditions.length > 0 ? invalidationConditions : (existing?.invalidation_conditions ?? []),
    supportingRefs: supportingRefs.length > 0 ? supportingRefs : (existing?.supporting_refs ?? []),
    counterexampleRefs: counterexampleRefs.length > 0 ? counterexampleRefs : (existing?.counterexample_refs ?? []),
  };

  if (!existing) {
    await deps.engine.executeRaw(
      `INSERT INTO internal_peer_profiles (
         id, source_id, scope_tag, domain, subject_id, peer_id, peer_role, visibility,
         summary, preferences, red_lines, capabilities, weaknesses, collaboration_agreements,
         reliability_evidence, invalidation_conditions, supporting_refs, counterexample_refs,
         version, stale, stale_reason, created_at, updated_at
       ) VALUES (
         $1::uuid, $2, $3, $4, $5, $6, $7, $8,
         $9, $10::text::jsonb, $11::text::jsonb, $12::text::jsonb, $13::text::jsonb, $14::text::jsonb,
         $15::text::jsonb, $16::text::jsonb, $17::text::jsonb, $18::text::jsonb,
         $19, false, NULL, now(), now()
       )`,
      [
        profileId, scope.sourceId, scope.scopeTag, scope.domain, scope.subjectId, targetPeerId, peerRole, scope.visibility,
        merged.summary,
        JSON.stringify(merged.preferences),
        JSON.stringify(merged.redLines),
        JSON.stringify(merged.capabilities),
        JSON.stringify(merged.weaknesses),
        JSON.stringify(merged.agreements),
        JSON.stringify(merged.reliabilityEvidence),
        JSON.stringify(merged.invalidationConditions),
        JSON.stringify(merged.supportingRefs),
        JSON.stringify(merged.counterexampleRefs),
        nextVersion,
      ],
    );
  } else {
    await deps.engine.executeRaw(
      `UPDATE internal_peer_profiles
          SET subject_id = $4,
              summary = $5,
              preferences = $6::text::jsonb,
              red_lines = $7::text::jsonb,
              capabilities = $8::text::jsonb,
              weaknesses = $9::text::jsonb,
              collaboration_agreements = $10::text::jsonb,
              reliability_evidence = $11::text::jsonb,
              invalidation_conditions = $12::text::jsonb,
              supporting_refs = $13::text::jsonb,
              counterexample_refs = $14::text::jsonb,
              version = $15,
              stale = false,
              stale_reason = NULL,
              updated_at = now()
        WHERE id = $1::uuid AND source_id = $2 AND LOWER(scope_tag) = LOWER($3)`,
      [
        profileId, scope.sourceId, scope.scopeTag, scope.subjectId,
        merged.summary,
        JSON.stringify(merged.preferences),
        JSON.stringify(merged.redLines),
        JSON.stringify(merged.capabilities),
        JSON.stringify(merged.weaknesses),
        JSON.stringify(merged.agreements),
        JSON.stringify(merged.reliabilityEvidence),
        JSON.stringify(merged.invalidationConditions),
        JSON.stringify(merged.supportingRefs),
        JSON.stringify(merged.counterexampleRefs),
        nextVersion,
      ],
    );
  }

  await deps.engine.executeRaw(
    `INSERT INTO internal_peer_profile_versions (
       profile_id, source_id, scope_tag, subject_id, peer_id, peer_role, version,
       summary, preferences, red_lines, capabilities, weaknesses, collaboration_agreements,
       reliability_evidence, invalidation_conditions, supporting_refs, counterexample_refs,
       trigger_event, recorded_at
     ) VALUES (
       $1::uuid, $2, $3, $4, $5, $6, $7,
       $8, $9::text::jsonb, $10::text::jsonb, $11::text::jsonb, $12::text::jsonb, $13::text::jsonb,
       $14::text::jsonb, $15::text::jsonb, $16::text::jsonb, $17::text::jsonb,
       $18, now()
     )`,
    [
      profileId, scope.sourceId, scope.scopeTag, scope.subjectId, targetPeerId, peerRole, nextVersion,
      merged.summary,
      JSON.stringify(merged.preferences),
      JSON.stringify(merged.redLines),
      JSON.stringify(merged.capabilities),
      JSON.stringify(merged.weaknesses),
      JSON.stringify(merged.agreements),
      JSON.stringify(merged.reliabilityEvidence),
      JSON.stringify(merged.invalidationConditions),
      JSON.stringify(merged.supportingRefs),
      JSON.stringify(merged.counterexampleRefs),
      triggerEvent,
    ],
  );

  const [saved] = await deps.engine.executeRaw<Record<string, unknown>>(
    `SELECT * FROM internal_peer_profiles WHERE id = $1::uuid AND source_id = $2 AND LOWER(scope_tag) = LOWER($3) LIMIT 1`,
    [profileId, scope.sourceId, scope.scopeTag],
  );

  return {
    status: 200,
    body: {
      ok: true,
      api_version: 1,
      source_id: scope.sourceId,
      previous_version: previousVersion,
      profile: rowToPeerProfile(saved!),
    },
  };
}

export async function handlePeerProfileGet(
  deps: { engine: BrainEngine },
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  await ensureInternalCognitiveSchema(deps.engine);
  const id = nonEmptyString(body.id);
  const peerRole = typeof body.peer_role === 'string' && (PEER_ROLES as readonly string[]).includes(body.peer_role.trim().toLowerCase())
    ? body.peer_role.trim().toLowerCase() as PeerRole
    : undefined;
  const rawPeerId = nonEmptyString(body.peer_id) ?? (scope.domain === 'peer_relation' ? scope.peerId : undefined);
  const peerId = rawPeerId ? canonicalAgentPrivateSubject(rawPeerId) : undefined;
  const knownAsOf = parseOptionalIso(body.known_as_of, 'known_as_of');

  if (!id && !peerId && !peerRole) {
    throw opError('invalid_params', 'Provide id, peer_id, or peer_role to read a peer profile.', 'Pass id or peer_id/peer_role.');
  }

  let rows: Record<string, unknown>[];
  if (id && /^[0-9a-f-]{36}$/i.test(id)) {
    rows = await deps.engine.executeRaw<Record<string, unknown>>(
      `SELECT * FROM internal_peer_profiles WHERE source_id = $1 AND LOWER(scope_tag) = LOWER($2) AND id = $3::uuid LIMIT 1`,
      [scope.sourceId, scope.scopeTag, id],
    );
  } else {
    rows = await deps.engine.executeRaw<Record<string, unknown>>(
      `SELECT * FROM internal_peer_profiles
        WHERE source_id = $1 AND LOWER(scope_tag) = LOWER($2)
          AND ($3::text IS NULL OR peer_role = $3::text)
          AND ($4::text IS NULL OR LOWER(peer_id) = LOWER($4::text))
        ORDER BY updated_at DESC
        LIMIT 1`,
      [scope.sourceId, scope.scopeTag, peerRole ?? null, peerId ?? null],
    );
  }

  if (rows.length === 0) {
    return { status: 200, body: { ok: true, api_version: 1, found: false, source_id: scope.sourceId, profile: null } };
  }

  const baseProfile = rowToPeerProfile(rows[0]!);
  let effectiveProfile = baseProfile;
  if (knownAsOf) {
    const vRows = await deps.engine.executeRaw<Record<string, unknown>>(
      `SELECT * FROM internal_peer_profile_versions
        WHERE profile_id = $1::uuid AND source_id = $2 AND LOWER(scope_tag) = LOWER($3)
          AND recorded_at <= $4::timestamptz
        ORDER BY version DESC
        LIMIT 1`,
      [baseProfile.id, scope.sourceId, scope.scopeTag, knownAsOf.toISOString()],
    );
    if (vRows.length === 0) {
      return { status: 200, body: { ok: true, api_version: 1, found: false, source_id: scope.sourceId, profile: null } };
    }
    const v = vRows[0]!;
    effectiveProfile = {
      ...baseProfile,
      subject_id: String(v.subject_id),
      authored_by: String(v.subject_id),
      summary: String(v.summary ?? ''),
      preferences: parseJsonArr<string>(v.preferences),
      red_lines: parseJsonArr<string>(v.red_lines),
      capabilities: parseJsonArr<string>(v.capabilities),
      weaknesses: parseJsonArr<string>(v.weaknesses),
      collaboration_agreements: parseJsonArr<string>(v.collaboration_agreements),
      reliability_evidence: parseJsonArr<PeerReliabilityEvidence>(v.reliability_evidence),
      invalidation_conditions: parseJsonArr<string>(v.invalidation_conditions),
      supporting_refs: parseJsonArr<string>(v.supporting_refs),
      counterexample_refs: parseJsonArr<string>(v.counterexample_refs),
      version: Number(v.version ?? 1),
      stale: false,
      stale_reason: null,
      updated_at: toIso(v.recorded_at),
    };
  }

  let versions: Array<Record<string, unknown>> | undefined;
  if (body.include_history === true) {
    const vRows = await deps.engine.executeRaw<Record<string, unknown>>(
      `SELECT version, subject_id, summary, preferences, red_lines, capabilities, weaknesses,
              collaboration_agreements, reliability_evidence, invalidation_conditions,
              supporting_refs, counterexample_refs, trigger_event, recorded_at
         FROM internal_peer_profile_versions
        WHERE profile_id = $1::uuid AND source_id = $2 AND LOWER(scope_tag) = LOWER($3)
          AND ($4::timestamptz IS NULL OR recorded_at <= $4::timestamptz)
        ORDER BY version DESC
        LIMIT 50`,
      [baseProfile.id, scope.sourceId, scope.scopeTag, knownAsOf ? knownAsOf.toISOString() : null],
    );
    versions = vRows.map(v => ({
      version: Number(v.version),
      authored_by: String(v.subject_id),
      summary: String(v.summary ?? ''),
      preferences: parseJsonArr<string>(v.preferences),
      red_lines: parseJsonArr<string>(v.red_lines),
      capabilities: parseJsonArr<string>(v.capabilities),
      weaknesses: parseJsonArr<string>(v.weaknesses),
      collaboration_agreements: parseJsonArr<string>(v.collaboration_agreements),
      reliability_evidence: parseJsonArr<PeerReliabilityEvidence>(v.reliability_evidence),
      invalidation_conditions: parseJsonArr<string>(v.invalidation_conditions),
      supporting_refs: parseJsonArr<string>(v.supporting_refs),
      counterexample_refs: parseJsonArr<string>(v.counterexample_refs),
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
      profile: effectiveProfile,
      ...(versions ? { versions } : {}),
    },
  };
}

export async function handlePeerProfileList(
  deps: { engine: BrainEngine },
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  await ensureInternalCognitiveSchema(deps.engine);
  const peerRole = typeof body.peer_role === 'string' && (PEER_ROLES as readonly string[]).includes(body.peer_role.trim().toLowerCase())
    ? body.peer_role.trim().toLowerCase()
    : null;
  const staleOnly = body.stale_only === true;
  const limit = Math.min(Math.max(1, Math.floor(Number(body.limit) || 50)), 100);
  const offset = Math.max(0, Math.floor(Number(body.offset) || 0));

  const rows = await deps.engine.executeRaw<Record<string, unknown>>(
    `SELECT * FROM internal_peer_profiles
      WHERE source_id = $1 AND LOWER(scope_tag) = LOWER($2)
        AND ($3::text IS NULL OR peer_role = $3::text)
        AND ($4::boolean = false OR stale = true)
      ORDER BY updated_at DESC`,
    [scope.sourceId, scope.scopeTag, peerRole, staleOnly],
  );
  const page = rows.slice(offset, offset + limit).map(rowToPeerProfile);
  return {
    status: 200,
    body: {
      ok: true,
      api_version: 1,
      source_id: scope.sourceId,
      scope_domain: scope.domain,
      profiles: page,
      total: rows.length,
      limit,
      offset,
    },
  };
}
