/**
 * Phase 2 Three-Layer Progressive Disclosure (L0 / L1 / L2) + Same-Window Skill Index.
 *
 * Inspired by claude-mem, OpenViking, and Harness²:
 *   - L0 (`POST /internal/v1/memories/index`): ultra-compact directory under a
 *     strict token budget; prioritizes counterexamples & authority-whitelist
 *     items; optionally bundles matching ACTIVE skills (filters deprecated,
 *     disabled, expired, deleted, and out-of-scope skills).
 *   - L1 (`POST /internal/v1/memories/expand`, level="L1"): anchor context
 *     expanding timeline neighbors, causal links, temporal edges, and counterexamples.
 *   - L2 (`POST /internal/v1/memories/expand`, level="L2"): full original text,
 *     provenance, versions, parent lineage, and skill asset/dependency manifests.
 */

import { existsSync, readFileSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';
import type { BrainEngine } from '../core/engine.ts';
import type { GBrainConfig } from '../core/config.ts';
import { OperationError, opError } from '../core/ops/contract.ts';
import { loadSkillTriggerIndex } from '../core/skill-trigger-index.ts';
import { parseSkillFrontmatter } from '../core/skill-frontmatter.ts';
import { parseKnownAsOf, readPageAtTime } from '../core/belief/page-at-time.ts';
import { withEngineScope } from '../core/engine-scope.ts';
import { ensureInternalCognitiveSchema } from './schema.ts';
import {
  accountPrivateRefMatchesScope,
  agentPrivateRefMatchesSubject,
  isAccountPrivateSlug,
  isAgentPrivateSlug,
  isRestrictedPrivateSlug,
  pageVisibleInScope,
  parseScopeTag,
  scopeTagEquals,
  validateScope,
} from './scope.ts';
import { tokenOverlapScore } from './reconcile.ts';
import { parseTemporalIntent } from './temporal-zh.ts';
import {
  loadScopedFactsBiTemporal,
  loadScopedTemporalEdges,
  parseOptionalIso,
  type ProjectedBiTemporalFact,
} from './bitemporal.ts';
import {
  HISTORICAL_VERIFICATION_NOTICE,
  type NormalizedScope,
} from './types.ts';

const INACTIVE_SKILL_STATUSES = new Set(['disabled', 'deprecated', 'inactive', 'revoked', 'expired', 'archived']);
const SAFE_SKILL_NAME_RE = /^[a-zA-Z0-9._-]+$/;

function resolveTrustedSkillsDir(deps: { config: GBrainConfig; skillsDir?: string }): string | undefined {
  if (deps.skillsDir && deps.skillsDir.trim()) return deps.skillsDir.trim();
  const configRec = deps.config as unknown as Record<string, unknown>;
  if (typeof configRec.skillsDir === 'string' && configRec.skillsDir.trim()) return configRec.skillsDir.trim();
  const envDir = process.env.GBRAIN_INTERNAL_SKILLS_DIR?.trim();
  return envDir || undefined;
}

function mergeSkillMeta(rawFlags: Record<string, unknown>, parsed: unknown): Record<string, unknown> {
  const merged: Record<string, unknown> = { ...rawFlags };
  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
    for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
      if (v !== undefined) merged[k] = v;
    }
  }
  return merged;
}

function buildSkillEntryFromDir(
  skillsDir: string,
  skillName: string,
  scope: NormalizedScope,
  triggersFallback: string[] = [],
): CompactSkillIndexEntry | null {
  if (!SAFE_SKILL_NAME_RE.test(skillName) || skillName.includes('..')) return null;
  const rootAbs = resolve(skillsDir);
  const absMd = resolve(rootAbs, skillName, 'SKILL.md');
  if (!absMd.startsWith(rootAbs + sep) || !existsSync(absMd)) return null;
  let meta: Record<string, unknown> = {};
  try {
    const rawMd = readFileSync(absMd, 'utf8');
    const parsed = parseSkillFrontmatter(rawMd);
    const rawFlags = parseRawSkillFrontmatterFlags(rawMd);
    meta = mergeSkillMeta(rawFlags, parsed);
  } catch {
    return null;
  }
  if (!isSkillMetaActiveAndVisible(meta, scope)) return null;
  const triggers = [...new Set([...parseStringArr(meta.triggers), ...triggersFallback])].slice(0, 8);
  const entry: CompactSkillIndexEntry = {
    id: `skill:${skillName}`,
    name: skillName,
    version: String(meta.version ?? '1'),
    status: 'active',
    triggers,
    dependencies: parseStringArr(meta.requires ?? meta.dependencies).slice(0, 8),
    summary: truncateLine(String(meta.description ?? triggers[0] ?? skillName), 120),
    estimated_tokens: 0,
    source: 'host_skill_dir',
    score: 0.1,
  };
  entry.estimated_tokens = estimateTokens(entry);
  return entry;
}

/**
 * Exact-name lookup for an active skill without any `LIMIT 20` truncation.
 * Only inspects DB `shared_skill_heads` and the trusted server-side `skillsDir`.
 */
export async function findActiveSkillByName(
  engine: BrainEngine,
  config: GBrainConfig,
  scope: NormalizedScope,
  skillName: string,
  trustedSkillsDir?: string,
): Promise<CompactSkillIndexEntry | null> {
  const cleanName = skillName.trim();
  if (!cleanName || !SAFE_SKILL_NAME_RE.test(cleanName) || cleanName.includes('..')) return null;

  try {
    const rows = await engine.executeRaw<Record<string, unknown>>(
      `SELECT pack_id, name, revision, metadata, deleted, updated_at
         FROM shared_skill_heads
        WHERE source_id = $1 AND name = $2 AND deleted = false
        LIMIT 1`,
      [scope.sourceId, cleanName],
    );
    const r = rows[0];
    if (r && r.deleted !== true) {
      const meta = parseJsonObj(r.metadata);
      if (!isSkillMetaActiveAndVisible(meta, scope)) return null;
      const triggers = parseStringArr(meta.triggers);
      const entry: CompactSkillIndexEntry = {
        id: `skill:${cleanName}`,
        name: cleanName,
        version: String(meta.version ?? r.revision ?? '1'),
        status: 'active',
        triggers: triggers.slice(0, 8),
        dependencies: parseStringArr(meta.requirements ?? meta.dependencies).slice(0, 8),
        summary: truncateLine(String(meta.description ?? meta.summary ?? cleanName), 120),
        estimated_tokens: 0,
        source: 'shared_skill_heads',
        score: 1.0,
      };
      entry.estimated_tokens = estimateTokens(entry);
      return entry;
    }
  } catch {
    // Table may not exist on minimal brains.
  }

  const effectiveDir = resolveTrustedSkillsDir({ config, skillsDir: trustedSkillsDir });
  if (effectiveDir && existsSync(effectiveDir)) {
    return buildSkillEntryFromDir(effectiveDir, cleanName, scope);
  }
  return null;
}

function nonEmptyString(value: unknown): string | undefined {
  return typeof value === 'string' && value.trim().length > 0 ? value.trim() : undefined;
}

function estimateTokens(value: unknown): number {
  const s = typeof value === 'string' ? value : JSON.stringify(value);
  return Math.max(1, Math.ceil(Buffer.byteLength(s, 'utf8') / 3.5));
}

function parseJsonObj(raw: unknown): Record<string, unknown> {
  if (!raw) return {};
  if (typeof raw === 'string') {
    try {
      const p = JSON.parse(raw);
      return p && typeof p === 'object' && !Array.isArray(p) ? p as Record<string, unknown> : {};
    } catch {
      return {};
    }
  }
  return typeof raw === 'object' && !Array.isArray(raw) ? raw as Record<string, unknown> : {};
}

function parseStringArr(raw: unknown): string[] {
  return Array.isArray(raw) ? raw.filter((v): v is string => typeof v === 'string' && v.trim().length > 0).map(v => v.trim()) : [];
}

function truncateLine(text: string, maxLen = 140): string {
  const oneLine = text.replace(/\s+/g, ' ').trim();
  return oneLine.length <= maxLen ? oneLine : `${oneLine.slice(0, maxLen - 1)}…`;
}

export interface CompactSkillIndexEntry {
  id: string;
  name: string;
  version: string;
  status: 'active';
  triggers: string[];
  dependencies: string[];
  summary: string;
  estimated_tokens: number;
  source: 'shared_skill_heads' | 'host_skill_dir';
  score: number;
}

function isSkillMetaActiveAndVisible(meta: Record<string, unknown>, scope: NormalizedScope): boolean {
  if (meta.deprecated === true || meta.disabled === true || meta.enabled === false) return false;
  if (meta.version_valid === false) return false;
  const status = typeof meta.status === 'string' ? meta.status.trim().toLowerCase() : 'active';
  if (INACTIVE_SKILL_STATUSES.has(status)) return false;
  if (typeof meta.expires_at === 'string' && Number.isFinite(Date.parse(meta.expires_at))) {
    if (Date.parse(meta.expires_at) <= Date.now()) return false;
  }

  const rawScopeTag = nonEmptyString(meta.scope_tag ?? meta.gbrain_scope_tag);
  const rawOwnerSubject = nonEmptyString(meta.owner_subject_id ?? meta.subject_id ?? meta.owner);
  const rawAccountId = meta.account_id !== undefined && meta.account_id !== null
    ? nonEmptyString(String(meta.account_id))
    : undefined;
  const rawPeerId = nonEmptyString(meta.peer_id);
  const rawDomain = nonEmptyString(meta.domain)?.toLowerCase();
  const rawVis = nonEmptyString(meta.visibility)?.toLowerCase();
  const parsedTag = rawScopeTag ? parseScopeTag(rawScopeTag) : null;

  if (rawScopeTag) {
    if (!parsedTag) return false;
    if (!scopeTagEquals(rawScopeTag, scope)) return false;
  }

  const isPrivateSkill =
    meta.private === true ||
    rawVis === 'private' ||
    Boolean(parsedTag && parsedTag.domain !== 'shared_knowledge') ||
    Boolean((rawOwnerSubject || rawAccountId) && rawVis !== 'world');

  if (!isPrivateSkill) return true;

  // Private skills are strictly fail-closed: caller must be private AND skill must declare valid matching ownership.
  if (scope.visibility !== 'private') return false;
  if (!rawScopeTag && !rawOwnerSubject && !rawAccountId) return false;
  if (rawDomain && rawDomain !== scope.domain) return false;

  if (rawAccountId) {
    if (scope.domain !== 'account_private') return false;
    const acctMatch =
      accountPrivateRefMatchesScope(rawAccountId, scope) ||
      (scope.accountId ?? '').toLowerCase() === rawAccountId.toLowerCase();
    if (!acctMatch) return false;
  }

  if (rawOwnerSubject) {
    if (scope.domain === 'agent_private') {
      if (isAccountPrivateSlug(rawOwnerSubject)) return false;
      const agentMatch =
        agentPrivateRefMatchesSubject(rawOwnerSubject, scope.subjectId) ||
        (isAgentPrivateSlug(scope.subjectId) && agentPrivateRefMatchesSubject(scope.subjectId, rawOwnerSubject));
      if (!agentMatch) return false;
    } else if (scope.domain === 'account_private') {
      if (isAgentPrivateSlug(rawOwnerSubject)) return false;
      const acctMatch =
        accountPrivateRefMatchesScope(rawOwnerSubject, scope) ||
        rawOwnerSubject.toLowerCase() === scope.subjectId.toLowerCase();
      if (!acctMatch) return false;
    } else if (scope.domain === 'user_fact') {
      if (isAgentPrivateSlug(rawOwnerSubject) || isAccountPrivateSlug(rawOwnerSubject)) return false;
      if (rawOwnerSubject.toLowerCase() !== scope.subjectId.toLowerCase()) return false;
    } else if (scope.domain === 'peer_relation') {
      if (isAgentPrivateSlug(rawOwnerSubject) || isAccountPrivateSlug(rawOwnerSubject)) return false;
      if (rawOwnerSubject.toLowerCase() !== scope.subjectId.toLowerCase()) return false;
      if (rawPeerId && rawPeerId.toLowerCase() !== (scope.peerId ?? '').toLowerCase()) return false;
    } else {
      return false;
    }
  }

  return true;
}

function parseRawSkillFrontmatterFlags(rawMarkdown: string): Record<string, unknown> {
  const fmMatch = /^---[ \t]*\r?\n([\s\S]*?)\r?\n---(?=[ \t]*(?:\r?\n|$))/.exec(rawMarkdown);
  if (!fmMatch) return {};
  const flags: Record<string, unknown> = {};
  for (const line of fmMatch[1]!.split(/\r?\n/)) {
    const kv = /^([a-zA-Z0-9_-]+)[ \t]*:[ \t]*(.+)$/.exec(line.trim());
    if (!kv) continue;
    const key = kv[1]!.toLowerCase();
    const val = kv[2]!.trim().replace(/^['"]|['"]$/g, '');
    if (val === 'true') flags[key] = true;
    else if (val === 'false') flags[key] = false;
    else flags[key] = val;
  }
  return flags;
}

export async function findMatchingActiveSkills(
  engine: BrainEngine,
  config: GBrainConfig,
  scope: NormalizedScope,
  query: string,
  opts: { limit?: number; skillsDir?: string } = {},
): Promise<CompactSkillIndexEntry[]> {
  const limit = Math.min(Math.max(1, opts.limit ?? 5), 20);
  const candidates: CompactSkillIndexEntry[] = [];
  const seenNames = new Set<string>();

  // 1. Database-backed `shared_skill_heads` (canonical GBrain skill catalog).
  try {
    const rows = await engine.executeRaw<Record<string, unknown>>(
      `SELECT pack_id, name, revision, metadata, deleted, updated_at
         FROM shared_skill_heads
        WHERE source_id = $1 AND deleted = false
        ORDER BY updated_at DESC
        LIMIT 100`,
      [scope.sourceId],
    );
    for (const r of rows) {
      if (r.deleted === true) continue;
      const meta = parseJsonObj(r.metadata);
      if (!isSkillMetaActiveAndVisible(meta, scope)) continue;
      const name = String(r.name ?? '').trim();
      if (!name || seenNames.has(name.toLowerCase())) continue;
      seenNames.add(name.toLowerCase());
      const triggers = parseStringArr(meta.triggers);
      const dependencies = parseStringArr(meta.requirements ?? meta.dependencies);
      const summary = truncateLine(String(meta.description ?? meta.summary ?? name), 120);
      const matchText = `${name} ${triggers.join(' ')} ${summary}`;
      const score = query.trim() ? tokenOverlapScore(query, matchText) : 0.1;
      if (query.trim() && score < 0.08 && !matchText.toLowerCase().includes(query.trim().toLowerCase())) continue;
      const entry: CompactSkillIndexEntry = {
        id: `skill:${name}`,
        name,
        version: String(meta.version ?? r.revision ?? '1'),
        status: 'active',
        triggers: triggers.slice(0, 8),
        dependencies: dependencies.slice(0, 8),
        summary,
        estimated_tokens: 0,
        source: 'shared_skill_heads',
        score: Math.round(score * 1000) / 1000,
      };
      entry.estimated_tokens = estimateTokens(entry);
      candidates.push(entry);
    }
  } catch {
    // Table may not exist on older minimal brains; degrade silently.
  }

  // 2. Host filesystem `skillsDir` via GBrain's existing `loadSkillTriggerIndex`.
  const configRec = config as unknown as Record<string, unknown>;
  const skillsDir = opts.skillsDir ?? (typeof configRec.skillsDir === 'string'
    ? configRec.skillsDir
    : undefined);
  if (skillsDir && existsSync(skillsDir)) {
    try {
      const deprecated = new Set<string>();
      const triggerEntries = loadSkillTriggerIndex(skillsDir, deprecated);
      const byPath = new Map<string, string[]>();
      for (const te of triggerEntries) {
        if (te.isGStack || deprecated.has(te.skillPath)) continue;
        const arr = byPath.get(te.skillPath) ?? [];
        arr.push(te.trigger);
        byPath.set(te.skillPath, arr);
      }
      for (const [skillPath, triggers] of byPath) {
        const parts = skillPath.split('/');
        const name = parts[1] ?? skillPath;
        if (seenNames.has(name.toLowerCase())) continue;
        const absMd = join(skillsDir, name, 'SKILL.md');
        let meta: Record<string, unknown> = {};
        if (existsSync(absMd)) {
          try {
            const rawMd = readFileSync(absMd, 'utf8');
            const parsed = parseSkillFrontmatter(rawMd);
            const rawFlags = parseRawSkillFrontmatterFlags(rawMd);
            meta = mergeSkillMeta(rawFlags, parsed);
          } catch {
            continue;
          }
        }
        if (!isSkillMetaActiveAndVisible(meta, scope)) continue;
        seenNames.add(name.toLowerCase());
        const summary = truncateLine(String(meta.description ?? triggers[0] ?? name), 120);
        const matchText = `${name} ${triggers.join(' ')} ${summary}`;
        const score = query.trim() ? tokenOverlapScore(query, matchText) : 0.05;
        if (query.trim() && score < 0.08 && !matchText.toLowerCase().includes(query.trim().toLowerCase())) continue;
        const entry: CompactSkillIndexEntry = {
          id: `skill:${name}`,
          name,
          version: String(meta.version ?? '1'),
          status: 'active',
          triggers: [...new Set(triggers)].slice(0, 8),
          dependencies: parseStringArr(meta.requires ?? meta.dependencies).slice(0, 8),
          summary,
          estimated_tokens: 0,
          source: 'host_skill_dir',
          score: Math.round(score * 1000) / 1000,
        };
        entry.estimated_tokens = estimateTokens(entry);
        candidates.push(entry);
      }
    } catch {
      // Skip unreadable local skills dir gracefully.
    }
  }

  candidates.sort((a, b) => b.score - a.score || a.name.localeCompare(b.name));
  return candidates.slice(0, limit);
}

export async function handleMemoryIndex(
  deps: { engine: BrainEngine; config: GBrainConfig; skillsDir?: string },
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  await ensureInternalCognitiveSchema(deps.engine);

  const rawQuery = typeof body.query === 'string' && body.query.trim()
    ? body.query.trim()
    : (typeof body.question === 'string' ? body.question.trim() : '');
  const asOf = parseOptionalIso(body.as_of, 'as_of');
  const knownAsOf = parseOptionalIso(body.known_as_of, 'known_as_of');
  const includeInvalidated = body.include_invalidated === true;
  const includeSkills = body.include_skills !== false;
  const budgetTokens = Math.min(Math.max(80, Math.floor(Number(body.budget_tokens) || 800)), 16_000);
  const maxItems = Math.min(Math.max(1, Math.floor(Number(body.limit) || 40)), 200);

  const temporalWindow = parseTemporalIntent(rawQuery, {
    timezone: body.timezone,
    referenceTime: body.reference_time as Date | string | undefined,
  });
  const semanticQuery = temporalWindow ? temporalWindow.semantic_query : rawQuery;
  const windowSinceUtc = parseOptionalIso(body.since, 'since') ?? (temporalWindow?.since_utc ? new Date(temporalWindow.since_utc) : null);
  const windowUntilUtc = parseOptionalIso(body.until, 'until') ?? (temporalWindow?.until_utc ? new Date(temporalWindow.until_utc) : null);

  const factLimit = temporalWindow?.mode === 'recent_count' && temporalWindow.recent_count
    ? Math.max(maxItems, temporalWindow.recent_count * 2)
    : Math.max(maxItems * 2, 100);

  const scopedFacts = await loadScopedFactsBiTemporal(deps.engine, scope, {
    asOf,
    knownAsOf,
    includeInvalidated,
    includeCold: body.include_cold === true,
    windowSinceUtc,
    windowUntilUtc,
    entity: nonEmptyString(body.entity) ?? null,
    limit: factLimit,
  });

  // Score facts against cleaned semanticQuery (time words stripped).
  // Counterexample & authority pins apply ONLY when a candidate meets minimum relevance
  // so completely unrelated counterexamples never crowd out relevant items under tight budgets.
  // Utility weight gently boosts verified/cited memories and demotes noisy zero-cited items
  // while keeping authority_tier === 'whitelist_non_decaying' at a non-decaying floor.
  const qLower = semanticQuery.toLowerCase();
  const scoredFacts = scopedFacts.map(f => {
    const matchText = `${f.trigger_cue ?? ''} ${f.fact} ${f.entity_slug ?? ''}`;
    const lexical = semanticQuery ? tokenOverlapScore(semanticQuery, matchText) : 0.2;
    const directHit = Boolean(qLower && matchText.toLowerCase().includes(qLower));
    const isRelevant = !semanticQuery || lexical >= 0.08 || directHit;
    const strengthBoost = f.evidence_strength === 'independent' || f.evidence_strength === 'strong' ? 0.15 : 0;
    const counterBoost = f.is_counterexample && isRelevant ? 0.35 : 0;
    const authBoost = f.authority_tier === 'whitelist_non_decaying' && isRelevant ? 0.3 : 0;
    const utilityDelta = f.authority_tier === 'whitelist_non_decaying'
      ? Math.max(0, (f.utility_weight - 1.0) * 0.25)
      : (f.utility_weight - 1.0) * 0.25;
    const total = lexical + (directHit ? 0.15 : 0) + strengthBoost + counterBoost + authBoost + utilityDelta;
    return { fact: f, lexical, isRelevant, score: Math.round(total * 1000) / 1000 };
  });

  scoredFacts.sort((a, b) => {
    const aPinCounter = a.fact.is_counterexample && a.isRelevant ? 1 : 0;
    const bPinCounter = b.fact.is_counterexample && b.isRelevant ? 1 : 0;
    const aPinAuth = a.fact.authority_tier === 'whitelist_non_decaying' && a.isRelevant ? 1 : 0;
    const bPinAuth = b.fact.authority_tier === 'whitelist_non_decaying' && b.isRelevant ? 1 : 0;
    return (bPinCounter - aPinCounter) ||
      (bPinAuth - aPinAuth) ||
      (b.score - a.score) ||
      (Date.parse(b.fact.ingested_at) - Date.parse(a.fact.ingested_at));
  });

  const slicedFacts = temporalWindow?.mode === 'recent_count' && temporalWindow.recent_count
    ? scoredFacts.slice(0, temporalWindow.recent_count)
    : scoredFacts;

  // Compact L0 projection
  type L0Item = {
    id: string;
    raw_id: string;
    kind: string;
    domain: string;
    timestamp: string;
    valid_from: string | null;
    ingested_at: string;
    entity_slug: string | null;
    trigger_cue: string | null;
    summary: string;
    evidence_strength: string;
    is_counterexample: boolean;
    authority_tier: string;
    is_invalidated: boolean;
    lifecycle_state: string;
    shown_count: number;
    cited_count: number;
    independent_verified_count: number;
    utility_weight: number;
    estimated_tokens: number;
    score: number;
  };

  const allL0: L0Item[] = slicedFacts.map(({ fact: f, score }) => {
    const item: L0Item = {
      id: `fact:${f.fact_id}`,
      raw_id: f.fact_id,
      kind: f.kind,
      domain: scope.domain,
      timestamp: f.valid_from ?? f.ingested_at,
      valid_from: f.valid_from,
      ingested_at: f.ingested_at,
      entity_slug: f.entity_slug,
      trigger_cue: f.trigger_cue ? truncateLine(f.trigger_cue, 80) : null,
      summary: truncateLine(f.lesson_summary ?? f.fact, 140),
      evidence_strength: f.evidence_strength,
      is_counterexample: f.is_counterexample,
      authority_tier: f.authority_tier,
      is_invalidated: f.is_invalidated,
      lifecycle_state: f.lifecycle_state,
      shown_count: f.shown_count,
      cited_count: f.cited_count,
      independent_verified_count: f.independent_verified_count,
      utility_weight: f.utility_weight,
      estimated_tokens: 0,
      score,
    };
    item.estimated_tokens = estimateTokens(item);
    return item;
  });

  // Pack active same-window skills first within a bounded sub-budget (max 25% or 250 tokens).
  // ONLY uses trusted server-side skillsDir (never accepts body.skills_dir from callers).
  const trustedSkillsDir = resolveTrustedSkillsDir(deps);
  const matchedSkills = includeSkills
    ? await findMatchingActiveSkills(deps.engine, deps.config, scope, semanticQuery || rawQuery, {
        limit: Number(body.skill_limit) || 5,
        skillsDir: trustedSkillsDir,
      })
    : [];
  const skillCap = Math.min(250, Math.floor(budgetTokens * 0.25));
  const packedSkills: CompactSkillIndexEntry[] = [];
  let budgetUsed = 0;
  for (const s of matchedSkills) {
    if (budgetUsed + s.estimated_tokens > skillCap && packedSkills.length > 0) continue;
    if (budgetUsed + s.estimated_tokens > budgetTokens) continue;
    packedSkills.push(s);
    budgetUsed += s.estimated_tokens;
  }

  // Pack L0 items under remaining budget (counterexamples & authority whitelist are already at front!).
  const packedItems: L0Item[] = [];
  let droppedCount = 0;
  for (const item of allL0) {
    if (packedItems.length >= maxItems) { droppedCount++; continue; }
    if (budgetUsed + item.estimated_tokens > budgetTokens) {
      droppedCount++;
      continue;
    }
    packedItems.push(item);
    budgetUsed += item.estimated_tokens;
  }

  return {
    status: 200,
    body: {
      ok: true,
      api_version: 1,
      disclosure_level: 'L0',
      source_id: scope.sourceId,
      scope_domain: scope.domain,
      items: packedItems,
      skills: packedSkills,
      total: packedItems.length,
      budget_tokens: budgetTokens,
      budget_used: budgetUsed,
      dropped_count: droppedCount,
      temporal_window: temporalWindow,
      verification_notice: HISTORICAL_VERIFICATION_NOTICE,
      meta: { temporal_window: temporalWindow, degraded_reasons: [] },
    },
  };
}

async function expandPageItem(
  deps: { engine: BrainEngine; config: GBrainConfig },
  scope: NormalizedScope,
  slug: string,
  level: 'L1' | 'L2',
  opts: { asOf: Date | null; knownAsOf: Date | null; includeInvalidated: boolean },
): Promise<Record<string, unknown> | null> {
  if (scope.domain === 'shared_knowledge' && isRestrictedPrivateSlug(slug)) return null;
  const pRows = await deps.engine.executeRaw<Record<string, unknown>>(
    `SELECT p.slug, p.title, p.type, p.frontmatter, p.compiled_truth, p.timeline,
            p.created_at, p.updated_at, p.page_readers, wp.withdrawn_at
       FROM pages p
       LEFT JOIN internal_withdrawn_pages wp ON wp.source_id = p.source_id AND wp.slug = p.slug
      WHERE p.source_id = $1 AND p.slug = $2 AND p.deleted_at IS NULL
      LIMIT 1`,
    [scope.sourceId, slug],
  );
  if (pRows.length === 0) return null;
  const pr = pRows[0]!;
  const readers = Array.isArray(pr.page_readers) ? pr.page_readers : null;
  if (readers && readers.length > 0 && scope.visibility === 'world') return null;

  const withdrawnAt = pr.withdrawn_at ? new Date(String(pr.withdrawn_at)) : null;
  if (withdrawnAt && !opts.includeInvalidated) {
    const beforeWithdrawal = Boolean(opts.knownAsOf && opts.knownAsOf.getTime() < withdrawnAt.getTime());
    if (!beforeWithdrawal) return null;
  }

  let title: unknown = pr.title ?? slug;
  let pageType: unknown = pr.type ?? 'note';
  let fm = parseJsonObj(pr.frontmatter);
  let fullBody = `${String(pr.compiled_truth ?? '')}\n${String(pr.timeline ?? '')}`.trim();
  let createdAt: unknown = pr.created_at;
  let updatedAt: unknown = pr.updated_at;

  if (opts.knownAsOf) {
    // Strictly read historical snapshot via readPageAtTime — NEVER leak latest compiled_truth!
    let pageAtTime;
    try {
      pageAtTime = await readPageAtTime(deps.engine, {
        sourceId: scope.sourceId,
        slug,
        at: parseKnownAsOf(opts.knownAsOf.toISOString()),
        history: false,
        withBodies: true,
      });
    } catch (err) {
      if (err instanceof OperationError && (err.code === 'invalid_params' || err.code === 'clock_mismatch')) {
        throw err;
      }
      return null;
    }
    const current = pageAtTime.current;
    if (!current || current.deleted || !current.page) return null;
    const histFm = current.page.frontmatter ?? {};
    if (!pageVisibleInScope(scope, {
      source_id: scope.sourceId,
      slug,
      visibility: current.event.visibility,
      frontmatter: histFm,
    })) {
      return null;
    }
    title = current.page.title ?? slug;
    pageType = current.page.type ?? 'note';
    fm = histFm;
    fullBody = `${current.page.compiled_truth ?? ''}\n${current.page.timeline ?? ''}`.trim();
    createdAt = current.event.recorded_at;
    updatedAt = current.event.recorded_at;
  } else if (!pageVisibleInScope(scope, { source_id: scope.sourceId, slug, frontmatter: fm })) {
    return null;
  }

  const edges = await loadScopedTemporalEdges(deps.engine, scope, {
    asOf: opts.asOf, knownAsOf: opts.knownAsOf, includeInvalidated: opts.includeInvalidated, ref: slug, limit: 20,
  });
  const entry: Record<string, unknown> = {
    id: `page:${slug}`,
    kind: 'page',
    level,
    anchor: {
      slug,
      title,
      type: pageType,
      summary: truncateLine(fullBody, 200),
      created_at: createdAt,
      updated_at: updatedAt,
    },
    causal_chain: { temporal_edges: edges },
  };
  if (level === 'L2') {
    entry.full_content = fullBody;
    entry.frontmatter = fm;
  }
  return entry;
}

async function expandModelItem(
  engine: BrainEngine,
  scope: NormalizedScope,
  key: string,
  level: 'L1' | 'L2',
  knownAsOf: Date | null,
): Promise<Record<string, unknown> | null> {
  const mRows = /^[0-9a-f-]{36}$/i.test(key)
    ? await engine.executeRaw<Record<string, unknown>>(
        `SELECT * FROM internal_mental_models WHERE source_id = $1 AND scope_tag = $2 AND id = $3::uuid LIMIT 1`,
        [scope.sourceId, scope.scopeTag, key],
      )
    : await engine.executeRaw<Record<string, unknown>>(
        `SELECT * FROM internal_mental_models WHERE source_id = $1 AND scope_tag = $2 AND topic = $3 LIMIT 1`,
        [scope.sourceId, scope.scopeTag, key],
      );
  if (mRows.length === 0) return null;
  const m = mRows[0]!;
  const parseArr = (raw: unknown) =>
    typeof raw === 'string' ? (() => { try { return JSON.parse(raw); } catch { return []; } })() : (raw ?? []);

  if (knownAsOf) {
    // Strictly load the version recorded at or before known_as_of — NEVER leak future versions!
    const vRows = await engine.executeRaw<Record<string, unknown>>(
      `SELECT version, prior_view, current_view, causal_links, supporting_refs,
              counterexample_refs, validity_boundary, invalidation_conditions, trigger_event, recorded_at
         FROM internal_mental_model_versions
        WHERE model_id = $1::uuid AND source_id = $2 AND scope_tag = $3
          AND recorded_at <= $4::timestamptz
        ORDER BY version DESC
        LIMIT 1`,
      [m.id, scope.sourceId, scope.scopeTag, knownAsOf.toISOString()],
    );
    if (vRows.length === 0) return null;
    const v = vRows[0]!;
    const entry: Record<string, unknown> = {
      id: `model:${String(m.id)}`,
      kind: 'mental_model',
      level,
      topic: m.topic,
      prior_view: v.prior_view,
      current_view: v.current_view,
      causal_links: parseArr(v.causal_links),
      counterexample_refs: parseArr(v.counterexample_refs),
      stale: false,
      version: Number(v.version ?? 1),
      recorded_at: v.recorded_at,
    };
    if (level === 'L2') {
      entry.supporting_refs = parseArr(v.supporting_refs);
      entry.validity_boundary = v.validity_boundary;
      entry.invalidation_conditions = parseArr(v.invalidation_conditions);
      entry.versions = await engine.executeRaw(
        `SELECT version, prior_view, current_view, trigger_event, recorded_at
           FROM internal_mental_model_versions
          WHERE model_id = $1::uuid AND source_id = $2 AND scope_tag = $3
            AND recorded_at <= $4::timestamptz
          ORDER BY version DESC LIMIT 20`,
        [m.id, scope.sourceId, scope.scopeTag, knownAsOf.toISOString()],
      );
    }
    return entry;
  }

  const entry: Record<string, unknown> = {
    id: `model:${String(m.id)}`,
    kind: 'mental_model',
    level,
    topic: m.topic,
    prior_view: m.prior_view,
    current_view: m.current_view,
    causal_links: parseArr(m.causal_links),
    counterexample_refs: parseArr(m.counterexample_refs),
    stale: m.stale === true,
    version: Number(m.version ?? 1),
  };
  if (level === 'L2') {
    entry.supporting_refs = parseArr(m.supporting_refs);
    entry.validity_boundary = m.validity_boundary;
    entry.invalidation_conditions = parseArr(m.invalidation_conditions);
    entry.versions = await engine.executeRaw(
      `SELECT version, prior_view, current_view, trigger_event, recorded_at
         FROM internal_mental_model_versions
        WHERE model_id = $1::uuid AND source_id = $2 AND scope_tag = $3
        ORDER BY version DESC LIMIT 20`,
      [m.id, scope.sourceId, scope.scopeTag],
    );
  }
  return entry;
}

export async function handleMemoryExpand(
  deps: { engine: BrainEngine; config: GBrainConfig; skillsDir?: string },
  body: Record<string, unknown>,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const scope = validateScope(body.scope, nonEmptyString(body.source_id) ?? 'default');
  await ensureInternalCognitiveSchema(deps.engine);
  const rawIds = Array.isArray(body.ids) ? body.ids.filter((v): v is string => typeof v === 'string' && v.trim().length > 0).map(v => v.trim()) : [];
  if (rawIds.length === 0 || rawIds.length > 50) {
    throw opError('invalid_params', 'ids must be a non-empty array of 1..50 memory identifiers.', 'Pass ids like ["fact:12", "page:notes/x", "skill:foo"].');
  }
  const level = body.level === 'L2' || body.disclosure_level === 'L2' ? 'L2' : 'L1';
  const asOf = parseOptionalIso(body.as_of, 'as_of');
  const knownAsOf = parseOptionalIso(body.known_as_of, 'known_as_of');
  const includeInvalidated = body.include_invalidated === true;
  const timelineSize = Math.min(Math.max(1, Math.floor(Number(body.timeline_window_size) || 3)), 10);

  const allScopedFacts = await loadScopedFactsBiTemporal(deps.engine, scope, {
    asOf,
    knownAsOf,
    includeInvalidated: true, // Need full timeline to resolve supersession chains safely
    includeCold: true, // Direct ID expansion always recovers cold-archived facts for verification
    limit: 500,
  });
  const factById = new Map<string, ProjectedBiTemporalFact>(allScopedFacts.map(f => [f.fact_id, f]));

  const items: Array<Record<string, unknown>> = [];
  let deniedCount = 0;

  for (const rawId of rawIds) {
    if (rawId.startsWith('fact:') || /^\d+$/.test(rawId)) {
      const fid = rawId.startsWith('fact:') ? rawId.slice(5) : rawId;
      const anchor = factById.get(fid);
      if (!anchor) { deniedCount++; continue; }
      if (!includeInvalidated && !asOf && !knownAsOf && anchor.is_invalidated) { deniedCount++; continue; }
      const sameScope = allScopedFacts.filter(f =>
        f.fact_id !== fid &&
        (includeInvalidated || !f.is_invalidated) &&
        (anchor.entity_slug ? f.entity_slug?.toLowerCase() === anchor.entity_slug.toLowerCase() : true),
      );
      const anchorMs = Date.parse(anchor.valid_from ?? anchor.ingested_at);
      const before = sameScope
        .filter(f => Date.parse(f.valid_from ?? f.ingested_at) <= anchorMs)
        .sort((a, b) => Date.parse(b.valid_from ?? b.ingested_at) - Date.parse(a.valid_from ?? a.ingested_at))
        .slice(0, timelineSize);
      const after = sameScope
        .filter(f => Date.parse(f.valid_from ?? f.ingested_at) > anchorMs)
        .sort((a, b) => Date.parse(a.valid_from ?? a.ingested_at) - Date.parse(b.valid_from ?? b.ingested_at))
        .slice(0, timelineSize);
      const counterexamples = sameScope.filter(f => f.is_counterexample || f.kind === 'correction').slice(0, 5);
      const edges = await loadScopedTemporalEdges(deps.engine, scope, {
        asOf, knownAsOf, includeInvalidated, ref: anchor.entity_slug ?? `fact:${fid}`, limit: 20,
      });

      const entry: Record<string, unknown> = {
        id: `fact:${fid}`,
        kind: 'fact',
        level,
        anchor: {
          fact_id: fid,
          entity_slug: anchor.entity_slug,
          trigger_cue: anchor.trigger_cue,
          summary: level === 'L2' ? anchor.fact : truncateLine(anchor.fact, 200),
          valid_from: anchor.valid_from,
          valid_until: anchor.valid_until,
          invalid_at: anchor.invalid_at,
          ingested_at: anchor.ingested_at,
          superseded_by: anchor.superseded_by,
          is_invalidated: anchor.is_invalidated,
          is_counterexample: anchor.is_counterexample,
          authority_tier: anchor.authority_tier,
        },
        timeline_before: before.map(f => ({ id: `fact:${f.fact_id}`, summary: truncateLine(f.fact, 120), at: f.valid_from ?? f.ingested_at })),
        timeline_after: after.map(f => ({ id: `fact:${f.fact_id}`, summary: truncateLine(f.fact, 120), at: f.valid_from ?? f.ingested_at })),
        causal_chain: {
          superseded_ids: anchor.superseded_ids,
          superseded_by: anchor.superseded_by,
          temporal_edges: edges,
        },
        counterexamples: counterexamples.map(f => ({ id: `fact:${f.fact_id}`, summary: truncateLine(f.fact, 140), at: f.ingested_at })),
      };
      if (level === 'L2') {
        entry.full_content = anchor.fact;
        entry.provenance = anchor.provenance;
        entry.parent_refs = { fact_ids: anchor.parent_fact_ids, slugs: anchor.parent_slugs };
        entry.evidence_strength = anchor.evidence_strength;
        entry.authority_category = anchor.authority_category;
        entry.reconcile_action = anchor.reconcile_action;
      }
      items.push(entry);
      continue;
    }

    if (rawId.startsWith('page:')) {
      const entry = await expandPageItem(deps, scope, rawId.slice(5), level, { asOf, knownAsOf, includeInvalidated });
      if (!entry) { deniedCount++; continue; }
      items.push(entry);
      continue;
    }

    if (rawId.startsWith('model:')) {
      const entry = await expandModelItem(deps.engine, scope, rawId.slice(6), level, knownAsOf);
      if (!entry) { deniedCount++; continue; }
      items.push(entry);
      continue;
    }

    if (rawId.startsWith('skill:')) {
      const skillName = rawId.slice(6);
      const hit = await findActiveSkillByName(deps.engine, deps.config, scope, skillName, resolveTrustedSkillsDir(deps));
      if (!hit) { deniedCount++; continue; }
      const entry: Record<string, unknown> = { ...hit, level };
      if (level === 'L2' && hit.source === 'shared_skill_heads') {
        const revRows = await withEngineScope(deps.engine, () => deps.engine.executeRaw<Record<string, unknown>>(
          `SELECT files, metadata, revision FROM shared_skill_revisions
            WHERE source_id = $1 AND name = $2 ORDER BY created_at DESC LIMIT 1`,
          [scope.sourceId, skillName],
        ).catch(() => []));
        if (revRows[0]) {
          entry.revision = revRows[0].revision;
          entry.files = revRows[0].files;
          entry.metadata = revRows[0].metadata;
        }
      }
      items.push(entry);
      continue;
    }

    deniedCount++;
  }

  if (items.length === 0 && deniedCount > 0) {
    throw opError('scope_denied', 'All requested memory identifiers are missing or outside caller scope.', 'Expand only identifiers returned in your own 5D scope.');
  }

  return {
    status: 200,
    body: {
      ok: true,
      api_version: 1,
      disclosure_level: level,
      source_id: scope.sourceId,
      items,
      total: items.length,
      denied_count: deniedCount,
      verification_notice: HISTORICAL_VERIFICATION_NOTICE,
    },
  };
}
