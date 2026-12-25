/**
 * Five-dimension logical isolation, secret screening, and untrusted-content
 * guardrails for the Internal Native Direct API.
 *
 * Security invariants (never relaxed):
 *   1. Every request carries an explicit 5D scope (subject_id, domain, visibility).
 *   2. Domain <-> visibility policy is fail-closed:
 *      - agent_private    -> visibility MUST be 'private', strict subject ownership
 *      - account_private  -> visibility MUST be 'private' + strict account ownership
 *      - shared_knowledge -> visibility MUST be 'world' (never reads/writes private or restricted slugs)
 *      - peer_relation    -> peer_id required
 *      - user_fact        -> 'private' or 'world' (private docs isolated from shared & foreign subjects)
 *   3. Secret scanning runs on EVERY internal write (never bypassed by remote=false).
 *   4. Cross-subject and cross-account records are hard-filtered on reads,
 *      writes, write-receipt checks, pages, belief history, ops/call, and withdrawals.
 */

import { opError } from '../core/ops/contract.ts';
import { applyRedaction, planRedaction, scanText, type RedactionPlan, type SecretFinding } from '../core/secret-scan.ts';
import { stripNul } from '../core/batch-rows.ts';
import { isValidSourceId } from '../core/source-id.ts';
import {
  MEMORY_DOMAINS,
  MEMORY_VISIBILITIES,
  type InternalMemoryScope,
  type InternalSecretMode,
  type InternalSecretsRedacted,
  type MemoryDomain,
  type MemoryVisibility,
  type NormalizedScope,
} from './types.ts';

export const SCOPE_TAG_PREFIX = 'gbrain-scope:v1:';
export const FRONTMATTER_SCOPE_TAG_KEY = 'gbrain_scope_tag';

const AGENT_PRIVATE_ENTITY_RE = /^openmausbot-self-/i;
const OPENMAUSBOT_HASHED_SHARD_RE = /^(openmausbot-self-[a-f0-9]{28})-\d+$/i;
const ACCOUNT_PRIVATE_ENTITY_RE = /(?:^|[/-])account-(\d+)(?:\/|$)|^quant\/equity\/owner-(\d+)(?:\/account-(\d+))?|^alpha-x-.*-owner-(\d+)$|^openmausbot-[a-f0-9]{28}$/i;

export function canonicalAgentPrivateSubject(raw: string): string {
  const lower = raw.trim().toLowerCase();
  const match = OPENMAUSBOT_HASHED_SHARD_RE.exec(lower);
  return match ? match[1]! : lower;
}

export function isAgentPrivateSlug(value: string | null | undefined): boolean {
  return typeof value === 'string' && AGENT_PRIVATE_ENTITY_RE.test(value.trim());
}

export function isAccountPrivateSlug(value: string | null | undefined): boolean {
  return typeof value === 'string' && ACCOUNT_PRIVATE_ENTITY_RE.test(value.trim());
}

export function isRestrictedPrivateSlug(value: string | null | undefined): boolean {
  return isAgentPrivateSlug(value) || isAccountPrivateSlug(value);
}

/** Extract numeric account id from known account-scoped entity/slug patterns, if present. */
export function extractAccountIdFromSlug(value: string | null | undefined): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  const acct = /(?:^|[/-])account-(\d+)(?:\/|$)/i.exec(trimmed);
  if (acct) return acct[1]!;
  return null;
}

/**
 * Strict ownership match for agent_private `openmausbot-self-*` entities/slugs.
 * Never relaxes based on whether `subjectId` itself carries the prefix:
 *   - subject_id "bot-1" matches "openmausbot-self-bot-1", "openmausbot-self-bot-1-0", "openmausbot-self-bot-1/..."
 *   - subject_id "bot-1" does NOT match "openmausbot-self-victim-0" or "openmausbot-self-bot-10-0"
 *   - subject_id "openmausbot-self-agentA-0" matches "openmausbot-self-agentA-0" only (or exact sub-segments)
 */
export function agentPrivateRefMatchesSubject(ref: string, subjectId: string): boolean {
  const r = ref.trim().toLowerCase();
  const s = subjectId.trim().toLowerCase();
  if (!r || !s) return false;
  if (r === s || r.startsWith(`${s}-`) || r.startsWith(`${s}/`)) return true;
  if (OPENMAUSBOT_HASHED_SHARD_RE.test(s)) {
    const cs = canonicalAgentPrivateSubject(s);
    if (r === cs || r.startsWith(`${cs}-`) || r.startsWith(`${cs}/`)) return true;
  }
  if (!isAgentPrivateSlug(s)) {
    const prefixed = `openmausbot-self-${s}`;
    if (r === prefixed || r.startsWith(`${prefixed}-`) || r.startsWith(`${prefixed}/`)) return true;
  }
  return false;
}

export function accountPrivateRefMatchesScope(ref: string | null | undefined, scope: NormalizedScope): boolean {
  if (!ref) return true;
  const r = ref.trim().toLowerCase();
  if (scope.entity && r !== scope.entity.toLowerCase()) return false;
  const slugAcct = extractAccountIdFromSlug(r);
  const scopeAcct = extractAccountIdFromSlug(scope.accountId) ?? (/^\d+$/.test(scope.accountId ?? '') ? scope.accountId! : null);
  if (slugAcct && scopeAcct) return slugAcct === scopeAcct;
  if (scope.accountId) {
    const acctLower = scope.accountId.toLowerCase();
    if (r === acctLower || r.startsWith(`${acctLower}-`) || r.startsWith(`${acctLower}/`) || r.endsWith(`-${acctLower}`)) return true;
    if (!slugAcct && r.includes(`account-${acctLower}`)) return true;
    return false;
  }
  return true;
}

function cleanId(raw: unknown, field: string, maxLen = 160): string {
  if (typeof raw !== 'string') {
    throw opError('invalid_params', `scope.${field} must be a non-empty string.`, `Pass a non-empty string for scope.${field}.`);
  }
  const value = raw.trim();
  if (!value || value.length > maxLen || /[\r\n\0]/.test(value)) {
    throw opError('invalid_params', `scope.${field} is invalid or exceeds ${maxLen} chars.`, `Pass a valid identifier for scope.${field}.`);
  }
  return value;
}

export function encodeScopeTag(domain: MemoryDomain, subjectId: string, accountId?: string, peerId?: string): string {
  if (domain === 'shared_knowledge') {
    return `${SCOPE_TAG_PREFIX}shared_knowledge:world`;
  }
  if (domain === 'agent_private') {
    return `${SCOPE_TAG_PREFIX}agent_private:${canonicalAgentPrivateSubject(subjectId)}`;
  }
  if (domain === 'account_private') {
    return `${SCOPE_TAG_PREFIX}account_private:${(accountId ?? subjectId).trim().toLowerCase()}`;
  }
  if (domain === 'peer_relation') {
    const pair = [canonicalAgentPrivateSubject(subjectId), canonicalAgentPrivateSubject(peerId ?? '')].sort().join('|');
    return `${SCOPE_TAG_PREFIX}peer_relation:${pair}`;
  }
  return `${SCOPE_TAG_PREFIX}${domain}:${subjectId.trim().toLowerCase()}`;
}

/**
 * Check whether a stored `scope_tag` belongs to the caller's normalized scope.
 * Unifies `shared_knowledge` across all caller `subject_id`s (including legacy
 * `gbrain-scope:v1:shared_knowledge:<caller>` tags written before P0-1) and
 * OpenMausBot 28-hex hashed shard subjects with their base subject.
 */
export function scopeTagEquals(storedTag: string | null | undefined, scope: NormalizedScope): boolean {
  if (!storedTag) return true;
  if (storedTag.toLowerCase() === scope.scopeTag.toLowerCase()) return true;
  if (scope.domain === 'shared_knowledge' && storedTag.toLowerCase().startsWith(`${SCOPE_TAG_PREFIX}shared_knowledge:`)) {
    return true;
  }
  const parsed = parseScopeTag(storedTag);
  if (!parsed || parsed.domain !== scope.domain) return false;
  if (parsed.domain === 'agent_private') {
    return canonicalAgentPrivateSubject(parsed.principal) === canonicalAgentPrivateSubject(scope.subjectId);
  }
  if (parsed.domain === 'account_private') {
    return parsed.principal.trim().toLowerCase() === (scope.accountId ?? scope.subjectId).trim().toLowerCase();
  }
  if (parsed.domain === 'peer_relation') {
    const actual = parsed.principal.split('|').map(canonicalAgentPrivateSubject).sort().join('|');
    const expected = scope.scopeTag.toLowerCase().slice(`${SCOPE_TAG_PREFIX}peer_relation:`.length);
    return actual === expected;
  }
  if (parsed.domain === 'user_fact') {
    return parsed.principal.trim().toLowerCase() === scope.subjectId.trim().toLowerCase();
  }
  return false;
}

export interface ParsedScopeTag {
  domain: MemoryDomain;
  principal: string;
}

export function parseScopeTag(raw: unknown): ParsedScopeTag | null {
  if (typeof raw !== 'string' || !raw.startsWith(SCOPE_TAG_PREFIX)) return null;
  const rest = raw.slice(SCOPE_TAG_PREFIX.length);
  const idx = rest.indexOf(':');
  if (idx <= 0) return null;
  const domain = rest.slice(0, idx) as MemoryDomain;
  if (!(MEMORY_DOMAINS as readonly string[]).includes(domain)) return null;
  const principal = rest.slice(idx + 1);
  if (!principal) return null;
  return { domain, principal };
}

/**
 * Validate and normalize the mandatory 5-dimension scope envelope.
 * Fails closed on any missing or contradictory domain/visibility pair.
 */
export function validateScope(raw: unknown, fallbackSourceId = 'default'): NormalizedScope {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw opError(
      'invalid_params',
      'Missing required scope object (subject_id, domain, visibility).',
      'Include scope: { subject_id, domain, visibility, source_id } on every internal memory request.',
    );
  }
  const input = raw as Partial<InternalMemoryScope>;
  const subjectId = cleanId(input.subject_id, 'subject_id');
  const domain = input.domain as MemoryDomain;
  if (!(MEMORY_DOMAINS as readonly string[]).includes(domain)) {
    throw opError(
      'invalid_params',
      `scope.domain must be one of: ${MEMORY_DOMAINS.join(', ')}.`,
      `Pass a valid scope.domain (got ${JSON.stringify(input.domain)}).`,
    );
  }
  const visibility = input.visibility as MemoryVisibility;
  if (!(MEMORY_VISIBILITIES as readonly string[]).includes(visibility)) {
    throw opError(
      'invalid_params',
      `scope.visibility must be one of: ${MEMORY_VISIBILITIES.join(', ')}.`,
      'Pass scope.visibility as "private" or "world".',
    );
  }
  const sourceId = input.source_id !== undefined && input.source_id !== null && String(input.source_id).trim() !== ''
    ? String(input.source_id).trim()
    : fallbackSourceId;
  if (!isValidSourceId(sourceId)) {
    throw opError('invalid_params', `scope.source_id "${sourceId}" is invalid.`, 'Pass a valid GBrain source id (e.g. "default").');
  }

  let accountId: string | undefined;
  let peerId: string | undefined;
  const entity = typeof input.entity === 'string' && input.entity.trim() ? input.entity.trim() : undefined;

  if (domain === 'agent_private') {
    if (visibility !== 'private') {
      throw opError('scope_denied', 'agent_private domain requires visibility "private".', 'Set scope.visibility to "private" for agent_private operations.');
    }
  } else if (domain === 'account_private') {
    if (visibility !== 'private') {
      throw opError('scope_denied', 'account_private domain requires visibility "private".', 'Set scope.visibility to "private" for account_private operations.');
    }
    accountId = input.account_id !== undefined ? cleanId(input.account_id, 'account_id') : subjectId;
  } else if (domain === 'shared_knowledge') {
    if (visibility !== 'world') {
      throw opError('scope_denied', 'shared_knowledge domain requires visibility "world".', 'Set scope.visibility to "world" for shared_knowledge operations.');
    }
  } else if (domain === 'peer_relation') {
    peerId = cleanId(input.peer_id, 'peer_id');
  }

  let allowedDomains: MemoryDomain[] = [domain];
  if (input.allowed_domains !== undefined) {
    if (!Array.isArray(input.allowed_domains) || input.allowed_domains.length === 0) {
      throw opError('invalid_params', 'scope.allowed_domains must be a non-empty array of memory domains.', 'Omit allowed_domains or pass valid domain names.');
    }
    const unique: MemoryDomain[] = [];
    for (const d of input.allowed_domains) {
      if (!(MEMORY_DOMAINS as readonly string[]).includes(d as string)) {
        throw opError('invalid_params', `Unknown domain "${String(d)}" in scope.allowed_domains.`, `Allowed values: ${MEMORY_DOMAINS.join(', ')}.`);
      }
      if ((d === 'agent_private' || d === 'account_private') && visibility !== 'private') {
        throw opError('scope_denied', `Cannot include private domain "${d}" when scope.visibility is "${visibility}".`, 'Use visibility "private" with explicit subject_id/account_id to read private domains.');
      }
      if (!unique.includes(d as MemoryDomain)) unique.push(d as MemoryDomain);
    }
    if (!unique.includes(domain)) unique.unshift(domain);
    allowedDomains = unique;
  }

  const scopeTag = encodeScopeTag(domain, subjectId, accountId, peerId);
  return { subjectId, domain, visibility, sourceId, accountId, peerId, entity, allowedDomains, scopeTag };
}

/**
 * Enforce write-time boundary on target entity/slug + visibility.
 * Prevents cross-domain, cross-subject, or cross-account writes before touching storage.
 */
export function assertWriteBoundary(
  scope: NormalizedScope,
  target: { entity?: string | null; slug?: string | null; visibility?: string | null },
): void {
  const effectiveVis = target.visibility ?? scope.visibility;
  if (effectiveVis !== scope.visibility) {
    throw opError(
      'scope_denied',
      `Write visibility "${effectiveVis}" conflicts with scope.visibility "${scope.visibility}" for domain "${scope.domain}".`,
      'Match visibility with the declared scope domain.',
    );
  }
  const ref = target.entity ?? target.slug ?? null;
  if (scope.domain === 'shared_knowledge') {
    if (effectiveVis !== 'world') {
      throw opError('scope_denied', 'shared_knowledge writes must have visibility "world".', 'Use agent_private or account_private for private memories.');
    }
    if (isRestrictedPrivateSlug(ref)) {
      throw opError('scope_denied', `Target "${ref}" is a private subject/account namespace and cannot be written under shared_knowledge.`, 'Write private subject/account memories under agent_private or account_private.');
    }
    return;
  }
  if (scope.domain === 'agent_private') {
    if (effectiveVis !== 'private') {
      throw opError('scope_denied', 'agent_private writes must have visibility "private".', 'Set visibility to "private".');
    }
    if (ref && isAccountPrivateSlug(ref)) {
      throw opError('scope_denied', `Target "${ref}" belongs to account_private and cannot be written under agent_private.`, 'Use domain "account_private" with the matching account_id.');
    }
    if (ref && isAgentPrivateSlug(ref) && !agentPrivateRefMatchesSubject(ref, scope.subjectId)) {
      throw opError('scope_denied', `Target "${ref}" does not match agent_private subject "${scope.subjectId}".`, 'Scope writes strictly to the caller subject entity.');
    }
    return;
  }
  if (scope.domain === 'account_private') {
    if (effectiveVis !== 'private') {
      throw opError('scope_denied', 'account_private writes must have visibility "private".', 'Set visibility to "private".');
    }
    if (ref && isAgentPrivateSlug(ref)) {
      throw opError('scope_denied', `Target "${ref}" belongs to agent_private and cannot be written under account_private.`, 'Use domain "agent_private".');
    }
    if (ref && isAccountPrivateSlug(ref) && !accountPrivateRefMatchesScope(ref, scope)) {
      throw opError('scope_denied', `Target "${ref}" crosses account_private boundary for account "${scope.accountId}".`, 'Match target entity to the caller account_id.');
    }
    return;
  }
  if (ref && isRestrictedPrivateSlug(ref)) {
    throw opError('scope_denied', `Target "${ref}" belongs to a restricted private namespace and cannot be written under "${scope.domain}".`, 'Use agent_private or account_private for that target.');
  }
}

/**
 * Ensure private document writes always persist `visibility: private` (and the
 * internal scope tag) in YAML frontmatter so database-level visibility checks
 * never misclassify private pages as world pages.
 */
export function ensurePrivateDocumentFrontmatter(content: string, scope: NormalizedScope): string {
  if (scope.visibility !== 'private') return content;
  const fmMatch = /^---[ \t]*\r?\n([\s\S]*?)\r?\n---(?=[ \t]*(?:\r?\n|$))/.exec(content);
  if (fmMatch) {
    const fmBody = fmMatch[1]!;
    const visLine = /^[ \t]*visibility[ \t]*:[ \t]*([^\r\n#]+)/m.exec(fmBody);
    if (visLine) {
      const val = visLine[1]!.trim().replace(/^['"]|['"]$/g, '').toLowerCase();
      if (val && val !== 'private') {
        throw opError(
          'scope_denied',
          `Document frontmatter visibility "${val}" conflicts with private scope "${scope.domain}".`,
          'Set frontmatter visibility: private or omit it when writing a private document.',
        );
      }
    }
    const additions: string[] = [];
    if (!visLine) additions.push('visibility: private');
    if (!new RegExp(`^[ \\t]*${FRONTMATTER_SCOPE_TAG_KEY}[ \\t]*:`, 'm').test(fmBody)) {
      additions.push(`${FRONTMATTER_SCOPE_TAG_KEY}: '${scope.scopeTag}'`);
    }
    if (additions.length === 0) return content;
    const eol = content.includes('\r\n') ? '\r\n' : '\n';
    const injected = `${fmBody}${eol}${additions.join(eol)}`;
    return `---${eol}${injected}${eol}---${content.slice(fmMatch[0].length)}`;
  }
  const eol = content.includes('\r\n') ? '\r\n' : '\n';
  return `---${eol}visibility: private${eol}${FRONTMATTER_SCOPE_TAG_KEY}: '${scope.scopeTag}'${eol}---${eol}${eol}${content}`;
}

function scopeTagMatches(parsedTag: ParsedScopeTag, scope: NormalizedScope, vis: string, domains: readonly MemoryDomain[]): boolean {
  if (!domains.includes(parsedTag.domain)) return false;
  if (parsedTag.domain === 'agent_private') {
    return vis === 'private' && canonicalAgentPrivateSubject(parsedTag.principal) === canonicalAgentPrivateSubject(scope.subjectId);
  }
  if (parsedTag.domain === 'account_private') {
    return vis === 'private' && parsedTag.principal.trim().toLowerCase() === (scope.accountId ?? scope.subjectId).trim().toLowerCase();
  }
  if (parsedTag.domain === 'peer_relation') {
    const actual = parsedTag.principal.split('|').map(canonicalAgentPrivateSubject).sort().join('|');
    const expected = encodeScopeTag('peer_relation', scope.subjectId, undefined, scope.peerId).slice(`${SCOPE_TAG_PREFIX}peer_relation:`.length);
    return actual === expected;
  }
  if (parsedTag.domain === 'user_fact') {
    return parsedTag.principal.trim().toLowerCase() === scope.subjectId.trim().toLowerCase() && (scope.visibility === 'private' || vis === 'world');
  }
  if (parsedTag.domain === 'shared_knowledge') {
    return vis === 'world';
  }
  return false;
}

/**
 * Evaluate whether a stored fact row is readable/withdrawable under the caller's 5D scope.
 * Checks source_id, visibility, encoded scopeTag (if present), and entity/slug namespace boundaries.
 */
export function factVisibleInScope(
  scope: NormalizedScope,
  row: {
    source_id?: string | null;
    visibility?: string | null;
    entity_slug?: string | null;
    source_markdown_slug?: string | null;
    source?: string | null;
    source_session?: string | null;
  },
  opts: { strictDomainOnly?: boolean } = {},
): boolean {
  if (row.source_id && row.source_id !== scope.sourceId) return false;
  const vis = row.visibility ?? 'world';
  const entity = row.entity_slug ?? row.source_markdown_slug ?? null;
  const domains = opts.strictDomainOnly ? [scope.domain] : scope.allowedDomains;
  const parsedTag = parseScopeTag(row.source_session);

  if (parsedTag) {
    if (!scopeTagMatches(parsedTag, scope, vis, domains)) return false;
    if (parsedTag.domain === 'shared_knowledge' && isRestrictedPrivateSlug(entity)) return false;
    return true;
  }

  // Legacy / pre-existing rows without an explicit gbrain-scope tag: enforce strict
  // visibility + entity namespace isolation so pre-existing records remain accessible
  // to their true owner while blocking all cross-domain / cross-subject / cross-account leaks.
  if (vis === 'world') {
    if (!domains.includes('shared_knowledge') && !domains.includes('user_fact') && !domains.includes('peer_relation')) {
      return false;
    }
    if (isRestrictedPrivateSlug(entity)) return false;
    if (typeof row.source === 'string' && row.source.startsWith('omb-self/')) return false;
    return true;
  }

  // vis === 'private'
  if (scope.visibility !== 'private') return false;
  if (domains.includes('agent_private') && scope.domain === 'agent_private') {
    if (isAccountPrivateSlug(entity)) return false;
    const entLower = entity?.toLowerCase();
    const scopeEntLower = scope.entity?.toLowerCase();
    if (scopeEntLower && entLower !== scopeEntLower) return false;
    if (entity && isAgentPrivateSlug(entity) && !agentPrivateRefMatchesSubject(entity, scope.subjectId)) return false;
    return true;
  }
  if (domains.includes('account_private') && scope.domain === 'account_private') {
    if (isAgentPrivateSlug(entity)) return false;
    return accountPrivateRefMatchesScope(entity, scope);
  }
  if (domains.includes('user_fact') && scope.domain === 'user_fact') {
    if (isAccountPrivateSlug(entity) || isAgentPrivateSlug(entity)) return false;
    return true;
  }
  if (domains.includes('peer_relation') && scope.domain === 'peer_relation') {
    if (isAccountPrivateSlug(entity) || isAgentPrivateSlug(entity)) return false;
    return true;
  }
  return false;
}

/**
 * Evaluate whether a page/search hit is visible under the caller's 5D scope.
 *
 * Key invariants:
 *   - Explicit `visibility: 'private'` (or frontmatter `visibility: private`) NEVER
 *     leaks to `shared_knowledge` or any `world` scope, regardless of slug shape.
 *   - Legacy anchor pages matching a caller's own restricted namespace
 *     (e.g. `alpha-adaptive-account-71` or `openmausbot-self-chief-0`) that predate
 *     explicit `visibility: private` frontmatter (i.e. visibility unspecified, not
 *     explicitly `'world'`) are admitted as private pages for their own domain/owner.
 *   - Pages stamped with `gbrain_scope_tag` in frontmatter enforce exact domain/principal match.
 */
export function pageVisibleInScope(
  scope: NormalizedScope,
  row: { source_id?: string | null; slug?: string | null; visibility?: string | null; frontmatter?: Record<string, unknown> | null },
  opts: { strictDomainOnly?: boolean } = {},
): boolean {
  if (row.source_id && row.source_id !== scope.sourceId) return false;
  const fm = row.frontmatter && typeof row.frontmatter === 'object' ? row.frontmatter : null;
  const fmVis = fm && typeof fm.visibility === 'string' ? fm.visibility.trim().toLowerCase() : undefined;
  const rawVis = typeof row.visibility === 'string' && row.visibility.trim() ? row.visibility.trim().toLowerCase() : undefined;
  const explicitVis = rawVis ?? fmVis;
  const slug = row.slug ?? null;
  const domains = opts.strictDomainOnly ? [scope.domain] : scope.allowedDomains;

  // If the page carries an explicit internal scope tag in frontmatter, enforce it directly.
  const fmTag = fm ? parseScopeTag(fm[FRONTMATTER_SCOPE_TAG_KEY]) : null;
  if (fmTag) {
    const effectiveVis = explicitVis ?? (fmTag.domain === 'shared_knowledge' ? 'world' : 'private');
    if (!scopeTagMatches(fmTag, scope, effectiveVis, domains)) return false;
    if (fmTag.domain === 'shared_knowledge' && isRestrictedPrivateSlug(slug)) return false;
    return true;
  }

  if (scope.domain === 'shared_knowledge') {
    return explicitVis !== 'private' && !isRestrictedPrivateSlug(slug);
  }

  if (scope.domain === 'agent_private') {
    if (isAccountPrivateSlug(slug)) return false;
    const isOwnRestricted = Boolean(slug && isAgentPrivateSlug(slug));
    // Explicit world page (not a private agent slug): allowed only if shared_knowledge is also in allowedDomains (never on strictDomainOnly).
    if (explicitVis === 'world' || (explicitVis === undefined && !isOwnRestricted)) {
      return !opts.strictDomainOnly && domains.includes('shared_knowledge') && !isRestrictedPrivateSlug(slug);
    }
    // Private page or legacy untagged agent_private anchor page: verify strict subject/entity ownership.
    if (scope.entity && slug?.toLowerCase() !== scope.entity.toLowerCase()) return false;
    if (slug && isOwnRestricted && !agentPrivateRefMatchesSubject(slug, scope.subjectId)) return false;
    return true;
  }

  if (scope.domain === 'account_private') {
    if (isAgentPrivateSlug(slug)) return false;
    const isOwnRestricted = Boolean(slug && isAccountPrivateSlug(slug));
    if (explicitVis === 'world' || (explicitVis === undefined && !isOwnRestricted)) {
      return !opts.strictDomainOnly && domains.includes('shared_knowledge') && !isRestrictedPrivateSlug(slug);
    }
    // Private page or legacy untagged account_private anchor page: verify strict account ownership.
    return accountPrivateRefMatchesScope(slug, scope);
  }

  // user_fact / peer_relation
  if (explicitVis === 'private' && scope.visibility !== 'private') return false;
  if (opts.strictDomainOnly && explicitVis === 'world' && scope.visibility === 'private') return false;
  if (isAccountPrivateSlug(slug) || isAgentPrivateSlug(slug)) return false;
  return true;
}

// ---------------------------------------------------------------------------
// Secret scanning for internal writes (always active unless explicitly 'off')
// ---------------------------------------------------------------------------

let docPlaceholderAllowlist: string[] | null = null;
function placeholderAllowlist(): string[] {
  if (!docPlaceholderAllowlist) {
    docPlaceholderAllowlist = ['AKIAIOSFODNN7EXAMPLE', 'postgres://user:password@', 'postgresql://user:password@']
      .flatMap(sample => scanText(sample).map(f => f.fingerprint));
  }
  return docPlaceholderAllowlist;
}

function mapStrings(value: unknown, fn: (text: string) => string): unknown {
  if (typeof value === 'string') return fn(value);
  if (Array.isArray(value)) return value.map(item => mapStrings(item, fn));
  if (!value || typeof value !== 'object' || value instanceof Date) return value;
  return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, mapStrings(v, fn)]));
}

const findingPatterns = (findings: SecretFinding[]) => [...new Set(findings.map(f => f.pattern))].sort();

/**
 * Screen internal write payload fields for embedded credentials/secrets.
 * Unlike GBrain's MCP-only `screenWriteSecrets`, this runs unconditionally on
 * the internal direct plane so credentials never leak into stored memory.
 */
export function screenInternalWriteSecrets<T extends Record<string, unknown>>(
  operation: string,
  fields: T,
  mode: InternalSecretMode = 'redact',
): { fields: T; redacted: InternalSecretsRedacted | null } {
  if (mode === 'off') return { fields, redacted: null };
  const allowlist = placeholderAllowlist();
  const echoValues = new Map<string, string>();
  const buildPlans = (value: unknown, transform: (s: string) => string): RedactionPlan[] => {
    const plans: RedactionPlan[] = [];
    mapStrings(value, text => {
      plans.push(planRedaction(transform(text), { allowlist, echoValues }));
      return text;
    });
    return plans;
  };
  const rawPlans = buildPlans(fields, s => s);
  let idx = 0;
  const rawRedacted = mapStrings(fields, () => applyRedaction(rawPlans[idx++]!)) as T;
  let hasNul = false;
  mapStrings(fields, s => {
    if (s.includes('\u0000')) hasNul = true;
    return s;
  });
  const nulPlans = hasNul ? buildPlans(rawRedacted, stripNul) : [];
  const findings = [...rawPlans, ...nulPlans].flatMap(p => p.redactions);
  if (findings.length === 0) return { fields, redacted: null };
  const patterns = findingPatterns(findings);
  if (mode === 'block') {
    throw opError(
      'secret_in_write',
      `${operation}: detected ${findings.length} secret${findings.length === 1 ? '' : 's'} (${patterns.join(', ')}); write blocked.`,
      'Remove raw credentials from memory text and retry with a new request_id.',
      { detail: patterns.join(',') },
    );
  }
  idx = 0;
  const finalFields = (hasNul
    ? mapStrings(rawRedacted, text => {
        const out = applyRedaction(nulPlans[idx++]!);
        return out === stripNul(text) ? text : out;
      })
    : rawRedacted) as T;
  return { fields: finalFields, redacted: { count: findings.length, patterns } };
}

export function resolveSecretMode(env: NodeJS.ProcessEnv = process.env): InternalSecretMode {
  const raw = env.GBRAIN_INTERNAL_SECRET_MODE?.trim().toLowerCase();
  if (raw === 'block' || raw === 'off' || raw === 'redact') return raw;
  return 'redact';
}
