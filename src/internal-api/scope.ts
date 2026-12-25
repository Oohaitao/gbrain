/**
 * Five-dimension logical isolation, secret screening, and untrusted-content
 * guardrails for the Internal Native Direct API.
 *
 * Security invariants (never relaxed):
 *   1. Every request carries an explicit 5D scope (subject_id, domain, visibility).
 *   2. Domain <-> visibility policy is fail-closed:
 *      - agent_private   -> visibility MUST be 'private'
 *      - account_private -> visibility MUST be 'private' + account_id required
 *      - shared_knowledge -> visibility MUST be 'world' (never reads/writes private or restricted slugs)
 *      - peer_relation   -> peer_id required
 *      - user_fact       -> 'private' or 'world'
 *   3. Secret scanning runs on EVERY internal write (never bypassed by remote=false).
 *   4. Cross-subject and cross-account records are hard-filtered on reads,
 *      writes, write-receipt checks, pages, belief history, and withdrawals.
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

const AGENT_PRIVATE_ENTITY_RE = /^openmausbot-self-/i;
const ACCOUNT_PRIVATE_ENTITY_RE = /(?:^|[/-])account-(\d+)(?:\/|$)|^quant\/equity\/owner-(\d+)(?:\/account-(\d+))?|^alpha-x-.*-owner-(\d+)$|^openmausbot-[a-f0-9]{28}$/i;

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
  if (domain === 'account_private') {
    return `${SCOPE_TAG_PREFIX}account_private:${accountId ?? subjectId}`;
  }
  if (domain === 'peer_relation') {
    const pair = [subjectId, peerId ?? ''].sort().join('|');
    return `${SCOPE_TAG_PREFIX}peer_relation:${pair}`;
  }
  return `${SCOPE_TAG_PREFIX}${domain}:${subjectId}`;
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
      `Pass scope.visibility as "private" or "world".`,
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
 * Prevents cross-domain or cross-account writes before touching storage.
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
    if (ref && isAgentPrivateSlug(ref) && isAgentPrivateSlug(scope.subjectId) && ref !== scope.subjectId && !ref.startsWith(scope.subjectId)) {
      throw opError('scope_denied', `Target "${ref}" does not match agent_private subject "${scope.subjectId}".`, 'Scope writes to the caller subject entity.');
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
    const slugAcct = extractAccountIdFromSlug(ref);
    const scopeAcct = extractAccountIdFromSlug(scope.accountId) ?? (/^\d+$/.test(scope.accountId ?? '') ? scope.accountId! : null);
    if (slugAcct && scopeAcct && slugAcct !== scopeAcct) {
      throw opError('scope_denied', `Target "${ref}" (account ${slugAcct}) crosses account_private boundary for account "${scope.accountId}".`, 'Match target entity to the caller account_id.');
    }
  }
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
    if (!domains.includes(parsedTag.domain)) return false;
    if (parsedTag.domain === 'agent_private') {
      return vis === 'private' && parsedTag.principal === scope.subjectId;
    }
    if (parsedTag.domain === 'account_private') {
      return vis === 'private' && parsedTag.principal === (scope.accountId ?? scope.subjectId);
    }
    if (parsedTag.domain === 'peer_relation') {
      const expected = encodeScopeTag('peer_relation', scope.subjectId, undefined, scope.peerId).slice(`${SCOPE_TAG_PREFIX}peer_relation:`.length);
      return parsedTag.principal === expected;
    }
    if (parsedTag.domain === 'user_fact') {
      return parsedTag.principal === scope.subjectId && (scope.visibility === 'private' || vis === 'world');
    }
    if (parsedTag.domain === 'shared_knowledge') {
      return vis === 'world' && !isRestrictedPrivateSlug(entity);
    }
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
    const subjectLower = scope.subjectId.toLowerCase();
    if (scopeEntLower && entLower !== scopeEntLower) return false;
    if (isAgentPrivateSlug(scope.subjectId) && entLower && entLower !== subjectLower) return false;
    if (!scopeEntLower && entLower && isAgentPrivateSlug(entLower) && !entLower.startsWith(`openmausbot-self-${subjectLower}`) && entLower !== subjectLower) {
      return false;
    }
    return true;
  }
  if (domains.includes('account_private') && scope.domain === 'account_private') {
    if (isAgentPrivateSlug(entity)) return false;
    const entLower = entity?.toLowerCase();
    const scopeEntLower = scope.entity?.toLowerCase();
    if (scopeEntLower && entLower !== scopeEntLower) return false;
    const slugAcct = extractAccountIdFromSlug(entity);
    const scopeAcct = extractAccountIdFromSlug(scope.accountId) ?? (/^\d+$/.test(scope.accountId ?? '') ? scope.accountId! : null);
    if (slugAcct && scopeAcct && slugAcct !== scopeAcct) return false;
    if (!slugAcct && scope.accountId && entLower && entLower !== scope.accountId.toLowerCase() && !entLower.includes(scope.accountId.toLowerCase())) return false;
    return true;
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
 */
export function pageVisibleInScope(
  scope: NormalizedScope,
  row: { source_id?: string | null; slug?: string | null; visibility?: string | null; frontmatter?: Record<string, unknown> | null },
): boolean {
  if (row.source_id && row.source_id !== scope.sourceId) return false;
  const fmVis = row.frontmatter && typeof row.frontmatter.visibility === 'string' ? row.frontmatter.visibility : undefined;
  const vis = row.visibility ?? fmVis ?? 'world';
  const slug = row.slug ?? null;

  if (scope.domain === 'shared_knowledge') {
    return vis !== 'private' && !isRestrictedPrivateSlug(slug);
  }
  if (scope.domain === 'agent_private') {
    if (isAccountPrivateSlug(slug)) return false;
    if (vis === 'world') return scope.allowedDomains.includes('shared_knowledge') && !isRestrictedPrivateSlug(slug);
    const slugLower = slug?.toLowerCase();
    if (scope.entity && slugLower !== scope.entity.toLowerCase()) return false;
    if (isAgentPrivateSlug(scope.subjectId) && slugLower && slugLower !== scope.subjectId.toLowerCase()) return false;
    return true;
  }
  if (scope.domain === 'account_private') {
    if (isAgentPrivateSlug(slug)) return false;
    if (vis === 'world') return scope.allowedDomains.includes('shared_knowledge') && !isRestrictedPrivateSlug(slug);
    const slugAcct = extractAccountIdFromSlug(slug);
    const scopeAcct = extractAccountIdFromSlug(scope.accountId) ?? (/^\d+$/.test(scope.accountId ?? '') ? scope.accountId! : null);
    if (slugAcct && scopeAcct && slugAcct !== scopeAcct) return false;
    if (scope.entity && slug && slug.toLowerCase() !== scope.entity.toLowerCase()) return false;
    return true;
  }
  if (vis === 'private' && scope.visibility !== 'private') return false;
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
