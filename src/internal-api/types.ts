/**
 * Internal Native Direct API types and contracts (Phase 1).
 *
 * Dedicated private-network (LAN / Docker bridge / loopback / Tailscale) or
 * Unix-domain-socket JSON plane for co-located and LAN-trusted services
 * (OpenMausBot Node host, Alpha-X Python workers, Home-AMD, Windows 11 LAN).
 * Keeps external MCP + OAuth untouched while blocking all public internet
 * access and public reverse-proxy forwarding.
 */

export const INTERNAL_API_VERSION = 1 as const;

export const MEMORY_DOMAINS = [
  'agent_private',
  'user_fact',
  'peer_relation',
  'account_private',
  'shared_knowledge',
] as const;

export type MemoryDomain = (typeof MEMORY_DOMAINS)[number];

export const MEMORY_VISIBILITIES = ['private', 'world'] as const;
export type MemoryVisibility = (typeof MEMORY_VISIBILITIES)[number];

/**
 * Mandatory five-dimension isolation envelope carried on every internal
 * memory/page/belief/withdraw request.
 */
export interface InternalMemoryScope {
  /** Stable principal/owner/agent/account subject identifier. */
  subject_id: string;
  /** Which of the five memory domains this operation targets. */
  domain: MemoryDomain;
  /** Visibility enforced against the domain policy ('private' | 'world'). */
  visibility: MemoryVisibility;
  /** Optional explicit source id inside GBrain (defaults to 'default'). */
  source_id?: string;
  /** Explicit account identifier (required when domain === 'account_private'). */
  account_id?: string;
  /** Explicit peer identifier (required when domain === 'peer_relation'). */
  peer_id?: string;
  /** Optional entity slug / anchor for exact subject/account boundary checks. */
  entity?: string;
  /** Optional multi-domain read set (never widens across foreign subjects or accounts). */
  allowed_domains?: MemoryDomain[];
}

export interface NormalizedScope {
  subjectId: string;
  domain: MemoryDomain;
  visibility: MemoryVisibility;
  sourceId: string;
  accountId?: string;
  peerId?: string;
  entity?: string;
  allowedDomains: readonly MemoryDomain[];
  /** Encoded deterministic scope tag stored on facts.source_session when absent. */
  scopeTag: string;
}

export type InternalSecretMode = 'redact' | 'block' | 'off';

export interface InternalSecretsRedacted {
  count: number;
  patterns: string[];
}

export type InternalWriteStatus = 'committed' | 'pending' | 'failed' | 'not_found';

export interface InternalApiErrorBody {
  ok: false;
  api_version: typeof INTERNAL_API_VERSION;
  error: string;
  code: string;
  message: string;
  reason?: string;
  suggestion?: string;
  detail?: string;
  retryable?: boolean;
  write_request?: Record<string, unknown>;
}

export type InternalTransportKind = 'private_tcp' | 'unix_socket';

export interface InternalServerOptions {
  /** TCP bind host: 0.0.0.0, ::, loopback, or private LAN IP (public IPs refused). */
  bind?: string;
  /** TCP port (0 for ephemeral port in tests). */
  port?: number;
  /** Optional local Unix domain socket path. */
  socketPath?: string;
  /** File mode for Unix domain socket (default 0o600). */
  socketMode?: number;
  /** Secret scanning mode on internal writes (default: 'redact'). */
  secretMode?: InternalSecretMode;
  /** Max concurrent in-flight requests (protective runaway fuse, default: 64). */
  maxInflight?: number;
  /** Max requests per caller per minute before protective circuit-breaker trips (default: 1200). */
  maxRequestsPerMinute?: number;
  /** Max JSON body bytes (default: 4 MiB). */
  maxBodyBytes?: number;
  /** Optional logger. */
  log?: (line: string) => void;
}
