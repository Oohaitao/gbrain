/**
 * Dedicated Private-Network (LAN / Docker Bridge / Loopback / Tailscale) or
 * Unix-Domain-Socket Internal Native HTTP/JSON Server.
 *
 * Network isolation guarantees (Phase 1 updated policy — LAN-wide allowed, public internet blocked):
 *   - TCP bind allows 0.0.0.0, ::, loopback, and private LAN IPs (refuses public IPs/domains).
 *   - Incoming TCP peer address MUST be loopback, RFC1918 (10/8, 172.16/12, 192.168/16),
 *     CGNAT/Tailscale (100.64/10), IPv6 ULA (fc00::/7), IPv6 link-local (fe80::/10),
 *     or IPv4-mapped IPv6 of a private/loopback IPv4 address. Public IPs get 403 `private_network_only`.
 *   - Anti-misconfigured-reverse-proxy guard: rejects requests carrying `CF-Connecting-IP` or
 *     `True-Client-IP`, or `X-Forwarded-For` containing any non-private/public IP (403 `private_network_only`).
 *   - Unix domain socket remains optionally supported with restrictive permissions.
 *   - Protective anti-runaway circuit breaker (max in-flight + per-caller burst ceiling)
 *     prevents accidental infinite loops without applying public multi-tenant rate limits.
 *   - Completely independent of `serve-http.ts` so the external MCP + OAuth surface stays untouched.
 */

import http, { type IncomingHttpHeaders, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import net from 'node:net';
import { chmodSync, existsSync, lstatSync, mkdirSync, unlinkSync } from 'node:fs';
import { dirname } from 'node:path';
import type { BrainEngine } from '../core/engine.ts';
import type { GBrainConfig } from '../core/config.ts';
import { OperationError, opError } from '../core/ops/contract.ts';
import { loadServeConfigs } from '../mcp/serve-config.ts';
import { registerCleanup } from '../core/process-cleanup.ts';
import {
  INTERNAL_API_VERSION,
  type InternalApiErrorBody,
  type InternalServerOptions,
  type InternalTransportKind,
} from './types.ts';
import { resolveSecretMode } from './scope.ts';
import { ensureInternalCognitiveSchema } from './schema.ts';
import { handleMemoryExpand, handleMemoryIndex } from './disclosure.ts';
import { handleMentalModelGet, handleMentalModelList, handleMentalModelRefresh } from './mental-models.ts';
import { handleConsolidationRun, handleConsolidationStatus } from './consolidation.ts';
import { handleConsolidationTriage } from './triage.ts';
import { handleUtilityReport, handleUtilityStats } from './utility.ts';
import { handlePeerProfileGet, handlePeerProfileList, handlePeerProfileUpsert } from './peers.ts';
import { handleMemoryDialectic } from './dialectic.ts';
import {
  handleBeliefsHistory,
  handleFeedback,
  handleHealth,
  handleMemoryRecall,
  handleMemorySearch,
  handleMemoryWithdraw,
  handleMemoryWrite,
  handleOpsCall,
  handlePagesGet,
  handlePagesHistory,
  handlePagesList,
  handleWriteCheck,
  type InternalHandlerDeps,
} from './handlers.ts';

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);
const WILDCARD_BIND_HOSTS = new Set(['0.0.0.0', '::']);
const DEFAULT_MAX_BODY_BYTES = 4 * 1024 * 1024;
const DEFAULT_MAX_INFLIGHT = 64;
const DEFAULT_MAX_REQ_PER_MIN = 1_200;

/** Strictly verify that a host is loopback-only. */
export function isLoopbackHost(host: string): boolean {
  const normalized = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return LOOPBACK_HOSTS.has(normalized);
}

function isPrivateOrLoopbackIPv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  const octets = parts.map(p => Number(p));
  if (octets.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const [a, b] = octets as [number, number, number, number];
  // 127.0.0.0/8 loopback
  if (a === 127) return true;
  // 10.0.0.0/8 RFC1918
  if (a === 10) return true;
  // 172.16.0.0/12 RFC1918 (includes Docker default bridge 172.17.0.0/16)
  if (a === 172 && b >= 16 && b <= 31) return true;
  // 192.168.0.0/16 RFC1918
  if (a === 192 && b === 168) return true;
  // 100.64.0.0/10 CGNAT / Tailscale
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

/**
 * Returns true iff `raw` is a loopback or private-network IP address:
 *   - IPv4: 127/8, 10/8, 172.16/12, 192.168/16, 100.64/10 (CGNAT/Tailscale)
 *   - IPv6: ::1, fc00::/7 (ULA), fe80::/10 (link-local), or IPv4-mapped ::ffff:<private-v4>
 */
export function isPrivateNetworkIp(raw: string): boolean {
  const stripped = raw.trim().toLowerCase().replace(/^\[|\]$/g, '').split('%')[0] ?? '';
  if (!stripped) return false;
  if (net.isIPv4(stripped)) return isPrivateOrLoopbackIPv4(stripped);
  if (!net.isIPv6(stripped)) return false;

  // ::1 loopback (also handles expanded forms like 0:0:0:0:0:0:0:1)
  if (stripped === '::1' || /^(?:0{1,4}:){7}0{0,3}1$/.test(stripped)) return true;

  // IPv4-mapped IPv6 in dotted-quad form: ::ffff:a.b.c.d
  const v4Mapped = /^(?:::ffff:|(?:0{1,4}:){5}ffff:)(\d{1,3}(?:\.\d{1,3}){3})$/.exec(stripped);
  if (v4Mapped) return isPrivateOrLoopbackIPv4(v4Mapped[1]!);

  // IPv4-mapped IPv6 in hex form: ::ffff:xxxx:yyyy
  const v4MappedHex = /^(?:::ffff:|(?:0{1,4}:){5}ffff:)([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(stripped);
  if (v4MappedHex) {
    const hi = Number.parseInt(v4MappedHex[1]!, 16);
    const lo = Number.parseInt(v4MappedHex[2]!, 16);
    const ipv4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    return isPrivateOrLoopbackIPv4(ipv4);
  }

  // First hextet for ULA (fc00::/7) and link-local (fe80::/10)
  const firstGroup = stripped.split(':')[0] ?? '';
  if (!firstGroup) return false;
  const firstVal = Number.parseInt(firstGroup, 16);
  if (!Number.isFinite(firstVal)) return false;
  // fc00::/7 -> 0xfc00..0xfdff
  if ((firstVal & 0xfe00) === 0xfc00) return true;
  // fe80::/10 -> 0xfe80..0xfebf
  if ((firstVal & 0xffc0) === 0xfe80) return true;
  return false;
}

/** Allowed bind hosts for `--internal-bind`: 0.0.0.0, ::, localhost, loopback, or private LAN IP. */
export function isAllowedInternalBindHost(host: string): boolean {
  const normalized = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!normalized) return false;
  if (WILDCARD_BIND_HOSTS.has(normalized) || normalized === 'localhost') return true;
  return isPrivateNetworkIp(normalized);
}

/** Verify incoming TCP peer address is private/loopback (Unix sockets have undefined remoteAddress). */
export function isPrivateNetworkRemoteAddress(addr: string | undefined): boolean {
  if (!addr) return true; // Unix domain socket
  return isPrivateNetworkIp(addr);
}

/** Back-compat alias kept for existing callers/tests. */
export function isLoopbackRemoteAddress(addr: string | undefined): boolean {
  if (!addr) return true;
  const normalized = addr.trim().toLowerCase();
  return normalized === '127.0.0.1' || normalized === '::1' || normalized === '::ffff:127.0.0.1';
}

/**
 * Detect accidental public reverse-proxy / CDN / tunnel exposure:
 *   - Rejects CF-Connecting-IP and True-Client-IP unconditionally
 *   - Rejects X-Forwarded-For if any hop is not a valid private/loopback IP
 */
export function checkPublicProxyHeaders(headers: IncomingHttpHeaders): string | null {
  const cfIp = headers['cf-connecting-ip'];
  if (typeof cfIp === 'string' && cfIp.trim().length > 0) return 'cf_connecting_ip_header';
  if (Array.isArray(cfIp) && cfIp.some(v => v.trim().length > 0)) return 'cf_connecting_ip_header';

  const trueClientIp = headers['true-client-ip'];
  if (typeof trueClientIp === 'string' && trueClientIp.trim().length > 0) return 'true_client_ip_header';
  if (Array.isArray(trueClientIp) && trueClientIp.some(v => v.trim().length > 0)) return 'true_client_ip_header';

  const xff = headers['x-forwarded-for'];
  const rawXff = Array.isArray(xff) ? xff.join(',') : (typeof xff === 'string' ? xff : '');
  if (rawXff.trim().length > 0) {
    const hops = rawXff.split(',').map(s => s.trim()).filter(Boolean);
    if (hops.length === 0 || hops.some(hop => !isPrivateNetworkIp(hop))) {
      return 'public_x_forwarded_for';
    }
  }
  return null;
}

export interface InternalApiServerHandle {
  server: Server;
  transport: { kind: InternalTransportKind; bind: string };
  url?: string;
  socketPath?: string;
  close(): Promise<void>;
}

/** Protective runaway-loop breaker (not a public multi-tenant rate limit). */
class RunawayBreaker {
  private inflight = 0;
  private windows = new Map<string, { startedAt: number; count: number }>();

  constructor(
    private readonly maxInflight: number,
    private readonly maxPerMinute: number,
  ) {}

  enter(callerKey: string): { ok: true; release: () => void } | { ok: false; reason: 'inflight_limit' | 'runaway_burst'; retryAfterSec: number } {
    if (this.inflight >= this.maxInflight) {
      return { ok: false, reason: 'inflight_limit', retryAfterSec: 1 };
    }
    const now = Date.now();
    let entry = this.windows.get(callerKey);
    if (!entry || now - entry.startedAt >= 60_000) {
      entry = { startedAt: now, count: 0 };
      this.windows.set(callerKey, entry);
      if (this.windows.size > 512) {
        for (const [k, v] of this.windows) {
          if (now - v.startedAt >= 60_000) this.windows.delete(k);
        }
      }
    }
    entry.count += 1;
    if (entry.count > this.maxPerMinute) {
      const retryAfterSec = Math.max(1, Math.ceil((entry.startedAt + 60_000 - now) / 1000));
      return { ok: false, reason: 'runaway_burst', retryAfterSec };
    }
    this.inflight += 1;
    let released = false;
    return {
      ok: true,
      release: () => {
        if (!released) {
          released = true;
          this.inflight = Math.max(0, this.inflight - 1);
        }
      },
    };
  }
}

function sendJson(res: ServerResponse, status: number, body: Record<string, unknown>, extraHeaders?: Record<string, string>): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(payload),
    ...extraHeaders,
  });
  res.end(payload);
}

function mapErrorStatus(err: OperationError): number {
  const code = err.canonicalCode || err.code;
  if (code === 'invalid_params' || code === 'provenance_required' || code === 'clock_mismatch') return 400;
  if (code === 'scope_denied' || code === 'permission_denied' || code === 'secret_in_write') return 403;
  if (code === 'not_found' || code === 'page_not_found' || code === 'fact_not_found') return 404;
  if (code === 'revision_conflict' || code === 'idempotency_conflict' || code === 'fact_withdrawn' || code === 'purged_content') return 409;
  if (code === 'rate_limited') return 429;
  if (code === 'unavailable' || code === 'database_error') return 503;
  return 500;
}

function formatErrorBody(err: unknown): { status: number; body: InternalApiErrorBody } {
  if (err instanceof OperationError) {
    const status = mapErrorStatus(err);
    return {
      status,
      body: {
        ok: false,
        api_version: INTERNAL_API_VERSION,
        error: err.code,
        code: err.canonicalCode,
        message: err.message,
        ...(err.reason ? { reason: err.reason } : {}),
        ...(err.suggestion ? { suggestion: err.suggestion } : {}),
        ...(err.detail ? { detail: err.detail } : {}),
        ...(err.retryable !== undefined ? { retryable: err.retryable } : {}),
        ...(err.writeRequest ? { write_request: err.writeRequest as unknown as Record<string, unknown> } : {}),
      },
    };
  }
  const msg = err instanceof Error ? err.message : String(err);
  return {
    status: 500,
    body: {
      ok: false,
      api_version: INTERNAL_API_VERSION,
      error: 'internal_error',
      code: 'internal_error',
      message: msg,
    },
  };
}

async function readJsonBody(req: IncomingMessage, maxBytes: number): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk) : (chunk as Buffer);
    total += buf.length;
    if (total > maxBytes) {
      throw opError('invalid_params', `Request body exceeds ${maxBytes} bytes.`, 'Split or shorten the payload.');
    }
    chunks.push(buf);
  }
  if (total === 0) return {};
  const text = Buffer.concat(chunks).toString('utf8').trim();
  if (!text) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw opError('invalid_params', 'Request body must be valid JSON.', 'Send a JSON object with Content-Type: application/json.');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw opError('invalid_params', 'Request body must be a JSON object.', 'Send a JSON object.');
  }
  return parsed as Record<string, unknown>;
}

/** Build the pure HTTP request handler for the internal direct JSON API. */
export function createInternalApiRequestHandler(
  deps: InternalHandlerDeps,
  opts: { maxBodyBytes?: number; maxInflight?: number; maxRequestsPerMinute?: number; enforcePrivatePeer?: boolean } = {},
): (req: IncomingMessage, res: ServerResponse) => void {
  const maxBodyBytes = opts.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  const breaker = new RunawayBreaker(
    opts.maxInflight ?? DEFAULT_MAX_INFLIGHT,
    opts.maxRequestsPerMinute ?? DEFAULT_MAX_REQ_PER_MIN,
  );
  const enforcePrivatePeer = opts.enforcePrivatePeer !== false;

  return (req: IncomingMessage, res: ServerResponse) => {
    void (async () => {
      if (enforcePrivatePeer && deps.transport.kind === 'private_tcp') {
        if (!isPrivateNetworkRemoteAddress(req.socket?.remoteAddress)) {
          sendJson(res, 403, {
            ok: false,
            api_version: INTERNAL_API_VERSION,
            error: 'private_network_only',
            code: 'private_network_only',
            reason: 'public_peer_ip',
            message: 'Internal GBrain API accepts private LAN and loopback connections only.',
          });
          return;
        }
        const proxyViolation = checkPublicProxyHeaders(req.headers);
        if (proxyViolation) {
          sendJson(res, 403, {
            ok: false,
            api_version: INTERNAL_API_VERSION,
            error: 'private_network_only',
            code: 'private_network_only',
            reason: proxyViolation,
            message: 'Internal GBrain API rejects requests forwarded from public proxies or tunnels.',
          });
          return;
        }
      }

      const callerKey = String(req.headers['x-gbrain-internal-caller'] ?? req.socket?.remoteAddress ?? 'local');
      const gate = breaker.enter(callerKey);
      if (!gate.ok) {
        sendJson(res, 429, {
          ok: false,
          api_version: INTERNAL_API_VERSION,
          error: 'circuit_breaker_open',
          code: 'circuit_breaker_open',
          message: `Internal protective circuit breaker tripped (${gate.reason}).`,
          retryable: true,
        }, { 'Retry-After': String(gate.retryAfterSec) });
        return;
      }

      try {
        const parsedUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
        const pathname = parsedUrl.pathname;
        const method = (req.method ?? 'GET').toUpperCase();

        if (method === 'GET' && pathname === '/internal/v1/health') {
          const query = Object.fromEntries(parsedUrl.searchParams.entries());
          const out = await handleHealth(deps, query);
          sendJson(res, out.status, out.body);
          return;
        }

        if (method === 'GET' && pathname.startsWith('/internal/v1/memories/writes/')) {
          const requestId = decodeURIComponent(pathname.slice('/internal/v1/memories/writes/'.length));
          const sp = parsedUrl.searchParams;
          const scope = {
            subject_id: sp.get('subject_id') ?? '',
            domain: sp.get('domain') ?? '',
            visibility: sp.get('visibility') ?? '',
            ...(sp.get('source_id') ? { source_id: sp.get('source_id')! } : {}),
            ...(sp.get('account_id') ? { account_id: sp.get('account_id')! } : {}),
            ...(sp.get('peer_id') ? { peer_id: sp.get('peer_id')! } : {}),
            ...(sp.get('entity') ? { entity: sp.get('entity')! } : {}),
          };
          const out = await handleWriteCheck(deps, { request_id: requestId, scope, applied: sp.get('applied') === 'true' });
          sendJson(res, out.status, out.body);
          return;
        }

        if (method !== 'POST') {
          sendJson(res, 405, {
            ok: false,
            api_version: INTERNAL_API_VERSION,
            error: 'method_not_allowed',
            code: 'method_not_allowed',
            message: `Method ${method} is not allowed on ${pathname}.`,
          });
          return;
        }

        const body = await readJsonBody(req, maxBodyBytes);
        let out: { status: number; body: Record<string, unknown> };
        switch (pathname) {
          case '/internal/v1/memories/write':
            out = await handleMemoryWrite(deps, body);
            break;
          case '/internal/v1/memories/writes/check':
            out = await handleWriteCheck(deps, body);
            break;
          case '/internal/v1/memories/withdraw':
            out = await handleMemoryWithdraw(deps, body);
            break;
          case '/internal/v1/memories/recall':
            out = await handleMemoryRecall(deps, body);
            break;
          case '/internal/v1/memories/search':
            out = await handleMemorySearch(deps, body);
            break;
          case '/internal/v1/memories/index':
            out = await handleMemoryIndex(deps, body);
            break;
          case '/internal/v1/memories/expand':
            out = await handleMemoryExpand(deps, body);
            break;
          case '/internal/v1/mental-models/get':
            out = await handleMentalModelGet(deps, body);
            break;
          case '/internal/v1/mental-models/list':
            out = await handleMentalModelList(deps, body);
            break;
          case '/internal/v1/mental-models/refresh':
            out = await handleMentalModelRefresh(deps, body);
            break;
          case '/internal/v1/consolidation/run':
            out = await handleConsolidationRun(deps, body);
            break;
          case '/internal/v1/consolidation/status':
            out = await handleConsolidationStatus(deps, body);
            break;
          case '/internal/v1/consolidation/triage':
            out = await handleConsolidationTriage(deps, body);
            break;
          case '/internal/v1/memories/utility/report':
            out = await handleUtilityReport(deps, body);
            break;
          case '/internal/v1/memories/utility/stats':
            out = await handleUtilityStats(deps, body);
            break;
          case '/internal/v1/peers/profile/upsert':
            out = await handlePeerProfileUpsert(deps, body);
            break;
          case '/internal/v1/peers/profile/get':
            out = await handlePeerProfileGet(deps, body);
            break;
          case '/internal/v1/peers/profile/list':
            out = await handlePeerProfileList(deps, body);
            break;
          case '/internal/v1/memories/dialectic':
            out = await handleMemoryDialectic(deps, body);
            break;
          case '/internal/v1/pages/list':
            out = await handlePagesList(deps, body);
            break;
          case '/internal/v1/pages/get':
            out = await handlePagesGet(deps, body);
            break;
          case '/internal/v1/pages/history':
            out = await handlePagesHistory(deps, body);
            break;
          case '/internal/v1/beliefs/history':
            out = await handleBeliefsHistory(deps, body);
            break;
          case '/internal/v1/feedback':
            out = await handleFeedback(deps, body);
            break;
          case '/internal/v1/ops/call':
            out = await handleOpsCall(deps, body);
            break;
          default:
            sendJson(res, 404, {
              ok: false,
              api_version: INTERNAL_API_VERSION,
              error: 'not_found',
              code: 'not_found',
              message: `Unknown internal endpoint: ${pathname}`,
            });
            return;
        }
        sendJson(res, out.status, out.body);
      } catch (err) {
        const formatted = formatErrorBody(err);
        sendJson(res, formatted.status, formatted.body as unknown as Record<string, unknown>);
      } finally {
        gate.release();
      }
    })();
  };
}

function socketInUse(path: string): Promise<boolean> {
  return new Promise(resolve => {
    const probe = net.createConnection(path);
    const done = (live: boolean) => { clearTimeout(timer); probe.destroy(); resolve(live); };
    const timer = setTimeout(() => done(false), 200);
    probe.once('connect', () => done(true));
    probe.once('error', () => done(false));
  });
}

function parsePositiveInt(raw: string | undefined): number | undefined {
  if (!raw || !raw.trim()) return undefined;
  const n = Number.parseInt(raw.trim(), 10);
  return Number.isFinite(n) && n >= 0 ? n : undefined;
}

/** Resolve CLI flags & environment variables for the internal direct server. Returns null when disabled. */
export function resolveInternalServerConfig(
  args: readonly string[],
  env: NodeJS.ProcessEnv = process.env,
): InternalServerOptions | null {
  const flagValue = (name: string): string | undefined => {
    const idx = args.indexOf(name);
    return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : undefined;
  };
  const socketPath = (flagValue('--internal-socket') ?? env.GBRAIN_INTERNAL_SOCKET)?.trim() || undefined;
  const portRaw = flagValue('--internal-port') ?? env.GBRAIN_INTERNAL_PORT;
  const port = parsePositiveInt(portRaw);
  const bind = (flagValue('--internal-bind') ?? env.GBRAIN_INTERNAL_BIND)?.trim() || '0.0.0.0';
  if (!socketPath && port === undefined) return null;
  const maxInflight = parsePositiveInt(env.GBRAIN_INTERNAL_MAX_INFLIGHT);
  const maxRequestsPerMinute = parsePositiveInt(env.GBRAIN_INTERNAL_MAX_RPM);
  const socketModeRaw = env.GBRAIN_INTERNAL_SOCKET_MODE?.trim();
  const socketMode = socketModeRaw && /^[0-7]{3,4}$/.test(socketModeRaw) ? Number.parseInt(socketModeRaw, 8) : undefined;
  const skillsDir = env.GBRAIN_INTERNAL_SKILLS_DIR?.trim() || undefined;
  return {
    ...(socketPath ? { socketPath } : { port, bind }),
    ...(socketMode !== undefined ? { socketMode } : {}),
    ...(maxInflight !== undefined && maxInflight > 0 ? { maxInflight } : {}),
    ...(maxRequestsPerMinute !== undefined && maxRequestsPerMinute > 0 ? { maxRequestsPerMinute } : {}),
    ...(skillsDir ? { skillsDir } : {}),
    secretMode: resolveSecretMode(env),
  };
}

/**
 * Start the dedicated private-network or Unix-domain-socket internal direct API server.
 * Hard-refuses any public TCP bind address and enforces private-network-only inbound checks.
 */
export async function startInternalApiServer(
  engine: BrainEngine,
  options: InternalServerOptions,
): Promise<InternalApiServerHandle> {
  const log = options.log ?? ((line: string) => console.error(line));
  await ensureInternalCognitiveSchema(engine);
  const config = ((await loadServeConfigs(engine)).operationConfig || { engine: engine.kind }) as GBrainConfig;
  const secretMode = options.secretMode ?? resolveSecretMode();

  const isUnix = Boolean(options.socketPath);
  let transport: { kind: InternalTransportKind; bind: string };

  if (isUnix) {
    const socketPath = options.socketPath!;
    mkdirSync(dirname(socketPath), { recursive: true });
    if (existsSync(socketPath)) {
      const st = lstatSync(socketPath);
      if (!st.isSocket()) {
        throw opError('invalid_params', `Refusing to overwrite non-socket path "${socketPath}".`, 'Choose a dedicated Unix socket path.', { reason: 'internal_bind_refused' });
      }
      if (await socketInUse(socketPath)) {
        throw opError('serve_port_in_use', `Internal Unix socket "${socketPath}" is already in use by another process.`, 'Stop the existing listener or pick a different socket path.');
      }
      unlinkSync(socketPath);
    }
    transport = { kind: 'unix_socket', bind: socketPath };
  } else {
    const bind = (options.bind ?? '0.0.0.0').trim();
    if (!isAllowedInternalBindHost(bind)) {
      throw opError(
        'invalid_params',
        `Internal direct API refuses public bind host "${bind}". Only 0.0.0.0, ::, loopback, or private LAN IPs are allowed.`,
        'Bind the internal direct API to 0.0.0.0, ::, 127.0.0.1, a private LAN IP, or a local Unix socket (--internal-socket).',
        { reason: 'internal_bind_refused' },
      );
    }
    const port = options.port ?? 0;
    if (!Number.isInteger(port) || port < 0 || port > 65535) {
      throw opError('invalid_params', `Invalid internal API port: ${String(options.port)}.`, 'Pass a TCP port between 1 and 65535 (or 0 for ephemeral).');
    }
    transport = { kind: 'private_tcp', bind: `${bind}:${port}` };
  }

  const skillsDir = options.skillsDir ?? (process.env.GBRAIN_INTERNAL_SKILLS_DIR?.trim() || undefined);
  const deps: InternalHandlerDeps = {
    engine,
    config,
    secretMode,
    transport,
    skillsDir,
    dialecticSynthesizer: options.dialecticSynthesizer,
    log,
  };
  const handler = createInternalApiRequestHandler(deps, {
    maxBodyBytes: options.maxBodyBytes,
    maxInflight: options.maxInflight,
    maxRequestsPerMinute: options.maxRequestsPerMinute,
  });
  const server = http.createServer(handler);

  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error) => {
      server.off('listening', onListening);
      reject(err);
    };
    const onListening = () => {
      server.off('error', onError);
      resolve();
    };
    server.once('error', onError);
    server.once('listening', onListening);
    if (isUnix) {
      server.listen(options.socketPath!);
    } else {
      server.listen(options.port ?? 0, (options.bind ?? '0.0.0.0').trim());
    }
  });

  let url: string | undefined;
  let socketPath: string | undefined;
  if (isUnix) {
    socketPath = options.socketPath!;
    try { chmodSync(socketPath, options.socketMode ?? 0o600); } catch { /* Windows/FS without POSIX chmod */ }
    log(`[gbrain serve] Internal direct API listening on unix://${socketPath}`);
  } else {
    const addr = server.address();
    const resolvedPort = typeof addr === 'object' && addr ? addr.port : (options.port ?? 0);
    const bindHost = (options.bind ?? '0.0.0.0').trim();
    const clientHost = WILDCARD_BIND_HOSTS.has(bindHost) ? '127.0.0.1' : bindHost;
    const hostFormatted = clientHost.includes(':') && !clientHost.startsWith('[') ? `[${clientHost}]` : clientHost;
    transport.bind = `${bindHost}:${resolvedPort}`;
    url = `http://${hostFormatted}:${resolvedPort}`;
    log(`[gbrain serve] Internal direct API listening on ${bindHost}:${resolvedPort} (private-network-only; public IPs blocked)`);
  }

  let closed = false;
  const close = async (): Promise<void> => {
    if (closed) return;
    closed = true;
    await new Promise<void>(resolve => {
      if (!server.listening) return resolve();
      const timer = setTimeout(() => resolve(), 2_000);
      timer.unref?.();
      server.close(() => {
        clearTimeout(timer);
        resolve();
      });
    });
    if (socketPath) {
      try { if (existsSync(socketPath)) unlinkSync(socketPath); } catch { /* best-effort cleanup */ }
    }
  };

  const deregister = registerCleanup('internal-api-close', close);
  return {
    server,
    transport,
    ...(url ? { url } : {}),
    ...(socketPath ? { socketPath } : {}),
    close: async () => {
      deregister();
      await close();
    },
  };
}
