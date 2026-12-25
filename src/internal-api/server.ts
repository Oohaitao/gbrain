/**
 * Dedicated Loopback-Only / Unix-Domain-Socket Internal Native HTTP/JSON Server.
 *
 * Physical isolation guarantees (Section 3.3):
 *   - TCP bind strictly refuses ANY non-loopback host (0.0.0.0, ::, LAN IP, etc.).
 *   - Incoming TCP sockets are double-checked to ensure remoteAddress is loopback.
 *   - Unix domain socket binds with restrictive permissions (default 0o600) and
 *     reaps stale non-listening socket files safely.
 *   - Protective anti-runaway circuit breaker (max in-flight + per-caller burst
 *     ceiling) prevents accidental infinite loops without applying public
 *     multi-tenant rate limits or OAuth ceremony.
 *   - Completely independent of `serve-http.ts` so the external MCP + OAuth
 *     surface stays 100% untouched and backward-compatible.
 */

import http, { type IncomingMessage, type Server, type ServerResponse } from 'node:http';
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
} from './types.ts';
import { resolveSecretMode } from './scope.ts';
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
const DEFAULT_MAX_BODY_BYTES = 4 * 1024 * 1024;
const DEFAULT_MAX_INFLIGHT = 64;
const DEFAULT_MAX_REQ_PER_MIN = 1_200;

/** Strictly verify that a TCP bind target is loopback-only. */
export function isLoopbackHost(host: string): boolean {
  const normalized = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return LOOPBACK_HOSTS.has(normalized);
}

/** Verify incoming TCP peer address is loopback (Unix sockets have undefined remoteAddress). */
export function isLoopbackRemoteAddress(addr: string | undefined): boolean {
  if (!addr) return true; // Unix domain socket
  const normalized = addr.trim().toLowerCase();
  return normalized === '127.0.0.1'
    || normalized === '::1'
    || normalized === '::ffff:127.0.0.1';
}

export interface InternalApiServerHandle {
  server: Server;
  transport: { kind: 'loopback_tcp' | 'unix_socket'; bind: string };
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
  opts: { maxBodyBytes?: number; maxInflight?: number; maxRequestsPerMinute?: number; enforceLoopbackPeer?: boolean } = {},
): (req: IncomingMessage, res: ServerResponse) => void {
  const maxBodyBytes = opts.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  const breaker = new RunawayBreaker(
    opts.maxInflight ?? DEFAULT_MAX_INFLIGHT,
    opts.maxRequestsPerMinute ?? DEFAULT_MAX_REQ_PER_MIN,
  );
  const enforceLoopbackPeer = opts.enforceLoopbackPeer !== false;

  return (req: IncomingMessage, res: ServerResponse) => {
    void (async () => {
      if (enforceLoopbackPeer && deps.transport.kind === 'loopback_tcp' && !isLoopbackRemoteAddress(req.socket?.remoteAddress)) {
        sendJson(res, 403, {
          ok: false,
          api_version: INTERNAL_API_VERSION,
          error: 'loopback_only',
          code: 'loopback_only',
          message: 'Internal GBrain API accepts loopback connections only.',
        });
        return;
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
  const bind = (flagValue('--internal-bind') ?? env.GBRAIN_INTERNAL_BIND)?.trim() || '127.0.0.1';
  if (!socketPath && port === undefined) return null;
  const maxInflight = parsePositiveInt(env.GBRAIN_INTERNAL_MAX_INFLIGHT);
  const maxRequestsPerMinute = parsePositiveInt(env.GBRAIN_INTERNAL_MAX_RPM);
  const socketModeRaw = env.GBRAIN_INTERNAL_SOCKET_MODE?.trim();
  const socketMode = socketModeRaw && /^[0-7]{3,4}$/.test(socketModeRaw) ? Number.parseInt(socketModeRaw, 8) : undefined;
  return {
    ...(socketPath ? { socketPath } : { port, bind }),
    ...(socketMode !== undefined ? { socketMode } : {}),
    ...(maxInflight !== undefined && maxInflight > 0 ? { maxInflight } : {}),
    ...(maxRequestsPerMinute !== undefined && maxRequestsPerMinute > 0 ? { maxRequestsPerMinute } : {}),
    secretMode: resolveSecretMode(env),
  };
}

/**
 * Start the dedicated loopback-only or Unix-domain-socket internal direct API server.
 * Hard-refuses any non-loopback TCP bind address.
 */
export async function startInternalApiServer(
  engine: BrainEngine,
  options: InternalServerOptions,
): Promise<InternalApiServerHandle> {
  const log = options.log ?? ((line: string) => console.error(line));
  const config = ((await loadServeConfigs(engine)).operationConfig || { engine: engine.kind }) as GBrainConfig;
  const secretMode = options.secretMode ?? resolveSecretMode();

  const isUnix = Boolean(options.socketPath);
  let transport: { kind: 'loopback_tcp' | 'unix_socket'; bind: string };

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
    const bind = (options.bind ?? '127.0.0.1').trim();
    if (!isLoopbackHost(bind)) {
      throw opError(
        'invalid_params',
        `Internal direct API refuses non-loopback bind host "${bind}". Only 127.0.0.1, ::1, or localhost are allowed.`,
        'Bind the internal direct API strictly to 127.0.0.1, ::1, or a local Unix domain socket (--internal-socket).',
        { reason: 'internal_bind_refused' },
      );
    }
    const port = options.port ?? 0;
    if (!Number.isInteger(port) || port < 0 || port > 65535) {
      throw opError('invalid_params', `Invalid internal API port: ${String(options.port)}.`, 'Pass a TCP port between 1 and 65535 (or 0 for ephemeral).');
    }
    transport = { kind: 'loopback_tcp', bind: `${bind}:${port}` };
  }

  const deps: InternalHandlerDeps = { engine, config, secretMode, transport, log };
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
      server.listen(options.port ?? 0, (options.bind ?? '127.0.0.1').trim());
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
    const bindHost = (options.bind ?? '127.0.0.1').trim();
    const hostFormatted = bindHost.includes(':') && !bindHost.startsWith('[') ? `[${bindHost}]` : bindHost;
    transport.bind = `${bindHost}:${resolvedPort}`;
    url = `http://${hostFormatted}:${resolvedPort}`;
    log(`[gbrain serve] Internal direct API listening on ${url} (loopback-only)`);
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
