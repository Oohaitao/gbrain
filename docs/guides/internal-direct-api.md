# Internal Native Direct API (Loopback / Unix Socket)

GBrain exposes two independent surfaces from the same resident process:

1. **External Standard MCP + OAuth Surface** (`gbrain serve --http --port 30082`): unchanged, serving external agents (Codex, Claude Code, AGY, ChatGPT, remote clients) with full OAuth 2.1 and MCP Streamable HTTP compatibility.
2. **Internal Native Direct JSON API** (`--internal-port` / `--internal-socket`): dedicated local-only JSON plane for co-located trusted processes (OpenMausBot Node host and Alpha-X Python workers). Eliminates internal OAuth token exchange, MCP handshake ceremony, hidden-tool unlocking (`request_tools`), text-fence unwrapping, and container `docker exec` withdrawal workarounds.

## Physical Isolation Rules

- **Loopback TCP (`--internal-port` / `GBRAIN_INTERNAL_PORT`)**: binds **strictly** to `127.0.0.1`, `::1`, or `localhost` (`--internal-bind` / `GBRAIN_INTERNAL_BIND`). Any non-loopback address (`0.0.0.0`, `::`, LAN IP) is **hard-refused** at startup (`internal_bind_refused`). Incoming peer addresses are re-verified as loopback on every request.
- **Unix Domain Socket (`--internal-socket` / `GBRAIN_INTERNAL_SOCKET`)**: binds a local socket file (default mode `0600`, configurable via `GBRAIN_INTERNAL_SOCKET_MODE`, e.g. `0660` for container-to-host shared volume mounts such as `/app/gbrain/gbrain_data/internal.sock`). Never reachable over any network interface.
- **Runaway Circuit Breaker**: protective in-flight cap (`GBRAIN_INTERNAL_MAX_INFLIGHT`, default `64`) and per-caller burst fuse (`GBRAIN_INTERNAL_MAX_RPM`, default `1200`), preventing runaway loops without imposing public multi-tenant rate limits.

## Mandatory 5-Dimension Logical Isolation (`scope`)

Every memory, page, belief, and withdrawal call must include an explicit `scope` object:

```json
{
  "subject_id": "openmausbot-self-chief-0",
  "domain": "agent_private",
  "visibility": "private",
  "source_id": "default",
  "account_id": "1",
  "peer_id": "agent-2",
  "entity": "openmausbot-self-chief-0"
}
```

| `domain` | Required `visibility` | Required Fields | Boundary Guarantee |
| :--- | :--- | :--- | :--- |
| `agent_private` | `private` | `subject_id` | Isolated per agent subject; never visible to other agents or shared queries |
| `account_private` | `private` | `subject_id`, `account_id` | Isolated per trading/business account; cross-account recall/withdraw strictly zero |
| `shared_knowledge` | `world` | `subject_id` | Rejects private visibility and restricted agent/account slugs |
| `user_fact` | `private` \| `world` | `subject_id` | Scoped to owner/user facts |
| `peer_relation` | `private` \| `world` | `subject_id`, `peer_id` | Symmetric peer relationship scope |

## Endpoints (`/internal/v1`)

| Method & Path | Purpose |
| :--- | :--- |
| `GET /internal/v1/health` | Database liveness, embedding readiness (`?probe_embedding=1`), degraded flags, transport info, capabilities |
| `POST /internal/v1/memories/write` | Atomic fact (`kind: "fact"`) or document (`kind: "document"`) write with 5D scope check, secret redaction/blocking (`GBRAIN_INTERNAL_SECRET_MODE=redact\|block\|off`, default `redact`), untrusted external tagging, and `request_id` idempotency |
| `GET /internal/v1/memories/writes/:requestId` & `POST /internal/v1/memories/writes/check` | Deterministic idempotency check (`write_status`: `committed` \| `pending` \| `failed` \| `not_found`), isolated by caller scope |
| `POST /internal/v1/memories/withdraw` | Native withdrawal for `agent_private`, `account_private`, and `shared_knowledge` facts after ownership verification (no `docker exec`) |
| `POST /internal/v1/memories/recall` | Fact + page recall with 5D filtering, optional multi-hop `relational`, `crag` confidence grading, `since`/`until` temporal bounds, and explicit `degraded_reasons` |
| `POST /internal/v1/memories/search` | Direct hybrid search (vector + CJK keyword + multi-hop relational + temporal bounds + CRAG self-check + rerank) |
| `POST /internal/v1/pages/list` | Scoped page directory listing |
| `POST /internal/v1/pages/get` | Scoped page read supporting byte/cursor windows, valid-time `as_of`, and recorded-time `known_as_of` |
| `POST /internal/v1/pages/history` | Scoped `versions` (with optional `known_as_of` / `diff`) and `links` (with temporal edges) |
| `POST /internal/v1/beliefs/history` | Belief ledger event history (`events`) and recorded-time reconstruction (`page_at_time`) |
| `POST /internal/v1/feedback` | Retrieval quality feedback (`rate_answer`) |
| `POST /internal/v1/ops/call` | Allowlisted read-only internal ops (`sources_list`, `entity`, `context_pack`, `delta`, `list_skills`, `get_skill`, `get_stats`, `whoami`) |

## Enabling & Rollback

### Option A: Shared Unix Domain Socket (Recommended for Docker bridge containers)
```bash
# Container env (mounted volume /app/gbrain/gbrain_data shared with host):
GBRAIN_INTERNAL_SOCKET=/app/gbrain/gbrain_data/internal.sock
GBRAIN_INTERNAL_SOCKET_MODE=0660
```

### Option B: Loopback TCP (Recommended for host-networked or bare-metal deploys)
```bash
gbrain serve --http --port 30082 --bind 0.0.0.0 --internal-port 30083 --internal-bind 127.0.0.1
# or via env:
GBRAIN_INTERNAL_PORT=30083
GBRAIN_INTERNAL_BIND=127.0.0.1
```

### Build & Rollback
1. Build Linux x64 binary: `bun run build:all` (or `bun run build` on Linux host).
2. Backup `/app/gbrain/cpu/gbrain` to `/app/gbrain/cpu/gbrain.bak.<commit>` before replacing.
3. Rollback: restore `/app/gbrain/cpu/gbrain.bak.<commit>`, unset `GBRAIN_INTERNAL_PORT` / `GBRAIN_INTERNAL_SOCKET`, and restart the container. External MCP (`:30082`) remains unchanged throughout.
