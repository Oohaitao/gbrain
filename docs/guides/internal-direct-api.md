# Internal Native Direct API (Private Network / Optional Unix Socket)

GBrain exposes two independent surfaces from the same resident process:

1. **External Standard MCP + OAuth Surface** (`gbrain serve --http --port 30082`): unchanged, serving external agents (Codex, Claude Code, AGY, ChatGPT, remote clients) with full OAuth 2.1 and MCP Streamable HTTP compatibility.
2. **Internal Native Direct JSON API** (`--internal-port` / optional `--internal-socket`): dedicated private-network-only JSON plane for trusted intranet hosts and containers (Home-Intel, Home-AMD, Windows 11 LAN workstations, OpenMausBot Node host, Alpha-X Python workers, and Docker bridge containers). Eliminates internal OAuth token exchange, MCP handshake ceremony, hidden-tool unlocking (`request_tools`), text-fence unwrapping, and container `docker exec` withdrawal workarounds.

## Private-Network Isolation Rules (Allow Intranet, Block Public Internet)

- **Private-Network TCP (`--internal-port` / `GBRAIN_INTERNAL_PORT`, recommended port `30083`)**:
  - `--internal-bind` / `GBRAIN_INTERNAL_BIND` defaults to `0.0.0.0` (allows `0.0.0.0`, `::`, loopback `127.0.0.1`/`::1`/`localhost`, RFC1918 private LAN IPs, CGNAT/Tailscale `100.64.0.0/10`, and IPv6 ULA/link-local `fc00::/7`/`fe80::/10`) so Docker bridge containers can map `-p 30083:30083` directly and LAN peers can connect over HTTP. Public IPs and public hostnames are hard-refused at startup (`internal_bind_refused`).
  - **Per-request inbound enforcement**: every HTTP request validates `socket.remoteAddress` against loopback, RFC1918 (`10/8`, `172.16/12`, `192.168/16`), CGNAT/Tailscale (`100.64/10`), IPv6 ULA (`fc00::/7`), link-local (`fe80::/10`), and IPv4-mapped IPv6 equivalents. Any public IP is hard-blocked with HTTP `403` (`code: "private_network_only"`).
  - **Anti-public-reverse-proxy guardrail**: requests carrying `CF-Connecting-IP`, `True-Client-IP`, or an `X-Forwarded-For` containing any public/non-private IP are unconditionally rejected with HTTP `403 private_network_only`.
  - **Hard operational rule**: NEVER expose port `30083` through Cloudflare Tunnel, nginx/Caddy public vhosts, or router port-forwarding.
- **Optional Unix Domain Socket (`--internal-socket` / `GBRAIN_INTERNAL_SOCKET`)**: still supported for same-host deployments (default mode `0600`, configurable via `GBRAIN_INTERNAL_SOCKET_MODE`).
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
| `POST /internal/v1/ops/call` | Allowlisted read-only internal ops (`sources_list`, `entity`, `context_pack`, `delta`, `list_skills`, `get_skill`, `get_stats`, `whoami`) with 5D pre-check + post-filter |
| `POST /internal/v1/memories/index` | Phase 2 L0 compact progressive disclosure index (budget-packed, prioritizes counterexamples & authority whitelist, optional same-window active `skills[]`, Chinese temporal parsing) |
| `POST /internal/v1/memories/expand` | Phase 2 L1 (timeline neighbors, causal chain, temporal edges, counterexamples) & L2 (full original text, provenance, versions, skill files) expansion with strict 5D verification |
| `POST /internal/v1/mental-models/get` | Phase 2 subject+topic mental model lookup (with optional version history) |
| `POST /internal/v1/mental-models/list` | Phase 2 scoped mental model listing (`stale_only`, `q`, pagination) |
| `POST /internal/v1/mental-models/refresh` | Phase 2 mental model refresh preserving `prior_view`, `causal_links`, `supporting_refs`, `counterexample_refs`, `validity_boundary`, `invalidation_conditions`, and immutable version history |
| `POST /internal/v1/consolidation/run` | Phase 2 five-scale (`day`/`week`/`month`/`quarter`/`year`) incremental consolidation with pre-consolidation deterministic triage, timezone watermarks (`Asia/Shanghai`), zero-LLM empty windows, surgical per-segment keys, and authority preservation |
| `POST /internal/v1/consolidation/status` | Phase 2 consolidation watermarks, segments, authority whitelist counts, and Phase 3 `triage_summary` |
| `POST /internal/v1/memories/utility/report` | Phase 3 idempotent batch utility feedback (`shown` \| `cited` \| `refuted` \| `independent_verified`) with 5D ownership verification, overlapping-window rejection, non-destructive `cold_archived` lifecycle, and permanent whitelist immunity |
| `POST /internal/v1/memories/utility/stats` | Phase 3 per-fact utility metrics, computed `utility_weight`, and cold-archive distribution within caller scope |
| `POST /internal/v1/consolidation/triage` | Phase 3 standalone deterministic zero-LLM pre-consolidation triage (`keep` / `whitelist_bypass` / `cold_archived` / `skipped`) |
| `POST /internal/v1/peers/profile/upsert` | Phase 3 symmetric `owner` / `self` / `peer` profile upsert with self-attribution guard, 5D evidence ref verification, and immutable version history |
| `POST /internal/v1/peers/profile/get` | Phase 3 symmetric peer profile lookup (A↔B bidirectional, optional `include_history` and `known_as_of`) |
| `POST /internal/v1/peers/profile/list` | Phase 3 scoped peer profile listing (`peer_role`, `stale_only`, pagination) |
| `POST /internal/v1/memories/dialectic` | Phase 3 on-demand zero-LLM dialectic synthesis with `evolution_timeline`, `supporting_evidence`, `counterexamples`, `open_uncertainties`, verifiable `citations`, strict withdrawn exclusion, and `known_as_of` zero future leakage |

## Phase 2 & Phase 3 Sidecar Schema (Additive & Idempotent)

Created via `CREATE TABLE IF NOT EXISTS` (zero alteration to managed-writer-guarded tables):
- **Phase 2**: `internal_memory_meta`, `internal_temporal_edges`, `internal_mental_models`, `internal_mental_model_versions`, `internal_consolidation_watermarks`, `internal_consolidation_segments`, `internal_withdrawn_pages`, `internal_noop_receipts`.
- **Phase 3**: `internal_utility_events`, `internal_memory_utility`, `internal_triage_log`, `internal_peer_profiles`, `internal_peer_profile_versions`.

## Enabling & Rollback

### Option A: Docker Bridge / Intranet HTTP on Port 30083 (Recommended Default)
```bash
# Container env (with Docker port mapping -p 30083:30083):
GBRAIN_INTERNAL_PORT=30083
GBRAIN_INTERNAL_BIND=0.0.0.0
# Or via CLI:
gbrain serve --http --port 30082 --bind 0.0.0.0 --internal-port 30083 --internal-bind 0.0.0.0
```
- Same-host callers use `http://127.0.0.1:30083`; LAN peers (Home-AMD, Windows 11, other hosts) use `http://<Home-Intel-LAN-IP>:30083`.
- **WARNING**: Never publish port `30083` to Cloudflare Tunnel, public reverse proxies, or WAN port-forwarding. Inbound public IPs and public proxy headers are blocked with `403 private_network_only`.

### Option B: Optional Local Unix Domain Socket
```bash
# Container env (host /app/gbrain/gbrain_data mounted at container /data):
GBRAIN_INTERNAL_SOCKET=/data/internal.sock
GBRAIN_INTERNAL_SOCKET_MODE=0660
# Host client env (OpenMausBot Node & Alpha-X Python):
# GBRAIN_INTERNAL_SOCKET=/app/gbrain/gbrain_data/internal.sock
```

### Build & Rollback
1. Build Linux x64 binary: `bun run build:all` (or `bun run build` on Linux host).
2. Backup `/app/gbrain/cpu/gbrain` to `/app/gbrain/cpu/gbrain.bak.<commit>` before replacing.
3. Rollback: restore `/app/gbrain/cpu/gbrain.bak.<commit>`, unset `GBRAIN_INTERNAL_PORT` / `GBRAIN_INTERNAL_SOCKET`, and restart the container. External MCP (`:30082`) remains unchanged throughout.
