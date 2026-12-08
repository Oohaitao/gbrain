# Local EmbeddingGemma retrieval (Oohaitao self-hosted profile)

This profile keeps the existing PostgreSQL/pgvector database and the local
EmbeddingGemma 2 GGUF adapter. No additional vector table or service is required.

## Deployment contract

The existing CPU adapter exposes OpenAI-compatible `/v1/embeddings`,
`/tokenize` and `/chunk`. The latter two return the real model token count
(including special tokens) and UTF-8 spans. Use these environment settings
in the GBrain service, not the llama-server process:

```sh
GBRAIN_EMBEDDING_MODEL=llama-server:embeddinggemma-2
GBRAIN_EMBEDDING_DIMENSIONS=256
LLAMA_SERVER_BASE_URL=http://embedding:30080/v1
GBRAIN_EXACT_CHUNK_URL=http://embedding:30080/chunk
GBRAIN_MAX_CHUNK_TOKENS=512
```

The serving profile is CPU INT4, eight threads, one llama.cpp slot,
512 input tokens including specials, 50-token target overlap, normalized
256-dimensional output. The original document is preserved independently
of the embedding context limit. The write-side exact tokenizer adapter is
ported from the previously deployed 0.60.411.0 patch; document sanitization
and source/visibility policies remain upstream-owned.

## Query behavior

- An input that fits the embedding context follows the upstream single-vector
  path. The exact-token route applies only to the configured local model,
  not hosted/alternative embedding models.
- A longer query is split before the gateway's input cap. Each part reserves
  the actual query-prefix token cost, and the original query is retained for
  lexical retrieval and identity filters. Each part uses its own embedding
  request and vector recall, serially to match the one-slot local engine.
- Query chunks share one total RRF vote budget. Native page-grain RRF aggregates
  votes per (source_id, slug); multiple hits remain available for evidence
  delivery. No averaged query vector or first-piece cosine is used for the
  whole query, and no single-vector semantic result-cache entry is used.
- The upstream failure contracts remain: real tokenizer/provider/vector errors
  are reported as degraded recall, partial successful arms are retained.
  A valid long input no longer fails merely because it exceeds 512 tokens.
- The long-query path covers document chunks. Saved-fact vector matching still
  takes one query embedding upstream; a long query intentionally does not
  supply a misleading averaged/first-piece embedding to that arm.
  RRF is a ranking signal, not a calibrated whole-document duplicate threshold.

## Native document delivery (recommended operator settings)

```sh
gbrain config set search.return_unit window
gbrain config set search.return_window 1
gbrain config set search.return_budget_default 8192
gbrain config set search.collapse true
```

These settings are opt-in deployment configuration, not a forced upstream
default. Native evidence delivery groups matching chunks by page, merges
overlapping windows, and respects the read scope and output budget. Request
`fields: full` to receive `delivered.chunk_ids` and `match_spans`.
The window/page/section grouping is applied after ranked candidate selection;
a request for K results may return fewer than K distinct documents.
Use `return_unit: chunk` for individual hits, `section` or `page` for
broader context, and `get_page` (with pagination for large bodies) to read
the complete original.

The existing cosine-based rerank adapter is compatible with the upstream
`llama-server-reranker` provider. An independent cross-encoder can be
configured through `search.reranker.model` and its provider base URL after
model-specific evaluation; no change to the vector schema is required.
The benchmark below disables reranking to isolate the document recall change.

## Validation

```sh
bun test test/search/local-query-chunks.serial.test.ts
bun test test/search/fusion-lists.test.ts test/search/rrf-page-grain.test.ts
bun test test/evidence-delivery.test.ts test/embed-oversize-heal.test.ts
bun scripts/bench/local-embedding-query.ts 10000
# Include the existing local cosine rerank adapter:
GBRAIN_BENCH_RERANK_URL=http://127.0.0.1:30081/v1 bun scripts/bench/local-embedding-query.ts 10000
# Optional larger CPU acceptance runs:
bun scripts/bench/local-embedding-query.ts 50000
bun scripts/bench/local-embedding-query.ts 100000
```

The benchmark creates a disposable in-memory PGLite brain and uses the
local CPU adapter (default http://127.0.0.1:30080, override with
`GBRAIN_BENCH_EMBED_URL`). It checks exact token limits, original
preservation, all embeddings, short Chinese retrieval, whole-document
multi-vector retrieval, and page-grouped evidence. It does not migrate or
write the production brain.

## Local Fact embeddings (schema v349)

The local 256-dimensional profile uses the same exact tokenizer for saved
facts. A short fact keeps its existing single vector; a long fact keeps its
complete original in `facts.fact`, with one vector per exact chunk in
`fact_embedding_chunks`. The chunk rows store byte spans, actual token
counts, the parent text hash and the model identity. Deleting the parent
cascades; changing the fact invalidates the old vectors immediately.
The table is derived data, not another authority or another collection of
facts. Existing source, visibility, trust, validity and withdrawal rules
continue to govern retrieval.

`remember` prepares long-fact vectors outside the transaction and publishes
them with the original Fact. Other imported/extracted facts that have no
embedding are handled by the existing maintenance/backfill path. The
same backfill now accepts oversized local facts, checks the real tokenizer,
and writes the complete vector set atomically. Long facts intentionally have
no representative single vector in `facts.embedding`: native whole-claim
cosine dedup/supersession is not inferred from one matching fragment.
Exact fingerprint dedup remains unchanged.

Fact question recall and the query facts arm reuse all original query
vectors and score each fact by its strongest query/chunk cosine, combined
with the native keyword/entity ranking. The scoped parent is returned once,
with its original text, subject to existing response budgets. The local
profile uses exact scoped cosine aggregation (not an ANN-only candidate
pool), suitable for the current personal knowledge base. HNSW exists on
the derived vector table for future large-corpus optimization.
`recall --question` accepts up to 100,000 characters in this local profile;
other embedding providers retain their existing contract.

Historical backfill (one source at a time, local inference):
```sh
gbrain embed --stale --facts --source default --dry-run --json
gbrain embed --stale --facts --source default --yes --max-cost-usd 0 --max-facts 100 --batch-size 4 --budget-ms 60000 --json
```

The v349 migration marks the old local single-vector signatures stale once
so historical rows can be measured with the exact tokenizer. No original
Fact text is changed. Native withdrawal, expiration and audit exclusions
still apply to the historical backfill.
