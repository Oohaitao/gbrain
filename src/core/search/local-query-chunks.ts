/** Exact query planning for the self-hosted EmbeddingGemma adapter.
 * Keep the caller's original query for lexical search and identity filters.
 * Only the text embedding arm is split; each piece retains the query prefix.
 */
import { EMBED_MAX_CHARS } from '../ai/embed-batch-plan.ts';

export const LOCAL_QUERY_MAX_TOKENS = 512;
const MODEL = 'llama-server:embeddinggemma-2';

export function usesLocalQueryTokenizer(model: string | undefined): boolean {
  return model === MODEL && !!process.env.GBRAIN_EXACT_CHUNK_URL;
}

async function request<T>(url: string, body: unknown): Promise<T> {
  const r = await fetch(url, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body), signal: AbortSignal.timeout(30_000),
  });
  if (!r.ok) throw new Error(`local query tokenizer HTTP ${r.status}`);
  return await r.json() as T;
}

/** null means the original query fits: use the unmodified upstream path. */
export async function planLocalQuery(query: string, prefix: string, model: string | undefined): Promise<string[] | null> {
  if (!usesLocalQueryTokenizer(model)) return null;
  const chunkUrl = process.env.GBRAIN_EXACT_CHUNK_URL!;
  const tokenUrl = chunkUrl.replace(/\/chunk\/?$/, '/tokenize');
  const count = async (content: string) =>
    (await request<{ tokens: number[] }>(tokenUrl, { content, add_special: true })).tokens.length;
  const byteFits = (s: string) => Buffer.byteLength(s, 'utf8') <= EMBED_MAX_CHARS;
  if (await count(prefix + query) <= LOCAL_QUERY_MAX_TOKENS && byteFits(prefix + query)) return null;
  // Reserve the prefix's full token count (including special tokens), then
  // validate the complete input. Reduce the chunk cap only if a tokenizer
  // boundary or gateway UTF-8 size cap requires it. Never truncate the query.
  let cap = LOCAL_QUERY_MAX_TOKENS - (prefix ? await count(prefix) : 0);
  while (cap >= 3) {
    const { chunks } = await request<{ chunks: { text: string; tokens: number }[] }>(
      chunkUrl, { text: query, max_tokens: cap, overlap: 50 },
    );
    if (chunks.length === 0) throw new Error('local query tokenizer returned no chunks');
    let fits = true;
    for (const c of chunks) {
      if (!byteFits(prefix + c.text) || c.tokens > cap ||
          (prefix && await count(prefix + c.text) > LOCAL_QUERY_MAX_TOKENS)) {
        fits = false; break;
      }
    }
    if (fits) return chunks.map(c => c.text);
    cap = Math.floor(cap / 2);
  }
  throw new Error('local query prefix or input cannot fit the embedding limit');
}
