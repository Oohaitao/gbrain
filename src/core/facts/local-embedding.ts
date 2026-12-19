import type { BrainEngine } from '../engine.ts';
import { embed, getEmbeddingDimensions, getEmbeddingModel } from '../ai/gateway.ts';
import { localChunkMaxTokens, localChunkOverlap, usesLocalQueryTokenizer } from '../search/local-query-chunks.ts';
import { EMBED_MAX_CHARS } from '../ai/embed-batch-plan.ts';

export const LOCAL_FACT_MODEL = 'llama-server:embeddinggemma-2';
export function localFactEmbeddingEnabled(model?: string, dims?: number): boolean {
  try {
    const d = dims ?? getEmbeddingDimensions();
    return usesLocalQueryTokenizer(model ?? getEmbeddingModel()) && (d === 256 || d === 768);
  } catch { return false; }
}
export interface FactChunk { text: string; byte_start: number; byte_end: number; tokens: number }
export interface EmbeddedFactChunk extends FactChunk { embedding: Float32Array }

export async function splitLocalFact(fact: string, signal?: AbortSignal): Promise<FactChunk[]> {
  const maxTokens = localChunkMaxTokens();
  let cap = maxTokens;
  for (;;) {
    const response = await fetch(process.env.GBRAIN_EXACT_CHUNK_URL!, {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text: fact, max_tokens: cap, overlap: localChunkOverlap(cap) }),
      signal: AbortSignal.any([AbortSignal.timeout(30_000), ...(signal ? [signal] : [])]),
    });
    if (!response.ok) throw new Error(`fact tokenizer HTTP ${response.status}`);
    const { chunks } = await response.json() as { chunks: FactChunk[] };
    if (!chunks.length) throw new Error('fact tokenizer returned no chunks');
    const bytes = Buffer.from(fact);
    if (chunks[0].byte_start !== 0 || chunks.at(-1)!.byte_end !== bytes.length ||
        chunks.some((c, i) => bytes.subarray(c.byte_start, c.byte_end).toString('utf8') !== c.text ||
          (i > 0 && c.byte_start > chunks[i-1].byte_end))) throw new Error('fact tokenizer did not cover original text');
    if (chunks.every(c => c.tokens <= maxTokens && c.text.length <= EMBED_MAX_CHARS)) return chunks;
    cap = Math.floor(cap / 2);
    if (cap < 64) throw new Error('fact cannot fit local embedding input');
  }
}

export async function embedLocalFact(fact: string, signal?: AbortSignal): Promise<EmbeddedFactChunk[]> {
  const chunks = await splitLocalFact(fact, signal);
  const dims = getEmbeddingDimensions();
  const vectors = await embed(chunks.map(c => c.text), {
    embeddingModel: LOCAL_FACT_MODEL, dimensions: dims, inputType: 'document', abortSignal: signal,
  });
  return chunks.map((c, i) => ({ ...c, embedding: vectors[i] }));
}

/** For long facts do not pretend the first chunk is a whole-fact vector.
 * Called within the existing publication/backfill transaction. */
export async function installLocalFactChunks(tx: BrainEngine, id: string | number, fact: string, chunks: EmbeddedFactChunk[]): Promise<void> {
  const [parent] = await tx.executeRaw('SELECT id FROM facts WHERE id=$1 AND fact=$2', [id,fact]);
  if (!parent) return;
  await tx.executeRaw('DELETE FROM fact_embedding_chunks WHERE fact_id=$1', [id]);
  if (chunks.length > 1) {
    for (let i=0; i<chunks.length; i++) {
      const c=chunks[i];
      await tx.executeRaw(`INSERT INTO fact_embedding_chunks
        (fact_id,chunk_index,byte_start,byte_end,token_count,fact_hash,embedding_model,embedding)
        VALUES ($1,$2,$3,$4,$5,md5($6),$7,$8::halfvec)`,
        [id,i,c.byte_start,c.byte_end,c.tokens,fact,LOCAL_FACT_MODEL,`[${Array.from(c.embedding).join(',')}]`]);
    }
    await tx.executeRaw(`UPDATE facts SET embedding=NULL,embedding_model=$2,
      embedded_text_hash=md5(fact),embedded_at=now() WHERE id=$1 AND fact=$3`, [id,LOCAL_FACT_MODEL,fact]);
  }
}
