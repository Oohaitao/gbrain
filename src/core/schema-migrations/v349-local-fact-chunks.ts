import type { Migration } from './types.ts';

// Derived local-model vectors. The original Fact is always the authority;
// deleting it cascades, and a changed text hash invalidates every old vector.
export const v349: Migration = {
  version: 349, name: 'local_fact_chunks', idempotent: true,
  sql: `
CREATE TABLE IF NOT EXISTS fact_embedding_chunks (
  fact_id BIGINT NOT NULL REFERENCES facts(id) ON DELETE CASCADE,
  chunk_index INTEGER NOT NULL,
  byte_start INTEGER NOT NULL,
  byte_end INTEGER NOT NULL,
  token_count INTEGER NOT NULL,
  fact_hash TEXT NOT NULL,
  embedding_model TEXT NOT NULL,
  embedding HALFvec(256) NOT NULL,
  PRIMARY KEY (fact_id, chunk_index)
);
CREATE INDEX IF NOT EXISTS idx_fact_embedding_chunks_hnsw
  ON fact_embedding_chunks USING hnsw (embedding halfvec_cosine_ops);
DO $rls$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles pr WHERE pg_has_role(current_user, pr.oid, 'USAGE') AND (pr.rolbypassrls OR pr.rolsuper)) THEN
    ALTER TABLE fact_embedding_chunks ENABLE ROW LEVEL SECURITY;
  END IF;
END $rls$;
-- Older local vectors were not measured with the model tokenizer.
UPDATE facts SET embedded_text_hash=NULL
  WHERE embedding_model='llama-server:embeddinggemma-2'
    AND NOT EXISTS (SELECT 1 FROM fact_embedding_chunks c WHERE c.fact_id=facts.id);
`,
};
