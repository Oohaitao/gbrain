import { afterAll, beforeAll, expect, test } from 'bun:test';
import { PGLiteEngine } from '../src/core/pglite-engine.ts';
import { configureGateway, resetGateway } from '../src/core/ai/gateway.ts';
import { collectFactCandidates, countUncomparableFacts } from '../src/core/search/fact-relevance.ts';
import { installLocalFactChunks, LOCAL_FACT_MODEL } from '../src/core/facts/local-embedding.ts';
import { countStaleFactEmbeddings } from '../src/core/facts/embedding-identity.ts';

const e = new PGLiteEngine();
const prior = process.env.GBRAIN_EXACT_CHUNK_URL;
const vector = (i: number) => Float32Array.from({ length: 256 }, (_, j) => i === j ? 1 : 0);
let id: number;
const full = 'Example fact: first section. Last section: sapphire calibration.';
beforeAll(async () => {
  process.env.GBRAIN_EXACT_CHUNK_URL = 'http://127.0.0.1:30080/chunk';
  configureGateway({ embedding_model: LOCAL_FACT_MODEL, embedding_dimensions: 256, env: {} });
  await e.connect({});
  await e.initSchema();
  await e.setConfig('embedding_model', LOCAL_FACT_MODEL);
  await e.setConfig('embedding_dimensions', '256');
  const row = await e.insertFact({ fact: full, kind: 'fact', source: 'fixture', visibility: 'private', confidence: 1 }, { source_id: 'default' });
  id = Number(row.id);
  const first = 'Example fact: first section. ';
  const chunks = [ { text: first, byte_start: 0, byte_end: Buffer.byteLength(first), tokens: 9, embedding: vector(0) },
    { text: full.slice(first.length), byte_start: Buffer.byteLength(first), byte_end: Buffer.byteLength(full), tokens: 8, embedding: vector(1) } ];
  await e.transaction(tx => installLocalFactChunks(tx, id, full, chunks));
});
afterAll(async () => {
  await e.disconnect(); resetGateway();
  if (prior === undefined) delete process.env.GBRAIN_EXACT_CHUNK_URL;
  else process.env.GBRAIN_EXACT_CHUNK_URL = prior;
});
test('child vectors match an authorized fact once and return its original text', async () => {
  const scope = { sourceId: 'default', worldOnly: false, excludePrivate: false };
  const opts = { depth: { keyword: 10, cosine: 10, entity: 10 }, cosineForAll: true };
  const result = await collectFactCandidates(e, 'unrelated phrase', scope, [vector(1), vector(0)], opts);
  expect(result.candidates.filter(r => r.id === id)).toHaveLength(1);
  expect(result.candidates.find(r => r.id === id)?.fact).toBe(full);
  expect(result.candidates.find(r => r.id === id)?.similarity).toBeCloseTo(1);
  expect(await countUncomparableFacts(e, scope, undefined, 256)).toEqual([]);
  expect((await countStaleFactEmbeddings(e, LOCAL_FACT_MODEL, 256, 'default')).count).toBe(0);
  const remote = await collectFactCandidates(e, 'unrelated phrase', { ...scope, worldOnly: true }, vector(1), opts);
  expect(remote.candidates.some(r => r.id === id)).toBe(false);
});
test('editing invalidates child vectors; deleting the parent cascades', async () => {
  await e.executeRaw('UPDATE facts SET fact=$2 WHERE id=$1', [id, 'A changed fact.']);
  expect((await countStaleFactEmbeddings(e, LOCAL_FACT_MODEL, 256, 'default')).count).toBe(1);
  const result = await collectFactCandidates(e, 'unrelated phrase', { sourceId: 'default', worldOnly: false, excludePrivate: false }, vector(1), { depth: { keyword: 10, cosine: 10, entity: 10 } });
  expect(result.candidates.some(r => r.id === id)).toBe(false);
  await e.executeRaw('DELETE FROM facts WHERE id=$1', [id]);
  expect(await e.executeRaw('SELECT fact_id FROM fact_embedding_chunks WHERE fact_id=$1', [id])).toEqual([]);
});
