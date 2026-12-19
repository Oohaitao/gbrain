import { afterAll, beforeAll, describe, expect, test } from 'bun:test';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { planLocalQuery } from '../../src/core/search/local-query-chunks.ts';
import { composeFusionLists, type VectorArm } from '../../src/core/search/fusion-lists.ts';
import { configureGateway, resetGateway } from '../../src/core/ai/gateway.ts';
import { PGLiteEngine } from '../../src/core/pglite-engine.ts';
import { saveConfig } from '../../src/core/config.ts';
import { hybridSearchCached } from '../../src/core/search/hybrid.ts';
import { installFixtureChunks } from '../helpers/page-projection.ts';
import type { HybridSearchMeta, SearchResult } from '../../src/core/types.ts';
import { deliverEvidence, resolveEvidencePlan } from '../../src/core/search/evidence-delivery.ts';

const model = 'llama-server:embeddinggemma-2';
const dims = 256;
const words = (s: string) => s.trim().split(/\s+/).filter(Boolean);
const vector = (s: string) => {
  const v = Array(dims).fill(0);
  v[s.includes('tailmarker') ? 1 : s.includes('headmarker') ? 0 : 2] = 1;
  return v;
};
const oldUrl = process.env.GBRAIN_EXACT_CHUNK_URL;
const oldHome = process.env.GBRAIN_HOME;
const oldMaxTokens = process.env.GBRAIN_MAX_CHUNK_TOKENS;
let home: string;
let server: ReturnType<typeof Bun.serve>;
let engine: PGLiteEngine;
let sent: string[] = [];

beforeAll(async () => {
  home = mkdtempSync(join(tmpdir(), 'gbrain-local-query-test-'));
  process.env.GBRAIN_HOME = home;
  server = Bun.serve({ hostname: '127.0.0.1', port: 0, async fetch(req) {
    const path = new URL(req.url).pathname;
    const body = await req.json() as any;
    if (path === '/tokenize') return Response.json({ tokens: Array(words(body.content).length + 2).fill(1) });
    if (path === '/chunk') {
      const w = words(body.text);
      const size = body.max_tokens - 2;
      const step = size - Math.min(body.overlap, Math.floor(body.max_tokens / 3));
      const chunks = [];
      for (let i = 0; i < w.length; i += step) {
        const text = w.slice(i, i + size).join(' ');
        chunks.push({ text, tokens: words(text).length + 2 });
        if (i + size >= w.length) break;
      }
      return Response.json({ chunks });
    }
    if (path === '/v1/embeddings') {
      const inputs = Array.isArray(body.input) ? body.input : [body.input];
      sent.push(...inputs);
      if (inputs.some((x: string) => words(x).length + 2 > 512)) return Response.json({ error: { message: 'oversized' } }, { status: 400 });
      return Response.json({ object: 'list', model: 'embeddinggemma-2',
        data: inputs.map((x: string, index: number) => ({ object: 'embedding', index, embedding: vector(x) })),
        usage: { prompt_tokens: 1, total_tokens: 1 } });
    }
    return Response.json({}, { status: 404 });
  } });
  process.env.GBRAIN_EXACT_CHUNK_URL = `http://127.0.0.1:${server.port}/chunk`;
  process.env.GBRAIN_MAX_CHUNK_TOKENS = '512';
  resetGateway();
  configureGateway({ embedding_model: model, embedding_dimensions: dims,
    base_urls: { 'llama-server': `http://127.0.0.1:${server.port}/v1` }, env: {} });
  saveConfig({ engine: 'pglite', embedding_model: model, embedding_dimensions: dims });
  engine = new PGLiteEngine();
  await engine.connect({});
  await engine.initSchema({ embedding: { model, dimensions: dims } });
  await engine.setConfig('search.reranker.enabled', 'false');
  await engine.setConfig('search.mode', 'conservative');
}, 60_000);

afterAll(async () => {
  try { await engine?.disconnect(); } finally {
    server?.stop(true); resetGateway();
    if (oldUrl === undefined) delete process.env.GBRAIN_EXACT_CHUNK_URL; else process.env.GBRAIN_EXACT_CHUNK_URL = oldUrl;
    if (oldHome === undefined) delete process.env.GBRAIN_HOME; else process.env.GBRAIN_HOME = oldHome;
    if (oldMaxTokens === undefined) delete process.env.GBRAIN_MAX_CHUNK_TOKENS; else process.env.GBRAIN_MAX_CHUNK_TOKENS = oldMaxTokens;
    if (home) rmSync(home, { recursive: true, force: true });
  }
});

describe('local exact query plan', () => {
  test('512 includes special tokens, 513 splits, prefix headroom is preserved', async () => {
    expect(await planLocalQuery('word '.repeat(510), '', model)).toBeNull();
    const split = await planLocalQuery('headmarker ' + 'word '.repeat(509) + 'tailmarker', '', model);
    expect(split?.length).toBe(2);
    expect(split?.at(-1)).toContain('tailmarker');
    const prefix = 'search instruction ';
    const prefixed = await planLocalQuery('word '.repeat(510), prefix, model);
    expect(prefixed?.length).toBeGreaterThan(1);
    expect(prefixed?.every(x => words(prefix + x).length + 2 <= 512)).toBe(true);
    expect(await planLocalQuery('word '.repeat(2000), '', 'openai:text-embedding-3-large')).toBeNull();
  });

  test('respects GBRAIN_MAX_CHUNK_TOKENS=2048 without splitting 1000-token queries', async () => {
    const prev = process.env.GBRAIN_MAX_CHUNK_TOKENS;
    process.env.GBRAIN_MAX_CHUNK_TOKENS = '2048';
    try {
      expect(await planLocalQuery('word '.repeat(1000), '', model)).toBeNull();
      const split = await planLocalQuery('headmarker ' + 'w '.repeat(2046) + 'tailmarker', '', model);
      expect(split?.length).toBe(2);
      expect(split?.at(-1)).toContain('tailmarker');
    } finally {
      if (prev === undefined) delete process.env.GBRAIN_MAX_CHUNK_TOKENS;
      else process.env.GBRAIN_MAX_CHUNK_TOKENS = prev;
    }
  });

  test('equal total original-query RRF weight, independent of chunk count', () => {
    const row = { slug: 'notes/a', page_id: 1, chunk_id: 1, chunk_index: 0 } as SearchResult;
    const arms: VectorArm[] = Array.from({length: 4}, () => ({ role: 'query_chunk', list: [row] }));
    const result = composeFusionLists({ arms, keywordFusionList: [], titleFusionList: [], relationalList: [],
      includeRelational: false, ks: { vectorK: 60, textRrfK: 60, imageRrfK: 60, keywordK: 60, baseRrfK: 60 },
      knobs: { expansionVariantBudget: null } });
    expect(result.slice(0,4).map(x => x.weight)).toEqual([.25,.25,.25,.25]);
  });

  test('long cached search uses every part, no semantic result cache or first-chunk anchor; native window groups hits', async () => {
    const a = 'headmarker is the opening evidence. The neighboring sentence is relevant.';
    const b = 'tailmarker identifies the conclusion. The final observation is conclusive.';
    const other = 'unrelated topic with no matching evidence.';
    for (const [slug, texts] of [['notes/target',[a,b]],['notes/other',[other]]] as const) {
      await engine.putPage(slug, { type:'note',title:slug, compiled_truth:texts.join('\n\n') } as any);
      await installFixtureChunks(engine,slug,texts.map((text, i)=>({
        chunk_index:i,chunk_text:text,chunk_source:'compiled_truth',embedding:new Float32Array(vector(text)),token_count:words(text).length,
      })));
    }
    const query = 'headmarker ' + 'word '.repeat(1000) + 'tailmarker';
    sent=[];
    let meta: HybridSearchMeta | undefined;
    let anchored=false;
    const rows = await hybridSearchCached(engine,query,{
      limit:10, detail:'medium', crossModal:'text', expansion:false, intentWeighting:false,
      reranker:{ enabled:false,topNIn:0,topNOut:null },
      onMeta:m=>{meta=m;},onQueryEmbedding:()=>{anchored=true;},explain:true,
    });
    expect(sent.length).toBeGreaterThanOrEqual(3);
    expect(sent.every(x => words(x).length + 2 <= 512)).toBe(true);
    expect(sent.at(-1)).toContain('tailmarker');
    expect(meta?.vector_enabled).toBe(true);
    expect(meta?.cache?.status).toBe('disabled');
    expect(meta?.degraded?.some(x=>['embed_unavailable','embed_timeout','vector_arm_failed'].includes(x.stage))).toBe(false);
    expect(anchored).toBe(false);
    expect(rows[0].slug).toBe('notes/target');
    const hits=rows.filter(r=>r.slug==='notes/target');
    expect(new Set(hits.map(r=>r.chunk_id)).size).toBe(2);
    const plan = (await resolveEvidencePlan(engine,{returnUnit:'window',returnWindow:1,budget:8192,op:'query',remote:false,snippetChars:undefined,snippetCap:0}))!;
    const result=await deliverEvidence(engine,hits,plan,{});
    expect(result.results.length).toBe(1);
    expect(result.results[0].delivered?.chunk_ids.length).toBe(2);
    expect(result.results[0].chunk_text).toContain('headmarker');
    expect(result.results[0].chunk_text).toContain('tailmarker');
  },60_000);
});
