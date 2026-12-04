/** Manual CPU smoke: uses the configured local adapter but an isolated,
 * disposable PGLite brain. Never points to the production knowledge store.
 * bun scripts/bench/local-embedding-query.ts [10000|50000|100000]
 */
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import assert from 'node:assert/strict';
import { configureGateway, resetGateway } from '../../src/core/ai/gateway.ts';
import { PGLiteEngine } from '../../src/core/pglite-engine.ts';
import { saveConfig } from '../../src/core/config.ts';
import { hybridSearchCached } from '../../src/core/search/hybrid.ts';
import { deliverEvidence, resolveEvidencePlan } from '../../src/core/search/evidence-delivery.ts';
import { installFixtureChunks } from '../../test/helpers/page-projection.ts';
import { chunkText } from '../../src/core/chunkers/recursive.ts';
import type { HybridSearchMeta } from '../../src/core/types.ts';

const limit = Number(process.argv[2] ?? 10000);
assert(Number.isSafeInteger(limit) && limit >= 1000 && limit <= 100000);
const endpoint = (process.env.GBRAIN_BENCH_EMBED_URL ?? 'http://127.0.0.1:30080').replace(/\/$/, '');
const model = 'llama-server:embeddinggemma-2';
const rerankUrl = process.env.GBRAIN_BENCH_RERANK_URL;
const rerankerModel = 'llama-server-reranker:embeddinggemma-2';
const home = mkdtempSync(join(tmpdir(), 'gbrain-local-embedding-bench-'));
process.env.GBRAIN_HOME = home;
process.env.GBRAIN_EXACT_CHUNK_URL = endpoint + '/chunk';
process.env.GBRAIN_MAX_CHUNK_TOKENS = '512';
delete process.env.DATABASE_URL;
delete process.env.GBRAIN_DATABASE_URL;
const engine = new PGLiteEngine();
async function post<T>(path:string, body:unknown):Promise<T> {
  const r=await fetch(endpoint+path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),signal:AbortSignal.timeout(120000)});
  assert(r.ok,`${path}: HTTP ${r.status}`);
  return await r.json() as T;
}
const count=async (content:string)=>(await post<{tokens:number[]}>('/tokenize',{content,add_special:true})).tokens.length;
type Chunk={text:string;tokens:number;byte_start:number;byte_end:number};
async function put(slug:string,body:string) {
  const {chunks}=await post<{chunks:Chunk[]}>('/chunk',{text:body,max_tokens:512,overlap:50});
  const sourceChunks=chunkText(body,{maxTokens:512,spans:true});
  assert.deepEqual(sourceChunks.map(c=>[c.text,c.byte_start,c.byte_end]),chunks.map(c=>[c.text,c.byte_start,c.byte_end]));
  const raw=Buffer.from(body);
  assert(chunks.every(c=>c.tokens<=512 && raw.subarray(c.byte_start,c.byte_end).toString()===c.text));
  assert(chunks[0].byte_start===0 && chunks.at(-1)!.byte_end===raw.length);
  assert(chunks.slice(1).every((c,i)=>c.byte_start<=chunks[i].byte_end));
  const rows=[];
  for (let i=0;i<chunks.length;i++) {
    const c=chunks[i];
    const {data}=await post<{data:{embedding:number[]}[]}>('/v1/embeddings',{model:'embeddinggemma-2',input:c.text,dimensions:256});
    assert.equal(data[0].embedding.length,256);
    rows.push({chunk_index:i,chunk_text:c.text,chunk_source:'compiled_truth' as const,token_count:c.tokens,
      projected_byte_start:c.byte_start,projected_byte_end:c.byte_end,
      embedding:new Float32Array(data[0].embedding)});
  }
  await engine.putPage(slug,{type:'note',title:slug,compiled_truth:body} as any);
  await installFixtureChunks(engine,slug,rows);
  return chunks.length;
}
try {
  resetGateway();
  configureGateway({embedding_model:model,embedding_dimensions:256,base_urls:{'llama-server':endpoint+'/v1',...(rerankUrl?{'llama-server-reranker':rerankUrl}:{})},env:{}});
  saveConfig({engine:'pglite',embedding_model:model,embedding_dimensions:256});
  await engine.connect({});
  await engine.initSchema({embedding:{model,dimensions:256}});
  await engine.setConfig('search.mode','conservative');
  await engine.setConfig('search.reranker.enabled',rerankUrl?'true':'false');
  if(rerankUrl) await engine.setConfig('search.reranker.model',rerankerModel);
  await engine.setConfig('search.return_unit','window');
  await engine.setConfig('search.return_window','1');
  const head='# Fictional quant research archive\n\n';
  const tail='\n\n## Final evidence\n\n最终实验结论：对账连续43分钟正常才恢复交易。 A forty-three minute reconciliation gate is the final recovery criterion. ';
  function block(i:number) {
    return `## Experiment ${i}\n\nThis fictional study compares liquidity, funding carry, exposure control, order acknowledgements and reconciliation. 市场研究测试使用虚构数据，记录观测、假设和验证方法。 Experiment ${i} uses independent observations to evaluate the research conclusion.\n\n`;
  }
  let body=head, i=1;
  const approximate=(await count(block(1)))-2;
  for (; i<=Math.floor(limit/approximate);i++) body+=block(i);
  while(await count(body+tail)>limit) {i--;body=body.slice(0,-block(i).length);}
  while(await count(body+block(i)+tail)<limit) body+=block(i++);
  body+=tail;
  while(await count(body)<limit) {
    const remaining=limit-await count(body);
    let candidate=body+' test'.repeat(remaining);
    if(await count(candidate)>limit) candidate=body+' test';
    assert(await count(candidate)>await count(body));
    body=candidate;
  }
  assert.equal(await count(body),limit);
  const started=performance.now();
  const chunks=await put('notes/target',body);
  await put('notes/distractor','A fictional study of inventory and warehouse stock. Warehouse temperature and parcel sorting are the only research themes.');
  assert.equal((await engine.getPage('notes/target'))!.compiled_truth,body);
  console.log(JSON.stringify({phase:'write',tokens:limit,chunks,seconds:(performance.now()-started)/1000,original_exact:true}));
  const queries=[['short','恢复交易前，对账需要连续正常多长时间？'],['long',body]] as const;
  for(const [kind,q] of queries) {
    let meta:HybridSearchMeta|undefined;
    const start=performance.now();
    const rows=await hybridSearchCached(engine,q,{limit:10,detail:'medium',crossModal:'text',expansion:false,intentWeighting:false,
      reranker:rerankUrl?{enabled:true,model:rerankerModel,topNIn:20,topNOut:null,timeoutMs:30000}:{enabled:false,topNIn:0,topNOut:null},onMeta:m=>{meta=m;},explain:true});
    assert.equal(meta?.vector_enabled,true);
    assert(!meta?.degraded?.some(d=>['embed_timeout','embed_unavailable','vector_arm_failed','expansion_partial'].includes(d.stage)),JSON.stringify(meta?.degraded));
    assert.equal(rows[0]?.slug,'notes/target');
    const plan=(await resolveEvidencePlan(engine,{returnUnit:'window',returnWindow:1,budget:8192,op:'query',remote:false,snippetChars:undefined,snippetCap:0}))!;
    const delivered=await deliverEvidence(engine,rows,plan,{});
    assert.equal(new Set(delivered.results.map(r=>r.page_id)).size,delivered.results.length);
    if(kind==='short') assert(delivered.results[0].chunk_text.includes('43分钟')||delivered.results[0].chunk_text.includes('forty-three'));
    const arms=rows.flatMap(r=>r.rrf?.arms??[]).map(a=>a.arm);
    console.log(JSON.stringify({phase:'query',kind,tokens:await count(q),seconds:(performance.now()-start)/1000,vector_enabled:meta?.vector_enabled,
      cache:meta?.cache?.status,degraded:meta?.degraded,top1:rows[0].slug,rows:rows.length,documents:delivered.results.length,reranker:!!rerankUrl,rerank_score:rows[0]?.rerank_score,
      query_chunk_arms:new Set(arms.filter(a=>a.startsWith('vector_query_chunk'))).size,matched_chunks:delivered.results[0]?.delivered?.chunk_ids}));
  }
} finally {
  await engine.disconnect();
  resetGateway();
  rmSync(home,{recursive:true,force:true});
}
