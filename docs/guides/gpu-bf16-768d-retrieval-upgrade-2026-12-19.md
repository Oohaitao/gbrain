# GBrain RTX A3000 硬件适配、BF16 768 维升级与慢 SQL 优化说明（2026-12-19）

本文记录在完成 GBrain 迁至 NVIDIA RTX A3000 12GB 主机后，围绕新硬件开展的模型精度与维度升级、长文本分块窗口放宽、PostgreSQL 检索慢 SQL 重构，以及精简部署和性能验收结果。本文所有主机地址均使用占位符，不包含实际内网 IP 或凭据。

## 1. 背景与改动目标

迁移至 RTX A3000 12GB 后，向量化接口本身已提速，但整条检索仍停留在约 935–966 ms，且 GPU 显存仅占用约 311 MiB。定位出的核心瓶颈如下：

1. **PostgreSQL 相似度计算与排序慢（约 544–564 ms）**：`fact-relevance.ts` 中 `localSimilarity` 使用相关子查询，被优化器在 `Join Filter` 与 `Sort Key` 中重复求值；内层循环对每条分块重复执行 `md5(f.fact)` 触发大量 TOAST 解压，单次简化查询访问达 60,999 个 buffer。
2. **候选事实指纹去重慢（约 161–174 ms）**：`collapseFactReads()` 因候选行未携带 `fact_fingerprint`，每次检索将数百条 2–14 KB 长文本回传数据库重算 `gbrain_fact_fingerprint()`（多层正则 + SHA-256）。
3. **模型与参数仍停留在 CPU 妥协配置**：沿用 INT4 混合量化（`UD-Q4_K_XL`）、256 维截断、512 token 硬切块及 1 槽串行，导致 93% 以上长事实被迫切碎写入 `fact_embedding_chunks`。
4. **无效组件冗余**：线上 99% 以上检索为 `recall`（不经过 Reranker），原 `gbrain-reranker` 容器仅复用嵌入模型算余弦且默认关闭。

## 2. 功能与架构改动清单

### 2.1 模型与推理链路升级

- **Embedding 模型**：由 `embeddinggemma-2-UD-Q4_K_XL.gguf`（4-bit 混合量化，256 维截断）升级为无损 **`embeddinggemma-2-BF16.gguf`**（原生 **768 维**，24/24 层全卸载至 GPU，空载显存约 667–689 MiB）。
- **并发与上下文**：`gbrain-embedding`（`llama.cpp:server-cuda-b11552`）启动参数调整为 `--parallel 4 --ctx-size 8192 --batch-size 4096 --ubatch-size 2048 --n-gpu-layers 99`，提供 4 个并发槽、每槽完整 2,048 token 上下文。
- **分词代理并发化**：本地适配器（端口 `30080` → 上游 `127.0.0.1:30084`）支持 768 维 L2 归一化与 2,048 token（重叠 128 token）精确切块，内置 4 线程并发池（`EMBEDDING_WORKERS=4`）并将 HTTP 监听队列（`request_queue_size`）提升至 64。
- **移除冗余 Reranker**：从 `docker-compose.yml` 与 `docker-entrypoint.sh` 移除 `gbrain-reranker` 强依赖，仅在 `GBRAIN_RERANKER_ENABLED=true` 时启用外部 Reranker。

### 2.2 长文本分块与零截断策略（2,048 token）

- 保留 `fact_embedding_chunks` 分块表与父事实 MaxSim 聚合排序机制，短/中等事实（≤ 2,048 token）直接单向量写入 `facts.embedding`，超长事实按 2,048 token（重叠 128 token）切块写入 `fact_embedding_chunks`，原文完整保留在 `facts.fact`，不发生上游 8,000 字符硬截断。
- 统一由环境变量 `GBRAIN_MAX_CHUNK_TOKENS`（默认 `2048`）控制文档、代码、事实及长查询切块上限，同时兼容旧版 `512` token 与 `256` 维配置。
- 修正 `local-query-chunks.ts` 中中文长查询按 UTF-8 字节数与 `EMBED_MAX_CHARS` 对比导致提前切分的问题，改为按字符长度判断。

### 2.3 PostgreSQL 慢 SQL 与指纹去重重构

- **单趟聚合替代相关子查询**（`src/core/search/fact-relevance.ts`）：
  - `nearest()` 改为 `WITH qv(v, vh) AS MATERIALIZED (...)` + `chunk_best` 单趟分组聚合 + `LEFT JOIN`，彻底消除相关 `SubPlan` 重复扫描与内层重复 `md5(f.fact)` 计算；分块新鲜度关联改为 `cb.fact_hash = f.embedded_text_hash`。
  - `keyword()` 与 `entityFacts()` 不再内联计算全量分块相似度；三路合并去重后，仅对尚未带 `similarity` 的少量候选 ID 批量补算一次。
  - `countUncomparableFacts()` 同步改为 `c.fact_hash = f.embedded_text_hash`。
- **物化指纹生成列**（`v349` 迁移与 `COLS`）：
  - 在 `facts` 表幂等新增 `fact_fingerprint TEXT GENERATED ALWAYS AS (gbrain_fact_fingerprint(fact)) STORED`。
  - `fact-relevance.ts` 的 `COLS` 直接返回 `f.fact_fingerprint`，命中 `collapseFactReads()` 原有短路逻辑，消除检索期跨主机指纹重算。
- **动态维度建表**：`v349-local-fact-chunks.ts` 与 `pglite-fresh-schema.generated.ts` 改为按 `config.embedding_dimensions` 动态创建 `fact_embedding_chunks.embedding`（当前环境为 `halfvec(768)` + HNSW 索引）。

### 2.4 源码修改文件汇总

| 文件 | 改动摘要 |
| --- | --- |
| `src/core/search/fact-relevance.ts` | 单趟 `MATERIALIZED` + `chunk_best` 聚合重写 `nearest()`；合并后批量补算缺失相似度；`COLS` 增加 `f.fact_fingerprint` |
| `src/core/schema-migrations/v349-local-fact-chunks.ts` | 动态按 `config.embedding_dimensions` 创建 `fact_embedding_chunks`；幂等新增 `facts.fact_fingerprint` 物化生成列 |
| `src/core/facts/local-embedding.ts` | 支持 256 / 768 维及动态 `GBRAIN_MAX_CHUNK_TOKENS`（默认 2,048 / 重叠 128） |
| `src/core/search/local-query-chunks.ts` | 动态读取 `GBRAIN_MAX_CHUNK_TOKENS`；修复中文字符数上限判定 |
| `src/core/facts/embedding-identity.ts` | `missingFactEmbedding` 放宽为 `$4::int IN (256, 768)` |
| `src/core/chunkers/recursive.ts` / `code.ts` | 解除 512 token 写死上限，跟随 `GBRAIN_MAX_CHUNK_TOKENS` |
| `src/core/embed-facts.ts` | 本地批量回填默认 `batchSize` 由 4 提升至 16 |
| `src/core/pglite-fresh-schema.generated.ts` | 同步 `fact_embedding_chunks` 动态维度占位符与 `facts.fact_fingerprint` 生成列 |
| `test/search/local-query-chunks.serial.test.ts` | 固定旧 512 用例环境变量并新增 2,048 token 回归断言 |

## 3. 数据库重建与 OAuth 保留方式

本次按需求清空历史记忆内容并以 768 维重新初始化，同时保持外部客户端无感衔接：

1. 重建前单独导出 `sources`、`oauth_clients`、`oauth_tokens`、`oauth_grant_audit` 等鉴权与源定义表。
2. 在 `<DB_HOST>:15432` 重建 `gbrain` 数据库并启用 `vector` 扩展，以 `GBRAIN_EMBEDDING_DIMENSIONS=768`、`embedding_query_prefix="task: search result | query: "`、`search.reranker.enabled=false` 完成初始化与 `v349` 迁移。
3. 回灌 `sources`（4 个）与 `oauth_clients`（6 个）记录，重启后核验 `Clients: 6`，既有 `client_credentials` 客户端无需重新授权。

## 4. 性能测速与功能验收

### 4.1 GPU 向量化性能（100 条互不相同中文短查询，均长 ~38 token）

| 指标 | 旧 AMD CPU（Q4 / 256 维） | 旧 RTX A3000（Q4 / 256 维 / 1 槽） | 新 RTX A3000（BF16 / 768 维 / 4 槽） |
| --- | ---: | ---: | ---: |
| 单并发中位延迟 | 95.0 ms | 13.9 ms | **9.71 ms**（P95 11.13 ms） |
| 10 并发中位延迟 | 937.6 ms | 113.5 ms | **20.50 ms** |
| 10 并发 P95 | 1,708.7 ms | 115.8 ms | **26.57 ms** |
| 10 并发吞吐 | 10.16 req/s | 86.56 req/s | **464.02 req/s** |

长文本 BF16 768 维补充实测：
- 中等文档（702 token，单并发）：中位 **43.33 ms**。
- 单块上限（2,046 token，单并发）：中位 **164.60 ms**。
- 超长文档（15,120 字符）：切块 **15.35 ms**（5 块：`[2046, 2028, 2028, 2028, 1152]` token），4 槽整批嵌入（9,282 tokens）中位 **674.61 ms**。

### 4.2 PostgreSQL 检索与长文本召回验证

在 `<DB_HOST>` 构造同等规模压测集（1,673 条事实 + 2,004 个 `halfvec(768)` 分块，测完已清空）：

- **SQL 相似度与排序（`EXPLAIN (ANALYZE, BUFFERS)`）**：由优化前简化单向量 **269.6 ms / 60,999 buffers**（生产完整条件 **544–564 ms**）降至热读 **24.42 ms / 839 buffers**（其中 2,004 个 768 维分块聚合仅 **1.82 ms**）。
- **指纹去重**：由 **161–174 ms** 降至 **0 ms**（`STORED` 生成列直读）。
- **长文本尾段召回验证**：写入 10,647 字符（7,415 token，自动切为 4 块）测试事实，关键信息置于第 10,500 字符之后；提问检索稳定命中 **Rank #1**（score `0.7812`）。

## 5. 关键运行参数速查

```sh
# GBrain 服务核心环境变量
GBRAIN_EMBEDDING_MODEL=llama-server:embeddinggemma-2
GBRAIN_EMBEDDING_DIMENSIONS=768
GBRAIN_MAX_CHUNK_TOKENS=2048
GBRAIN_EXACT_CHUNK_URL=http://embedding:30080/chunk
GBRAIN_RERANKER_ENABLED=false
LLAMA_SERVER_BASE_URL=http://embedding:30080/v1

# 数据库内检索配置
embedding_dimensions = 768
embedding_query_prefix = task: search result | query: 
search.reranker.enabled = false
search.return_unit = window
search.return_window = 1
search.return_budget_default = 8192
search.collapse = true
```
