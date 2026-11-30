# Running ML Models from Go on CPU, Fast

> Deep-dive on the Go/CPU inference niche for the inline broker. Companion to `research/RESEARCH.md`; it does **not** repeat the general detector survey. Research checked 2026-11-30 against GitHub (via `gh api` for licence, latest-commit date, tags) and primary docs/model cards. Numbers marked **estimate** are my extrapolations from the cited anchor, not measurements on our target host. Anything I could not verify is marked **uncertain**. This is research, not implementation code.

---

## Recommendations for our broker

1. **Use [`knights-analytics/hugot` v0.9.0](https://github.com/knights-analytics/hugot) (Apache-2.0; latest commit 2026-11-18; 668★) as the in-process inference layer, with the ONNX Runtime backend (`-tags ORT`, `NewORTSession`).** It gives ready-made `TextClassificationPipeline`, `FeatureExtractionPipeline` and `TokenClassificationPipeline`, hot-loadable model directories, and ORT session options; pin ONNX Runtime **1.32.0**, which is what Hugot's own [docker-bake.hcl](https://github.com/knights-analytics/hugot/blob/main/docker-bake.hcl) tests. Source: [Hugot README](https://github.com/knights-analytics/hugot), [bake file](https://github.com/knights-analytics/hugot/blob/main/docker-bake.hcl).
2. **Keep [`yalue/onnxruntime_go` v1.38.0](https://github.com/yalue/onnxruntime_go) (MIT; 2026-10-23; 739★) as the fallback/low-level path.** It wraps the ORT **C API**, `dlopen`s `libonnxruntime.so` (no static linking), and exposes `SessionOptions.SetIntraOpNumThreads/SetInterOpNumThreads`, `SetCpuMemArena`, I/O binding and reusable tensors — ideal if Hugot's pipeline abstractions get in the way. Headers target ORT **1.31.0**, so pin that `.so` if using this binding. Source: [README](https://github.com/yalue/onnxruntime_go), [pkg.go.dev](https://pkg.go.dev/github.com/yalue/onnxruntime_go).
3. **Do not run the injection classifier on Hugot's pure-Go/GoMLX backend.** Hugot's own README says that backend is "designed for simpler workloads, environments that disallow cgo, and for smaller models such as all-MiniLM-L6-v2" and recommends a C backend for performance; use it only as an escape hatch if cgo is forbidden. Source: [Hugot README, "Installation and usage"](https://github.com/knights-analytics/hugot).
4. **Tokenizer: prefer [`daulet/tokenizers` v1.27.0](https://github.com/daulet/tokenizers) (MIT; 2026-03-30; 229★, Rust HF tokenizers via cgo, static `libtokenizers.a`) or Hugot's built-in `gomlx/go-huggingface` tokenizer, which has explicit Unigram support.** DeBERTa-v3 / Prompt Guard 2 use SentencePiece-Unigram `tokenizer.json` (8.6 MB for PG2-22M, 16.4 MB for PG2-86M); [go-huggingface's source tree contains `tokenizers/hftokenizer/unigram_test.go` and `unigram` code](https://github.com/gomlx/go-huggingface). Avoid [`sugarme/tokenizer`](https://github.com/sugarme/tokenizer) (WordPiece/BPE only) and [`eliben/go-sentencepiece`](https://github.com/eliben/go-sentencepiece) (BPE/Gemma only) for DeBERTa-v3. Source: [daulet README](https://github.com/daulet/tokenizers), [sugarme README](https://github.com/sugarme/tokenizer), [eliben README](https://github.com/eliben/go-sentencepiece), [PG2-22M files](https://huggingface.co/api/models/meta-llama/Llama-Prompt-Guard-2-22M/tree/main).
5. **Primary injection model: `gravitee-io/Llama-Prompt-Guard-2-22M-onnx` `model.quant.onnx` — 72.5 MB, plus 8.6 MB `tokenizer.json`, 512-token window.** The fp32 graph is 284 MB; the third-party quantised graph is ~3.9× smaller and their evaluation reports essentially unchanged accuracy (accuracy 0.9564 → 0.9579, AUC-ROC 0.9234 → 0.9180). The **86M** quantised export is 281 MB and their same evaluation shows a large drop (accuracy 0.9801 → 0.8989, AUC 0.9519 → 0.7452): ship 22M, not 86M, on 4 vCPU. Source: [HF file listing](https://huggingface.co/api/models/gravitee-io/Llama-Prompt-Guard-2-22M-onnx/tree/main), [model card/eval](https://huggingface.co/gravitee-io/Llama-Prompt-Guard-2-22M-onnx/raw/main/README.md), [86M files](https://huggingface.co/api/models/gravitee-io/Llama-Prompt-Guard-2-86M-onnx/tree/main).
6. **Licensing pick: treat PG2 weights as restricted, not permissive.** The Llama 4 Community License permits redistribution but requires shipping the agreement, an AUP-compliant use, a `Notice` file with the exact attribution text, and prominent "Built with Llama" attribution; 700M-MAU commercial threshold and termination clauses apply. HF weights are gated (accept + token needed at build time). For a public open-source container, **prefer build-time weight injection (Docker build secret/ARG) over baking the weights into the public image**, or ship a permissive fallback and document the licence. **Not legal advice.** Source: [Llama 4 Community License](https://dev.meta.ai/llama/llama4/license), [PG2 model card](https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/Llama-Prompt-Guard-2/22M/MODEL_CARD.md).
7. **Permissive fallback: `protectai/deberta-v3-base-prompt-injection-v2` (Apache-2.0, official `onnx/model.onnx` 738 MB → dynamically quantise to roughly 150–200 MB *estimate*).** It is a standard `deberta_v3` architecture (clean Optimum export) but over-defends on tool outputs; gate it behind a high threshold. Source: [HF files](https://huggingface.co/api/models/protectai/deberta-v3-base-prompt-injection-v2/tree/main/onnx), [model card](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/raw/main/README.md), [2026 evaluation](https://arxiv.org/html/2610.03448v1).
8. **Do not plan on PIGuard in v1.** Its `config.json` declares `model_type: "piguard"` with `trust_remote_code` auto-map, so an off-the-shelf Optimum ONNX export is **uncertain** (needs a custom export path) despite the repo being MIT. Source: [PIGuard config.json](https://huggingface.co/leolee99/PIGuard/raw/main/config.json), [PIGuard repo](https://github.com/leolee99/PIGuard).
9. **Embeddings: implement `minishlab/potion-base-8M` (256-d, 30.2 MB weights + 684 KB `tokenizer.json`) in ~100 lines of pure Go** — tokenize (`daulet/tokenizers` or a pure-Go tokenizer), lookup per-token vector, apply the stored per-token weights, mean-pool, L2-normalise. No ONNX session, no cgo for inference. Measured on 3 vCPU M1 Docker: **65,476 short texts/s (~0.015 ms/text)** and 4,654 ~1.2k-char passages/s (~0.21 ms/text). Source: [model card](https://huggingface.co/minishlab/potion-base-8M), [files](https://huggingface.co/api/models/minishlab/potion-base-8M/tree/main), [independent benchmark](https://resources.criodo.com/tested/model2vec-benchmark/).
10. **If static embeddings are not accurate enough, use `bge-small-en-v1.5` quantised ONNX (33.4 MB `model_quantized.onnx_data` + 0.41 MB graph) or MiniLM-L6 `model_qint8_avx512_vnni.onnx` (23 MB).** Source: [bge-small ONNX files](https://huggingface.co/api/models/onnx-community/bge-small-en-v1.5-ONNX/tree/main/onnx), [MiniLM ONNX files](https://huggingface.co/api/models/sentence-transformers/all-MiniLM-L6-v2/tree/main/onnx).
11. **Quantise the classifier with ORT `quantize_dynamic` (S8S8/QDQ) offline; validate logits before shipping.** ORT recommends dynamic quantisation for transformers; S8S8 with QDQ is its default and best starting point. StreamKernel measured INT8 vs FP32 MiniLM at batch 32: ~3% faster at seq16 but **39% faster at seq32** (p50 142.9 vs 234.7 ms with 4 intra threads). Source: [ORT quantisation docs](https://onnxruntime.ai/docs/performance/model-optimizations/quantization.html), [StreamKernel benchmark](https://streamkernel.io/research/streamkernel-benchmark-blog/).
12. **Threading starting point for the 4-vCPU container: `intra_op_num_threads=2`, `inter_op_num_threads=1`, sequential execution mode**, one shared session reused across goroutines; benchmark 1/2/3/4. ORT defaults to one intra thread per *physical* core and enables thread spinning; Hugot's throughput recipe uses 1/1 plus `CpuMemArena(false)`/`MemPattern(false)` when calling one shared pipeline from one goroutine per core. Source: [ORT threading docs](https://onnxruntime.ai/docs/performance/tune-performance/threading.html), [Hugot "Performance Tuning"](https://github.com/knights-analytics/hugot).
13. **Never oversubscribe.** StreamKernel measured a 410 ms → 1,460 ms regression when 18 ORT threads ran on 12 logical cores; keep total ORT threads ≤ allocated vCPUs. Source: [StreamKernel benchmark](https://streamkernel.io/research/streamkernel-benchmark-blog/).
14. **Chunk tool outputs at ≤512 tokens with ~384-token stride, batch chunks (≤8–16), take max malicious score, and early-exit when a chunk clears the high threshold.** This mirrors Meta's own PG2 utility, which splits arbitrary-length text into 512-token chunks, batches them, and max-pools scores. Source: [Meta inference.py](https://raw.githubusercontent.com/meta-llama/llama-cookbook/main/getting-started/responsible_ai/prompt_guard/inference.py), [PG2 model card](https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/Llama-Prompt-Guard-2/22M/MODEL_CARD.md).
15. **Strip JSON/YAML keys and markup before tokenising; keep the raw text for evidence.** This cut PIGuard's false-positive rate on AgentDojo tool outputs from 20% to 6.7% at unchanged TPR. Source: [2026 detector evaluation](https://arxiv.org/html/2610.03448v1).
16. **Warm up every ORT session at startup** with representative 128/256/512-token batches (≈10 iterations) and pre-allocate/reuse tensors; otherwise first-call p99 includes graph finalisation and allocator startup. Benchmarks routinely discard 10 warmup iterations. Source: [StreamKernel methodology](https://streamkernel.io/research/streamkernel-benchmark-blog/), [ORT I/O binding docs](https://onnxruntime.ai/docs/performance/tune-performance/iobinding.html).
17. **Skip transformer NER for PII in v1.** Use regex + checksum + known-entity rules and a cheap linear head on potion embeddings; if a NER model is added, Hugot has `TokenClassificationPipeline` and a trainer, but a 66–110 M token classifier adds tens of ms (**estimate**). Source: [Hugot README](https://github.com/knights-analytics/hugot), [PII benchmark](https://arxiv.org/html/2611.07633v1).
18. **Docker: multi-stage build; final image `gcr.io/distroless/cc-debian12` (glibc + libstdc++), not `distroless/static`.** `dlopen` of `libonnxruntime.so` and cgo require a dynamic loader; copy the versioned `.so` and models into the final layer, run as UID 65532, no network at runtime. Source: [Hugot Dockerfile (installs glibc/libstdc++ and the ORT `.so`)](https://github.com/knights-analytics/hugot/blob/main/Dockerfile), [onnxruntime_go requirements](https://github.com/yalue/onnxruntime_go).
19. **Export offline in the build stage with `optimum-cli export onnx --optimize O2`** (transformer fusions) and verify outputs against the HF model before baking; ship `tokenizer.json` alongside. Source: [Optimum export guide](https://huggingface.co/docs/optimum/main/en/exporters/onnx/usage_guides/export_a_model).
20. **Put a benchmark CLI in the image and gate releases on p50/p95/p99 at 128/256/512 tokens on the actual 4-vCPU host.** Published numbers do not transfer across hardware, and p95 must be measured at your token lengths. Source: [Realm Labs latency methodology](https://www.realmlabs.ai/articles/prompt-injection-detection-latency), [StreamKernel benchmark](https://streamkernel.io/research/streamkernel-benchmark-blog/).

---

## 1. Go options, one by one

All "last commit" values below were read from the GitHub API on 2026-11-30 (author date of the latest commit on the default branch). Stars are a rough maintenance signal, not a quality score.

| Option | Version / licence / last commit | DeBERTa-v3 + SentencePiece-Unigram | cgo / static linking | Docker impact | Verdict for us |
|---|---|---|---|---|---|
| [`yalue/onnxruntime_go`](https://github.com/yalue/onnxruntime_go) | [v1.38.0](https://pkg.go.dev/github.com/yalue/onnxruntime_go), MIT, 2026-10-23, 739★ | Yes: any ONNX graph; tokenizer is your code | cgo wrapper that **`dlopen`s** the ORT `.so`; no static link; headers target ORT 1.31.0 ([README](https://github.com/yalue/onnxruntime_go)) | Add one versioned `libonnxruntime.so*` (~tens of MB) + glibc | Best low-level control: threads, I/O binding, tensor reuse ([API](https://pkg.go.dev/github.com/yalue/onnxruntime_go)) |
| [`knights-analytics/hugot`](https://github.com/knights-analytics/hugot) | v0.9.0, Apache-2.0, 2026-11-18, 668★ ([tags](https://github.com/knights-analytics/hugot/tags)) | ORT backend: full ONNX. Go tokenizer via `gomlx/go-huggingface` has Unigram code ([source tree](https://github.com/gomlx/go-huggingface/tree/main/tokenizers/hftokenizer)); ORT backend can also use external tokenizer | Optional cgo: pure-Go backend always available; `-tags ORT` or `-tags XLA` for C backends ([README](https://github.com/knights-analytics/hugot)) | ORT `.so` at `/usr/lib` by default; Hugot's own image installs glibc + libstdc++ ([Dockerfile](https://github.com/knights-analytics/hugot/blob/main/Dockerfile)) | **Primary pick**: pipelines, hot reload, thread options, token-classification for optional NER |
| [`gomlx/gomlx`](https://github.com/gomlx/gomlx) | go.mod of Hugot pins v0.28.39 ([go.mod](https://github.com/knights-analytics/hugot/blob/main/go.mod)); latest tag v0.28.11; Apache-2.0, 2026-11-29, 1,696★ | ONNX graphs via [`gomlx/onnx-gomlx`](https://github.com/gomlx/onnx-gomlx) (Apache-2.0, 72★, 2026-11-29) but performance-oriented docs warn about smaller models ([Hugot README](https://github.com/knights-analytics/hugot)) | "Pure Go" compute coupled to `go-xla`/PJRT plugin for XLA; CPU plugin is a native artifact installed by `pjrt_installer` ([README](https://github.com/knights-analytics/hugot)) | Native PJRT plugin in image; `GOEXPERIMENT=simd` recommended by Hugot | Use only for training/fine-tuning offline, or if cgo is banned; not for latency-critical DeBERTa |
| [`daulet/tokenizers`](https://github.com/daulet/tokenizers) | v1.27.0, MIT, 2026-03-30, 229★ | Yes — Rust HF tokenizers loads `tokenizer.json` (supports Unigram/SentencePiece-style models); prebuilt static libs for linux-amd64 ([README](https://github.com/daulet/tokenizers)) | cgo against static `libtokenizers.a`; no runtime Rust | Small (~few MB static lib) | **Tokenizer pick** if Hugot's tokenizer cannot load our `tokenizer.json` |
| [`sugarme/tokenizer`](https://github.com/sugarme/tokenizer) | Apache-2.0, 2026-05-26, 341★ | **No Unigram**: README lists Word level, Wordpiece and BPE only ([README](https://github.com/sugarme/tokenizer)) | Pure Go | Zero | Reject for PG2/ProtectAI; acceptable for BERT/WordPiece models only |
| [`eliben/go-sentencepiece`](https://github.com/eliben/go-sentencepiece) | Apache-2.0, 2026-11-13, 51★ | **BPE only** (Gemma), explicitly "not Unigram" ([README](https://github.com/eliben/go-sentencepiece)) | Pure Go | Zero | Reject for DeBERTa-v3 |
| [`tggo/goSentencePiece`](https://github.com/tggo/goSentencePiece) | MIT, 2026-10-02, **2★** | Claims Unigram + BPE, loads `.model` and HF `tokenizer.json`, byte-identical to C++ ([pkg.go.dev](https://pkg.go.dev/github.com/tggo/goSentencePiece)) | Pure Go | Zero | **Interesting but immature (2★, one-month-old repo → uncertain)**; validate byte-for-byte on PG2 `tokenizer.json` before use |
| [`go-skynet/go-bert.cpp`](https://github.com/go-skynet/go-bert.cpp) | MIT, 2026-11-02, **14★** | BERT/bert.cpp only; no DeBERTa-v3 evidence (**uncertain**) | cgo C++ | Adds custom C++ lib | Reject: tiny, narrow, no clear advantage over ORT |
| [`go-skynet/go-llama.cpp`](https://github.com/go-skynet/go-llama.cpp) / [`ggml-org/llama.cpp`](https://github.com/ggml-org/llama.cpp) | MIT, 2026-11-16 / 2026-11-29, 944★ / 136,624★ | No DeBERTa; GGUF-format models only | cgo C/C++ | Add libggml + model GGUF | Only for embeddings if we intentionally switch to an embedding GGUF; **not** for injection classification |
| [`gorgonia/gorgonia`](https://github.com/gorgonia/gorgonia) | Apache-2.0, **2023-10-13**, 5,927★ | No ONNX-first story; you would reimplement DeBERTa | Pure Go | Zero | Reject: stale and high engineering cost |

**DeBERTa-v3 practical note.** Export gives you an ONNX graph; the SentencePiece-Unigram tokenizer is a *separate* `tokenizer.json`/`spm.model`. Both PG2 checkpoints and ProtectAI v2 ship `tokenizer.json` and `spm.model` ([PG2-22M files](https://huggingface.co/api/models/meta-llama/Llama-Prompt-Guard-2-22M/tree/main), [ProtectAI files](https://huggingface.co/api/models/protectai/deberta-v3-base-prompt-injection-v2/tree/main/onnx)). ORT handles the graph; the tokenizer must match byte-for-byte or scores drift — test with known adversarial whitespace/fragmented-token examples from Meta's hardened tokenizer ([model card](https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/Llama-Prompt-Guard-2/22M/MODEL_CARD.md)).

---

## 2. Rust / C++ alternatives via FFI

| Option | Version / licence / last commit | Fits our stack? | When it would beat Go-native |
|---|---|---|---|
| [`pykeio/ort`](https://github.com/pykeio/ort) | v2.0.0-rc.15, Apache-2.0, 2026-11-27, 2,630★; wraps ORT 1.31 ([Cargo.toml](https://github.com/pykeio/ort/blob/main/Cargo.toml)) | Same engine as Hugot, safer ergonomics, used by Hugging Face TEI and Google Magika ([README](https://github.com/pykeio/ort)) | If we move inference into a **Rust sidecar** with a narrow gRPC/Unix-socket API and want tighter memory/unsafe control; otherwise adds a second language and IPC cost |
| [`huggingface/candle`](https://github.com/huggingface/candle) | 0.11.0 tag, MIT/Apache-2.0, 2026-11-26, 21,449★ ([repo](https://github.com/huggingface/candle)) | Loads HF weights directly (no ONNX needed), Rust-native CPU/GPU | If we need a model with **no ONNX export** and want to avoid Python at runtime; candle-transformers has BERT-family implementations, DeBERTa-v3 coverage is **uncertain** — check `candle-transformers/src/models/deberta*` before choosing |
| [`sonos/tract`](https://github.com/sonos/tract) | v0.23.11, MIT/Apache-2.0, 2026-11-29, 3,143★ | Pure-Rust ONNX/NNEF, "translate-once / ship-tiny-runtime" ([README](https://github.com/sonos/tract)) | Embedded/edge-size-obsessed deployments where a tiny static Rust runtime beats a 30–100 MB ORT `.so`; transformer operator coverage for DeBERTa-v3 relative attention is **uncertain** — validate with our exported graph |
| [`OpenNMT/CTranslate2`](https://github.com/OpenNMT/CTranslate2) | v4.9.1, MIT, 2026-11-28, 4,773★ | Excellent INT8/INT16 transformer engine, but encoder-only support is **BERT, DistilBERT, XLM-RoBERTa** — no DeBERTa-v3 ([README](https://github.com/OpenNMT/CTranslate2)) | Could accelerate *embedding* models if they convert; cannot run our primary injection classifier without a custom converter (**uncertain**) |
| **ORT C API directly** (no Go wrapper) | ORT 1.31/1.32, MIT ([onnxruntime.ai](https://onnxruntime.ai/)) | What both Go wrappers ultimately call | Maximum control over arena, I/O binding, global thread pools; cost is hand-written cgo and manual tensor lifetime management |
| **llama.cpp embeddings via cgo** | MIT, 2026-11-29 ([repo](https://github.com/ggml-org/llama.cpp)) | GGUF-only | Strong for generative/GGUF embedding models on CPU; irrelevant to DeBERTa prompt-guard classification |

**Decision:** a Rust sidecar is *not* worth it for v1. Our models are all ONNX-exportable except PIGuard, ORT is already the fastest common denominator, and an IPC hop would erase the few-ms embedding advantage. Revisit a Rust sidecar only if (a) DeBERTa-v3 INT8 in ORT misses the latency budget by >2× after tuning, or (b) we adopt a non-ONNX model (candle) and want to avoid Python entirely.

---

## 3. Model2Vec / static embeddings: how they work and how cheap they are

**Mechanism** (primary sources: [HF Model2Vec article](https://huggingface.co/blog/Pringled/model2vec), [MinishLab README](https://github.com/MinishLab/model2vec), [potion model card](https://huggingface.co/minishlab/potion-base-8M)):

- Forward each vocabulary token through a sentence-transformer once, keep the *output* token embedding (not the input embedding).
- Apply PCA (which empirically *improves* results by normalising the space) and Zipf/SIF-style weighting using the fact that tokenizer vocabularies are frequency-ranked. Tokenlearn adds a training stage on top ([Tokenlearn](https://github.com/MinishLab/tokenlearn), [potion card](https://huggingface.co/minishlab/potion-base-8M)).
- At inference there is **no network**: tokenise → look up vectors → weighted mean → normalise. Uncontextualised, so "bank" has one vector and word order is lost.

**Accuracy vs MiniLM** (independent test, Apple M1 Pro, Docker `--cpus 3`, 2026-11-21; STS-B Spearman ×100): bge-base-en-v1.5 (teacher) **86.42**, all-MiniLM-L6-v2 **82.03**, potion-base-32M **76.84**, potion-base-8M **75.41**, potion-base-2M **72.81**. Potion's own MTEB table reports classification 70.34 for potion-8M vs 69.25 for MiniLM and 91.96% of MiniLM's overall average ([model card](https://huggingface.co/minishlab/potion-base-8M)); note the independent STS-B result is worse, so treat static embeddings as *recall/triage*, not a calibrated decision head. Source: [independent benchmark](https://resources.criodo.com/tested/model2vec-benchmark/), [model card](https://huggingface.co/minishlab/potion-base-8M).

**Latency** (same independent benchmark, median of 5 passes):

| Model | A: 3 threads, short sentences | B: 1 thread, short | C: 3 threads, ~1.2k-char passages | Derived ms/text (A) |
|---|---|---|---|---|
| bge-base-en-v1.5 | 68/s | 34.4/s | 2.8/s | 14.7 ms |
| all-MiniLM-L6-v2 | 463/s | 260/s | 21/s | 2.2 ms |
| potion-base-32M | 49,442/s | 38,876/s | 3,733/s | 0.020 ms |
| **potion-base-8M** | **65,476/s** | 46,316/s | 4,654/s | **0.015 ms** |
| potion-base-2M | 89,462/s | 56,079/s | 6,106/s | 0.011 ms |

Source: [independent benchmark with raw JSON](https://resources.criodo.com/tested/model2vec-benchmark/). MinishLab's own current claim is "up to 30,000× faster" and ~50× smaller ([README](https://github.com/MinishLab/model2vec)); the independent test found 963–2,180× vs bge-base, so **use the conservative numbers**.

**Pure-Go implementation difficulty: low.** The HF repo ships `model.safetensors` (30.2 MB, 7.56 M params, 256 dims), `tokenizer.json`, `vocab.txt`, `modules.json` ([files](https://huggingface.co/api/models/minishlab/potion-base-8M/tree/main)). A Go implementation needs: (1) a safetensors reader (flat header + `F32` tensor — trivial), (2) a tokenizer that yields the same IDs as HF, (3) a `[]float32` embedding table, per-token weights, mean, L2 norm. Roughly 100–200 LOC plus tokenizer dependency. *Caveat:* the weighting/SIF parameters must be stored alongside the weights; check `config.json`/`modules.json` and validate cosine similarity against Python before trusting it (**uncertain** until tested). Tokenizer load time for SentencePiece Unigram can be seconds in some libraries ([model2vec-rs issue 68](https://github.com/MinishLab/model2vec-rs/issues/68)) — do it once at startup.

---

## 4. Quantisation and ORT tuning on 4 vCPU

### 4.1 What to quantise and what it costs in accuracy

- ORT supports 8-bit linear quantisation in QOperator or QDQ form; **dynamic** quantisation computes activation scales per forward pass (more accurate, extra cost) and is the documented recommendation for **RNNs and transformers**; **static** quantisation uses calibration data and is the choice for CNNs. `S8S8` with QDQ is ORT's default and "balances performance and accuracy" ([ORT quantisation docs](https://onnxruntime.ai/docs/performance/model-optimizations/quantization.html)).
- Same doc warns quantisation is not free: older CPUs without VNNI/DotProduct may be *slower*; on AVX2/AVX512 (non-VNNI) U8S8 can saturate — try `reduce_range` or U8U8. Models must be opset ≥10.
- Transformer-specific fusions (QAttention) require running ORT's `transformers` optimiser before quantising ([ORT docs](https://onnxruntime.ai/docs/performance/model-optimizations/quantization.html)); Optimum's `--optimize O2` does transformer fusions at export ([Optimum docs](https://huggingface.co/docs/optimum/main/en/exporters/onnx/usage_guides/export_a_model)).
- **PG2 evidence:** gravitee-io's quantised PG2-22M retained accuracy (0.9564→0.9579) and lost little AUC (0.9234→0.9180); their 86M quantisation lost a lot (AUC 0.9519→0.7452) ([model card](https://huggingface.co/gravitee-io/Llama-Prompt-Guard-2-22M-onnx/raw/main/README.md)). Third-party single-dataset eval — re-validate on our own attack set.
- **Embedding evidence:** Intel reports static PTQ of bge-small-en-v1.5 with automatic accuracy-aware tuning kept relative loss within **1%** on MTEB STS, at seq512/batch1 on a 24-core Xeon ([Intel article](https://www.intel.com/content/www/us/en/developer/articles/technical/efficient-natural-language-embedding-models.html)). A 2026 arXiv study using SmoothQuant + TorchInductor on Xeon reports up to **5.8× end-to-end throughput** with negligible accuracy loss on BERT/DistilBERT/XLM-R — different stack, but good evidence that INT8 works for small encoders ([arXiv:2608.18182](https://arxiv.org/abs/2608.18182)).
- **StreamKernel's MiniLM-L6 sweep** (ORT 1.20, Java 21, 12-logical-core i9, batch 32): seq16 p50 82.05 ms (INT8, 3 threads) vs 94.57 ms (FP32, 4 threads); seq32 p50 142.90 ms (INT8, 4 threads) vs 234.65 ms (FP32, 4 threads). INT8 advantage grows from ~3% at seq16 to ~39% at seq32 ([benchmark](https://streamkernel.io/research/streamkernel-benchmark-blog/)). Their predicted 35–50% saving at seq128 is explicitly an extrapolation.

### 4.2 Threading, batching, reuse, warmup

- ORT CPU defaults: `intra_op_num_threads=0` → one thread per physical core with affinity; execution mode `ORT_SEQUENTIAL`; graph optimisations `ORT_ENABLE_ALL`; thread spinning enabled ([ORT threading docs](https://onnxruntime.ai/docs/performance/tune-performance/threading.html)).
- For a latency-bound inline broker, start with **intra=2, inter=1** (sequential) and sweep. Spinning lowers latency but burns CPU; ORT now supports `session.intra_op.spin_duration_us` (e.g. `1000`) and `session.intra_op.spin_backoff_max` (e.g. `8`), which its docs call the most consistent performer across models/thread counts ([ORT threading docs](https://onnxruntime.ai/docs/performance/tune-performance/threading.html), [PR 28096](https://github.com/microsoft/onnxruntime/pull/28096)).
- Hugot's throughput recipe for a shared pipeline called from several goroutines: `WithInterOpNumThreads(1)`, `WithIntraOpNumThreads(1)`, `WithCpuMemArena(false)`, `WithMemPattern(false)` — pin each goroutine to one core to avoid lock/cache penalties ([Hugot README](https://github.com/knights-analytics/hugot)). In a 4-vCPU Docker quota, use at most 4 such workers.
- Batching: Hugot suggests batches of ~32 inputs as a starting point ([README](https://github.com/knights-analytics/hugot)); Meta's PG2 utility defaults to 16 chunks per batch ([inference.py](https://raw.githubusercontent.com/meta-llama/llama-cookbook/main/getting-started/responsible_ai/prompt_guard/inference.py)). For inline single calls, batch *chunks of one tool output*, not unrelated requests, to keep p99 predictable.
- **Session reuse:** create one ORT session per model at startup, never per call; reuse input/output tensors (`AdvancedSession` in `onnxruntime_go` accepts preallocated tensors explicitly) ([pkg.go.dev](https://pkg.go.dev/github.com/yalue/onnxruntime_go)). Use I/O binding if shape churn becomes a bottleneck ([ORT I/O binding](https://onnxruntime.ai/docs/performance/tune-performance/iobinding.html)).
- **Warmup:** discard ~10 warmup iterations; randomise benchmark order and add cooldowns — StreamKernel documented a thermal artefact where one run's P99/P50 was 2.29× ([benchmark](https://streamkernel.io/research/streamkernel-benchmark-blog/)).
- NUMA is irrelevant at 4 vCPU, but ORT notes single-NUMA-node affinity gave ~20% improvement on larger systems ([ORT threading docs](https://onnxruntime.ai/docs/performance/tune-performance/threading.html)).

---

## 5. Realistic latency numbers (4 vCPU, no GPU)

**Published anchors first; then explicitly-labelled estimates.** GPU numbers do not transfer to CPU; treat the estimate columns as planning ranges to be replaced by our own benchmark CLI.

| Model | Published anchor (with hardware) | Estimate @128 tok | Estimate @256 tok | Estimate @512 tok | Confidence / source |
|---|---|---|---|---|---|
| **PG2-22M (INT8)** | 19.3 ms @512 on **A100 GPU**; "75% lower latency/compute than 86M" ([model card](https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/Llama-Prompt-Guard-2/22M/MODEL_CARD.md)); third-party ONNX eval has no latency table ([card](https://huggingface.co/gravitee-io/Llama-Prompt-Guard-2-22M-onnx/raw/main/README.md)) | **5–15 ms** | **10–25 ms** | **20–60 ms** | **Estimate**. CPU A100→4vCPU factor assumed ~4–8×; xsmall DeBERTa. A separate non-comparable datapoint: guardrail-rs ONNX stage 41.9 ms @64 B → 426 ms @1 KB, hardware **uncertain**, via vendor blog ([Realm Labs](https://www.realmlabs.ai/articles/prompt-injection-detection-latency)) |
| **PG2-86M (INT8)** | 92.4 ms @512 on A100 ([model card](https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/Llama-Prompt-Guard-2/22M/MODEL_CARD.md)); quant accuracy drop seen third-party ([card](https://huggingface.co/gravitee-io/Llama-Prompt-Guard-2-86M-onnx/raw/main/README.md)) | **20–50 ms** | **40–90 ms** | **80–200 ms** | **Estimate**; do not deploy at default budget |
| **DeBERTa-v3-base (ProtectAI/PIGuard, 184M)** | Self-hosted DeBERTa detector: 16 ms median / 36 ms p95 / 52 ms p99 **on one GPU** (vendor-reported, hardware details thin) ([Realm Labs](https://www.realmlabs.ai/articles/prompt-injection-detection-latency)) | **20–60 ms** | **50–120 ms** | **100–250 ms** | **Estimate**; PIGuard adds RelativeAttention ops, may be slower (**uncertain**) |
| **all-MiniLM-L6-v2 (INT8/qint8)** | 463 short texts/s (~2.2 ms) / 21 long passages/s (~48 ms) on 3 vCPU M1 ([independent benchmark](https://resources.criodo.com/tested/model2vec-benchmark/)); batch-32 p50 82 ms @seq16, 143 ms @seq32 on i9 ([StreamKernel](https://streamkernel.io/research/streamkernel-benchmark-blog/)) | **3–6 ms** | **8–15 ms** | **20–40 ms** | **Estimate** from anchors; 23 MB qint8 graph ([files](https://huggingface.co/api/models/sentence-transformers/all-MiniLM-L6-v2/tree/main/onnx)) |
| **bge-small-en-v1.5 (INT8)** | Same benchmark: bge-*base* 68/s short (~14.7 ms), 2.8/s long (~357 ms) ([benchmark](https://resources.criodo.com/tested/model2vec-benchmark/)); Intel reports <1% MTEB STS loss for quantised bge-small on 24 Xeon cores ([Intel](https://www.intel.com/content/www/us/en/developer/articles/technical/efficient-natural-language-embedding-models.html)) | **4–8 ms** | **10–20 ms** | **25–50 ms** | **Estimate**; 33.4 MB quant weights ([files](https://huggingface.co/api/models/onnx-community/bge-small-en-v1.5-ONNX/tree/main/onnx)) |
| **potion-8M (static)** | 65,476 short texts/s (~0.015 ms) and 4,654 long/s (~0.21 ms) on 3 vCPU M1 ([benchmark](https://resources.criodo.com/tested/model2vec-benchmark/)) | **~0.05 ms** | **~0.1 ms** | **~0.2 ms** (+ tokenizer 0.05–0.3 ms, **estimate**) | Anchor is measured; Go port numbers are **estimates**. 30.2 MB weights ([card](https://huggingface.co/minishlab/potion-base-8M)) |

**Budget interpretation:** with PG2-22M INT8 + potion-8M, the ML portion of a typical single-chunk call is on the order of **5–25 ms p50** on 4 vCPU (**estimate**); the whole broker (identity + policy + regex + decision + audit) should land near **20–40 ms p50 / 60–120 ms p99**, consistent with `research/RESEARCH.md`'s target. The 30 s per-call cap is never approached by these models; only step-up paths with a generative judge could approach it.

---

## 6. Long tool outputs: chunking strategy and cost

- Meta's PG2 model card: 512-token context, "split prompts into segments and scan them in parallel" ([model card](https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/Llama-Prompt-Guard-2/22M/MODEL_CARD.md)). Their utility tokenises without truncation, slices into non-overlapping 512-token chunks, batches up to 16, decodes back to text, and takes the **max** score per original input ([inference.py](https://raw.githubusercontent.com/meta-llama/llama-cookbook/main/getting-started/responsible_ai/prompt_guard/inference.py)).
- **Recommended for us:** 384-token window with 64-token overlap (stride 320–384), max length 512; batch 4–8 chunks per ORT run; take max malicious score; keep chunk offsets for evidence. Overlap avoids boundary-split payloads; using 384 rather than 512 leaves room for the hardening tokenizer's extra tokens and reduces quadratic attention cost (attention scales ~O(n²) with sequence length, per [StreamKernel's methodology note](https://streamkernel.io/research/streamkernel-benchmark-blog/)).
- **Early exit:** if chunk *k* score > high threshold, stop scanning remaining chunks and emit BLOCK/STEP-UP immediately (saves the tail on obvious attacks). Conversely, if a deterministic rule already blocks, skip ML entirely — the two-tier pattern used by LlamaFirewall's CodeShield (fast tier ~60 ms, slow tier ~300 ms, 90% resolved fast) ([LlamaFirewall paper](https://arxiv.org/abs/2505.03574)).
- **Latency cost (estimate):** a 4,096-token tool result ≈ 10–12 overlapping chunks. Batched PG2-22M inference adds roughly **1.5–3× single-chunk latency** on 4 vCPU (**estimate**, from batch-32 scaling in [StreamKernel](https://streamkernel.io/research/streamkernel-benchmark-blog/)): ~30–120 ms total if all chunks are scanned; less with early exit. Potion embeddings for the same chunks cost ~1–3 ms (**estimate** from [benchmark](https://resources.criodo.com/tested/model2vec-benchmark/)). Cap the number of chunks per call (e.g. 16) and mark "truncated scan" in the audit record rather than exceeding budget.
- **Preprocessing first:** strip YAML/JSON keys and markup (FPR 20%→6.7% on AgentDojo outputs) and normalise Unicode before chunking ([2026 evaluation](https://arxiv.org/html/2610.03448v1)).

---

## 7. ONNX export, tokenizer availability, licensing

### 7.1 Export path (offline, build-time only)

```bash
# Build stage only. --optimize O2 adds transformer-specific fusions.
optimum-cli export onnx \
  --model protectai/deberta-v3-base-prompt-injection-v2 \
  --task text-classification --optimize O2 \
  /models/protectai-v2-onnx

python - <<'PY'
from onnxruntime.quantization import quantize_dynamic, QuantType
quantize_dynamic('/models/protectai-v2-onnx/model.onnx',
                 '/models/protectai-v2-onnx/model.int8.onnx',
                 weight_type=QuantType.QInt8)  # S8S8/QDQ is ORT's recommended default
PY
```

Sources: [Optimum CLI docs](https://huggingface.co/docs/optimum/main/en/exporters/onnx/usage_guides/export_a_model), [ORT quantisation docs](https://onnxruntime.ai/docs/performance/model-optimizations/quantization.html). Validate exported logits against the HF model and pin checksums of every model file in the image.

### 7.2 Artifact and tokenizer availability

| Model | ONNX available? | `tokenizer.json`? | Notes |
|---|---|---|---|
| PG2-22M | Community export: `gravitee-io/...` `model.onnx` 284 MB, `model.quant.onnx` 72.5 MB ([files](https://huggingface.co/api/models/gravitee-io/Llama-Prompt-Guard-2-22M-onnx/tree/main)) | Yes, 8.6–8.65 MB ([official files](https://huggingface.co/api/models/meta-llama/Llama-Prompt-Guard-2-22M/tree/main)) | `license: llama4`, gated upstream; several community ONNX repos exist ([HF search](https://huggingface.co/api/models?search=Llama-Prompt-Guard-2&filter=onnx)) |
| PG2-86M | Community export: quant 281 MB, fp32 1.12 GB ([files](https://huggingface.co/api/models/gravitee-io/Llama-Prompt-Guard-2-86M-onnx/tree/main)) | Yes, 16.4 MB | Same licence; larger vocab (128k) |
| ProtectAI v2 | Official `onnx/model.onnx` 738 MB, `tokenizer.json` 8.6 MB, `spm.model` 2.5 MB ([files](https://huggingface.co/api/models/protectai/deberta-v3-base-prompt-injection-v2/tree/main/onnx)) | Yes | Apache-2.0; project archived per model card ([card](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/raw/main/README.md)) |
| PIGuard | No official ONNX found (**uncertain**) | Yes via HF repo | `trust_remote_code` + custom `model_type` blocks stock Optimum export ([config](https://huggingface.co/leolee99/PIGuard/raw/main/config.json)) |
| potion-8M | `onnx/` directory exists ([files](https://huggingface.co/api/models/minishlab/potion-base-8M/tree/main)) | Yes, 684 KB + `vocab.txt` | We can skip ONNX entirely |
| MiniLM-L6 | Official `onnx/` with fp32, O1–O3, qint8 variants, 23–90 MB ([files](https://huggingface.co/api/models/sentence-transformers/all-MiniLM-L6-v2/tree/main/onnx)) | Yes | Apache-2.0 |
| bge-small-en-v1.5 | `onnx-community/bge-small-en-v1.5-ONNX` ([files](https://huggingface.co/api/models/onnx-community/bge-small-en-v1.5-ONNX/tree/main/onnx)) | Yes | Permissive/BGE licence — verify before shipping |

### 7.3 Can PG2 weights be baked into a public open-source container?

- Text of the [Llama 4 Community License](https://dev.meta.ai/llama/llama4/license): you get a royalty-free, non-exclusive licence to "use, reproduce, distribute, copy, create derivative works of, and make modifications to the Llama Materials"; **if you distribute** them you must (A) provide a copy of the agreement, (B) prominently display "Built with Llama", (iii) retain the exact `Notice` attribution, and comply with the AUP. It also says "by using or distributing any portion ... you agree to be bound", has a 700M-MAU clause, California law, and termination-on-breach.
- HF distribution is **gated**: the official repos carry `LICENSE` and `USE_POLICY.md` and require accepting the licence to download ([PG2-22M files](https://huggingface.co/api/models/meta-llama/Llama-Prompt-Guard-2-22M/tree/main), [PurpleLlama tree](https://github.com/meta-llama/PurpleLlama/tree/main/Llama-Prompt-Guard-2)).
- **Practical recommendation:** treat this as a distribution/compliance question, not a technical one. For a public contest repo: do **not** commit weights; provide a `make model` build step that downloads from an accepted-licence account, plus a permissive fallback (ProtectAI v2 / potion) so the image builds for anyone. If the organisers explicitly permit baking weights into the judged image, include `LICENSE`, `USE_POLICY.md` and `NOTICE` verbatim and display "Built with Llama" in the README/UI. **Legal interpretation is uncertain — get organiser/legal confirmation.**

---

## 8. Final recommended stack and Dockerfile

### 8.1 Stack

```
Go 1.27 broker
├── hugot v0.9.0 (-tags ORT) + ORT 1.32.0 .so          [classification, embeddings, optional NER]
│   ├── PG2-22M int8 ONNX (72.5 MB)  ── TextClassificationPipeline, 512-token chunks
│   └── (optional) bge-small int8 ──── FeatureExtractionPipeline
├── daulet/tokenizers v1.27.0 (or hugot go-huggingface Unigram)  [SentencePiece tokenizer]
├── pure-Go potion-8M (30 MB lookup + weighted mean)  [fast embedding triage]
├── regex/checksum/canary + policy engine            [deterministic boundary]
└── JSONL hash chain + verify CLI                     [audit]
```

### 8.2 Latency budget table (p50; 4 vCPU, single tool call, 1–2 chunks) — **estimates to be replaced by measurement**

| Stage | Budget | Basis |
|---|---|---|
| Identity + policy lookup | <2 ms | in-memory maps |
| Normalise + secret/PII regex + markup strip | 3–10 ms | [PII benchmark](https://arxiv.org/html/2611.07633v1) (regex 0.20 ms for 523-char text; allow margin for 4 KB outputs) |
| potion-8M embedding + kNN | 0.1–1 ms | [measured 0.015–0.21 ms/text](https://resources.criodo.com/tested/model2vec-benchmark/) + Go tokenizer estimate |
| PG2-22M INT8, 1–2 chunks @128–256 tok | 8–30 ms | **estimate** from [A100 anchor](https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/Llama-Prompt-Guard-2/22M/MODEL_CARD.md) and [CPU scaling anchors](https://resources.criodo.com/tested/model2vec-benchmark/) |
| Decision + explanation + hash-chain append | <2 ms | SHA-256 + JSON marshal |
| **Total p50 / p99 target** | **20–40 ms / 60–120 ms** | planning target; enforce 30 s hard cap |

### 8.3 Dockerfile approach

```dockerfile
# ---- build stage (network allowed here, never at runtime) ----
FROM golang:1.27-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc ca-certificates
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# Hugot's ORT backend needs cgo + libonnxruntime.so at runtime.
RUN CGO_ENABLED=1 GOOS=linux go build -tags ORT -trimpath \
    -ldflags '-s -w' -o /out/broker ./cmd/broker

# ---- model stage (optional PG2 weights, licence-compliant build arg) ----
FROM scratch AS models
COPY models/ /models/

# ---- runtime: needs glibc + libstdc++ for cgo and dlopen(libonnxruntime.so) ----
FROM gcr.io/distroless/cc-debian12
COPY --from=build /out/broker /broker
COPY --from=models /models/ /models/
COPY --from=ort-stage /usr/lib/libonnxruntime.so.1.32.0 /usr/lib/
ENV LD_LIBRARY_PATH=/usr/lib \
    BROKER_MODEL_DIR=/models \
    BROKER_INTRA_THREADS=2 \
    BROKER_INTER_THREADS=1
USER 65532:65532
ENTRYPOINT ["/broker"]
```

- Use `gcr.io/distroless/cc-debian12` (glibc + libstdc++), **not** `distroless/static`; Hugot's own Dockerfile explicitly installs `glibc`/`libstdc++` and downloads the ORT `.so` ([Dockerfile](https://github.com/knights-analytics/hugot/blob/main/Dockerfile)). Verify with `ldd libonnxruntime.so.1.32.0` in the build stage and copy every dependency it names (**uncertain** which extra libs a given ORT build pulls in — check the exact tarball).
- If we avoid cgo entirely (pure-Go potion + deterministic rules only), `distroless/static` works; that is the "lite" fallback image if the Llama-licensed model cannot be shipped.
- Bake all model files and tokenizers into the image at build time; set `HF_HUB_OFFLINE=1` as a guard so nothing tries to fetch at runtime.

---

## Verification notes and open uncertainties

- Verified via GitHub API on 2026-11-30: licences, latest-commit dates, stars, tags for every Go/Rust/C++ library in the tables above. Versions: hugot **v0.9.0**, onnxruntime_go **v1.38.0**, gomlx **v0.28.39** in Hugot's go.mod (latest tag v0.28.11), daulet/tokenizers **v1.27.0**, ort **v2.0.0-rc.15**, candle **0.11.0**, tract **v0.23.11**, CTranslate2 **v4.9.1**, model2vec **v0.11.0**.
- **Uncertain**: exact DeBERTa-v3 operator coverage of Hugot's pure-Go GoMLX backend and of tract; PIGuard ONNX exportability; potion weighting parameters' representation in `model.safetensors`; which shared libraries a specific ORT 1.32.0 tarball needs; legal interpretation of redistributing gated Llama-licensed weights in a public image; all CPU latency estimates in §5.
- No hard-coded attack strings: model selection is based on architecture/licence/latency; thresholds must be calibrated from our own benign tool outputs as in `research/RESEARCH.md`.

---

## References

**Go libraries**
- Hugot: https://github.com/knights-analytics/hugot ; README: https://github.com/knights-analytics/hugot ; Dockerfile: https://github.com/knights-analytics/hugot/blob/main/Dockerfile ; bake file: https://github.com/knights-analytics/hugot/blob/main/docker-bake.hcl ; go.mod: https://github.com/knights-analytics/hugot/blob/main/go.mod
- onnxruntime_go: https://github.com/yalue/onnxruntime_go ; API: https://pkg.go.dev/github.com/yalue/onnxruntime_go
- GoMLX: https://github.com/gomlx/gomlx ; ONNX bridge: https://github.com/gomlx/onnx-gomlx
- daulet/tokenizers: https://github.com/daulet/tokenizers
- sugarme/tokenizer: https://github.com/sugarme/tokenizer
- eliben/go-sentencepiece: https://github.com/eliben/go-sentencepiece
- tggo/goSentencePiece: https://pkg.go.dev/github.com/tggo/goSentencePiece
- go-skynet/go-bert.cpp: https://github.com/go-skynet/go-bert.cpp
- go-skynet/go-llama.cpp: https://github.com/go-skynet/go-llama.cpp ; llama.cpp: https://github.com/ggml-org/llama.cpp
- gorgonia: https://github.com/gorgonia/gorgonia

**Rust/C++**
- ort: https://github.com/pykeio/ort ; https://ort.pyke.io/
- candle: https://github.com/huggingface/candle
- tract: https://github.com/sonos/tract
- CTranslate2: https://github.com/OpenNMT/CTranslate2 ; quantization docs: https://opennmt.net/CTranslate2/quantization.html
- ONNX Runtime C API: https://onnxruntime.ai/docs/get-started/with-c.html

**Models / tokenizers**
- PG2 model card: https://raw.githubusercontent.com/meta-llama/PurpleLlama/main/Llama-Prompt-Guard-2/22M/MODEL_CARD.md ; Meta docs: https://dev.meta.ai/llama/docs/model-cards-and-prompt-formats/prompt-guard
- PG2 files: https://huggingface.co/api/models/meta-llama/Llama-Prompt-Guard-2-22M/tree/main ; 86M: https://huggingface.co/api/models/meta-llama/Llama-Prompt-Guard-2-86M/tree/main
- Community ONNX: https://huggingface.co/api/models/gravitee-io/Llama-Prompt-Guard-2-22M-onnx/tree/main ; eval: https://huggingface.co/gravitee-io/Llama-Prompt-Guard-2-22M-onnx/raw/main/README.md ; 86M: https://huggingface.co/api/models/gravitee-io/Llama-Prompt-Guard-2-86M-onnx/tree/main
- Llama 4 licence: https://dev.meta.ai/llama/llama4/license ; AUP: https://developer.meta.com/ai/llama4/use-policy/
- ProtectAI: https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2/raw/main/README.md ; ONNX files: https://huggingface.co/api/models/protectai/deberta-v3-base-prompt-injection-v2/tree/main/onnx
- PIGuard: https://github.com/leolee99/PIGuard ; config: https://huggingface.co/leolee99/PIGuard/raw/main/config.json
- potion-base-8M: https://huggingface.co/minishlab/potion-base-8M ; files: https://huggingface.co/api/models/minishlab/potion-base-8M/tree/main
- Model2Vec: https://github.com/MinishLab/model2vec ; article: https://huggingface.co/blog/Pringled/model2vec ; Tokenlearn: https://github.com/MinishLab/tokenlearn
- MiniLM ONNX: https://huggingface.co/api/models/sentence-transformers/all-MiniLM-L6-v2/tree/main/onnx
- bge-small ONNX: https://huggingface.co/api/models/onnx-community/bge-small-en-v1.5-ONNX/tree/main/onnx

**Runtime performance / export / benchmarks**
- ORT threading: https://onnxruntime.ai/docs/performance/tune-performance/threading.html ; I/O binding: https://onnxruntime.ai/docs/performance/tune-performance/iobinding.html
- ORT quantisation: https://onnxruntime.ai/docs/performance/model-optimizations/quantization.html
- Optimum ONNX export: https://huggingface.co/docs/optimum/main/en/exporters/onnx/usage_guides/export_a_model
- Meta PG2 chunking utility: https://raw.githubusercontent.com/meta-llama/llama-cookbook/main/getting-started/responsible_ai/prompt_guard/inference.py
- StreamKernel MiniLM CPU benchmark: https://streamkernel.io/research/streamkernel-benchmark-blog/
- Independent Model2Vec benchmark: https://resources.criodo.com/tested/model2vec-benchmark/
- Intel bge-small INT8: https://www.intel.com/content/www/us/en/developer/articles/technical/efficient-natural-language-embedding-models.html
- INT8 small NLP models on server CPUs: https://arxiv.org/abs/2608.18182
- LlamaFirewall two-tier latency: https://arxiv.org/abs/2505.03574
- 2026 detector evaluation (FPR on tool outputs, markup stripping): https://arxiv.org/html/2610.03448v1
- PII CPU benchmark: https://arxiv.org/html/2611.07633v1
- Vendor latency methodology (secondary): https://www.realmlabs.ai/articles/prompt-injection-detection-latency
