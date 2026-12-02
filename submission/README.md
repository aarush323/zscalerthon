# Arcus — Final Submission Package

**Competition:** Techfest IIT Bombay × Zscaler — *ZeroTrust AI: Securing the Agentic Enterprise*  
**Team:** `Dear_basketball` — Aarush Oak, Prathamesh Kinagi, Aayush Kulkarni, Arnav Kulkarni (TE Engineering, PICT, Pune)  
**System:** Arcus — Inline Zero-Trust Security Gateway for Enterprise MCP AI Agents  
**License:** MIT (`github.com/aarush323/zscalerthon`)

---

## Package Contents

### 1. Demo Video (`demo/`)
| File | Description | Spec |
|---|---|---|
| [`demo/arcus-demo.mp4`](demo/arcus-demo.mp4) | Final mastered competition demo video | `1920×1080` @ `30 fps` · `5:40.8` (`340.80 s`) · H.264 + AAC `48 kHz` stereo · `-13.9 LUFS` · `33.0 MB` |
| [`demo/arcus-demo.srt`](demo/arcus-demo.srt) | Phrase-synced English subtitles | `58` cues |

### 2. Core Written Deliverables (`docs/`)
| File | Description |
|---|---|
| [`docs/PROPOSAL.pdf`](docs/PROPOSAL.pdf) · [`PROPOSAL.md`](docs/PROPOSAL.md) | Technical Proposal (≤ 5 pages, A4) — architecture, threat model, engineering trade-offs, two claimed bonus features, verified results |
| [`docs/EVAL_REPORT.pdf`](docs/EVAL_REPORT.pdf) · [`EVAL_REPORT.md`](docs/EVAL_REPORT.md) | Security Evaluation Report (≤ 5 pages, A4) — Sentinel Sandbox v1.1.0, live Gemma 4 via Ollama, unseen & public prompt-injection benchmarks (`AgentDojo`, `InjecAgent`), latency & known limits |
| [`docs/INDEX.pdf`](docs/INDEX.pdf) · [`INDEX.md`](docs/INDEX.md) | Master Submission Index |
| [`docs/BRONZE_PROOF.md`](docs/BRONZE_PROOF.md) | Offline Docker Bronze Milestone pass proof (`BRONZE: PASS`) |
| [`docs/LEDGER.md`](docs/LEDGER.md) | Engineering Decision & Trade-Off Ledger (`L1`–`L39`) |

### 3. Architecture Diagrams (`diagrams/`)
| File | Description |
|---|---|
| [`diagrams/architecture.pdf`](diagrams/architecture.pdf) · [`.png`](diagrams/architecture.png) · [`.svg`](diagrams/architecture.svg) | Inline data-plane architecture (two independent gates + evidence plane) |
| [`diagrams/architecture-trust-boundaries.png`](diagrams/architecture-trust-boundaries.png) · [`.svg`](diagrams/architecture-trust-boundaries.svg) | Control plane, trust boundaries, DSSE Ed25519 signing, and atomic hot-reload |
| [`diagrams/architecture-slides-16x9.png`](diagrams/architecture-slides-16x9.png) | 16:9 widescreen architecture slide |

### 4. Security Specs & Policy Bundle (`specs/`)
| File | Description |
|---|---|
| [`specs/THREAT_MODEL.md`](specs/THREAT_MODEL.md) | 42 threats, **143/145 controls built** (2 partial, 0 not built), OWASP LLM 2025, OWASP Agentic & MITRE ATLAS mappings |
| [`specs/acme.yaml`](specs/acme.yaml) | Least-privilege policy bundle (5 enterprise agents, 26 MCP tools, DSSE Ed25519 signed) |
| [`specs/acme_policy_test.yaml`](specs/acme_policy_test.yaml) | 30 declarative policy tests |

### 5. Integrity Checksums
- [`SHA256SUMS.txt`](SHA256SUMS.txt) — SHA-256 digests for every packaged deliverable (`cd submission && sha256sum -c SHA256SUMS.txt`).

---

## Claimed Bonus Capabilities (2)
1. **Real-Time SOC Console (`/console`)** — Served directly from Go: live decision stream, policy Sankey flow, forensic drawers, quarantine hashes, stage timings, and continuous 5-second audit-chain verification.
2. **Closed-Loop Adaptive Trust & Tightening-Only Policy Advisor** — Every decision feeds back into a per-agent Bayesian `Beta(α, β)` trust score (tightening scrutiny immediately on anomalies while clean history never weakens hard blocks), paired with offline audit mining (`zt-policy suggest`) that proposes strictly tighter diffs verified on 2,000 test requests before operator sign-off.
