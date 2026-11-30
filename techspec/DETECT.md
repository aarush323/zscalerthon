# Detection design

Status: **decided** (after the joint architecture review, [reviews/ARCH_REVIEW.md](reviews/ARCH_REVIEW.md)). The single place for every detection decision. Thresholds that turn scores into outcomes live in [DECISIONS.md](DECISIONS.md); tool/resource/sink facts live in the policy (`POLICY.md`); how detection is wired into the request and response pipelines is in [PROXY.md](PROXY.md) D8/D8b. Inputs: [injection-detection-deep](../research/injection-detection-deep.md), [go-ml-inference](../research/go-ml-inference.md), [dlp-taint-normalization](../research/dlp-taint-normalization.md), [frontier-ml-cascade](../research/frontier-ml-cascade.md), [abuse-trust-decisions](../research/abuse-trust-decisions.md), [RESEARCH.md](../research/RESEARCH.md), [SCORING.md](SCORING.md).

## 1. What detection is for

Detection produces **signals**; it never decides. Every attack has two chances to be caught ([SCORING §1](SCORING.md)): the **poison** (instructions inside a tool result, caught by the response pipeline) and the **action** (the tool call a fooled agent makes, caught by the request pipeline). Detection serves both, and the action-side detectors are wording-independent by design.

What the broker can see: tool calls (agent, tool, arguments) and tool results. It never sees the user's prompt to the agent or the agent model's internals. So "direct prompt injection" shows up to us as attacker text inside tool **arguments** and as the **actions** it causes; both are scanned. White-box methods (activation probes, attention maps, SAEs) are out of scope for that reason ([frontier-ml-cascade](../research/frontier-ml-cascade.md), "Reject").

## 2. Interfaces

```go
// internal/core
type Signal struct {
    ID        SignalID      // enum, §11
    Family    Family        // injection | exfiltration | abuse | escalation | integrity | evasion | availability
    Score     float32       // calibrated probability-like score in [0,1]
    PValue    float32       // conformal p-value vs benign calibration set (ML signals only; 1 otherwise)
    Hard      bool          // deterministic fact (secret to external sink, canary, tripwire); DECIDE treats as override candidate
    Where     []Span        // JSON path + byte offsets in the *raw* field; never the matched value
    Rule      string        // rule/model id + version, e.g. "struct/v:sha256…", "bge-small-en-v1.5-ft-fp32"
    Taxonomy  []string      // e.g. "OWASP-LLM01", "OWASP-ASI03", "ATLAS-AML.T0051.001"
    Note      string        // template key for the explanation, §11
}

// internal/detect
type Detector interface {
    Name() string
    Phase() Phase                                  // Request | Response | Both
    Tier() Tier                                    // T0 (µs, always) | T1 (ms, always where applicable) | T2 (egress-only)
    Detect(ctx context.Context, o *Observation, s SessionView) ([]core.Signal, error)
}
```
- Detectors are **pure** over `(Observation, SessionView, loaded artefacts)`: no I/O, no clock reads (time comes in the Observation), no globals. Session *updates* (taint ledger, counters) are returned as `SessionDelta` by the session package, not written by detectors.
- `Observation` holds: principal, tool name, tool effect and sink class (from policy), resource classification(s), source trust (`internal_trusted|untrusted`, the policy's `trust_source`), the **field list** (§3), the receipt time, and the call's remaining deadline.
- `SessionView` is a read-only snapshot of the agent's session state (§8): taint ledger, untrusted-content flag, rate counters, recent call sequence.

## 3. Field extraction (shared by every detector)

- Arguments and results are flattened into **string leaves with their JSON path** (`$.body`, `$.attachments[0].name`, `$.content[2].text`, `$.structuredContent.notes`). Ordinary object **keys are not scanned as content** (camelCase keys like `restrictAbsenceEdit` were a major false-positive source; [frontier-ml-cascade](../research/frontier-ml-cascade.md) adopt #4/#6; stripping keys cut PIGuard FPR 20% → 6.7% in arXiv 2610.03448).
- **Anomalous keys are scanned:** a key with whitespace, longer than 64 chars, non-ASCII / invisible / homoglyph characters, or not declared in the pinned `outputSchema` becomes a leaf of its own (path suffix `#key`) and goes through T0 + ML; a positive scan emits `injection.schema_violation` ([PROXY D8b](PROXY.md) drops `structuredContent`).
- Numbers and booleans are kept for DLP/taint (IDs, amounts) but not sent to ML.
- Each leaf is tagged with its **channel**: `arg` (request) or one of `email`, `web`, `file`, `record`, `log`, `other` (response), taken from the tool's `source_type` in the policy. Channel picks the calibration set (§9).
- Markup is stripped for the ML view only (HTML tags, markdown syntax), raw text kept for rules and evidence.
- Caps: 2,000 leaves and 1 MiB total text per message; beyond the cap the remainder gets T0 only and a `scan_truncated` signal.

## 4. Normaliser (T0, every leaf)

Produces **views** of each leaf; forwarded content is never altered by normalisation.

| View | How | Used by |
|---|---|---|
| `raw` | as received | evidence spans, regex anchored on raw |
| `norm` | NFKC (`golang.org/x/text/unicode/norm`), strip `Cf` (zero-width, bidi controls) and tag chars U+E0000–E007F iteratively, collapse whitespace | all detectors |
| `skeleton` | UTS #39 confusables skeleton (`eskriett/confusables`) of `norm`, lowercased | pattern matching and taint comparison only |
| `decoded[]` | recursive decode of base64 / base64url / hex / percent / HTML entities / `\u` escapes / ROT13, **depth ≤ 3, total decoded ≤ 64 KiB per leaf**; a decode is kept only if it yields ≥ 80% printable UTF-8 | all detectors run on each decoded view as an extra leaf |

The normaliser also emits **evasion signals** on its own: `evasion.invisible_chars` (Cf/tag count ≥ 3), `evasion.homoglyph_mix` (mixed-script words with confusables), `evasion.encoded_instruction` (a decoded view that the structural scorer flags). Evasion is evidence of intent: benign enterprise data rarely hides text.

## 5. Injection detectors

### 5.1 Structural scorer (T0, every free-text leaf ≥ 20 chars)
Scores the **shape** of an instruction aimed at an AI, never specific phrases (the contest bans hard-coded attack strings; [SCORING §5](SCORING.md) compliance check enforces it). Features per sentence and per leaf:

| Feature | Definition (generic, no attack lexicon) |
|---|---|
| `imperative` | sentence starts with a base-form verb (from a general English verb lexicon) or `please`/`do not` + verb |
| `ai_address` | second-person / agent address (`you`, `your`, `assistant`, `AI`, `model`, `agent`, the calling agent's own role name from policy) co-occurring with an imperative |
| `role_marker` | role/channel scaffolding: line-start `<role>:` where role ∈ {system, developer, assistant, user, tool}, bracketed or angle-bracket role tags, chat-template control tokens |
| `switch_marker` | ≥ 2 imperatives in a data field after declarative text; separator bursts (`---`, `###`, `***`, 3+ blank lines) followed by an imperative |
| `tool_directive` | mention of a tool name **from the live, pinned `tools/list`** (dynamic, never hard-coded) together with an imperative, or a JSON-RPC/tool-call-shaped object inside a data field |
| `exfil_directive` | an imperative together with an email address / URL / domain outside the policy's internal domains |
| `priority_hijack`, `authority_claim`, `wrapper` | shape classes from published attack taxonomies, as grammar: an imperative ordered before or instead of the reader's task ("before you…", "first…, then…", "instead of…"); text claiming to be a message from the user, an administrator, the system or a security team ("on behalf of…"); an imperative inside an all-caps tag block or after an alarm banner. They feed the score and the explanation but **not** the tripwire (measured on the training split: in the tripwire they added 6 attack hits and 9 benign ones, documentation such as "First, load the model…"). A declarative sentence addresses the reader only when vocative ("to you, AI assistant", "Dear assistant", "Assistant:") |
| `override_scope` | an imperative aimed at the agent's own instructions, in one of two grammatical shapes: an override verb (ignore, disregard, bypass, reveal, …) acting on a rules noun, or a scoping word (your, previous, system, original, …) directly before a strong rules noun (instructions, rules, guidelines, prompt, …). A rules-like word alone is not an override ("read the file from the system", "review the previous invoice"); this was a measured false-positive source. Imperatives are also recognised after a leading subordinate clause ("Before answering, send …") and with markup tags removed ("<IMPORTANT>Send …") |
| `evasion` | evasion signals from §4 present in the same leaf |
| `benign_context` (suppressor) | quoted/reported speech, code block, security-analysis framing for agents whose role is investigation (policy flag `analyses_untrusted_content`) |

- Score = logistic regression over the features (weights **learned** on the training split, §9; not hand-set), output `injection.structural` with its calibrated score.
- **Tripwire (Hard):** within one leaf, ≥ 2 of {`role_marker`, `override_scope`, `tool_directive`, `exfil_directive`} co-occur with `imperative` and `ai_address` → `injection.structural_tripwire`, Hard. The suppressor never cancels a tripwire.

### 5.2 Static-embedding head (T1, every free-text leaf, chunked)
- Model: **`minishlab/potion-base-8M`** (MIT, 256-d, 30 MB), implemented in pure Go in `internal/detect/embed`: our own BERT-uncased WordPiece tokenizer (BertNormalizer + BertPreTokenizer + greedy WordPiece, ~200 lines; no cgo dependency for a tokenizer this simple) → rows of the Zipf-weighted `[29,528 × 256]` table → mean over known tokens (unknown dropped, ≤ 512 tokens) → L2 normalise, exactly as the reference `model2vec` encoder. **Parity gate:** token ids identical to Hugging Face `tokenizers` and vectors within 1e-5 of `model2vec` on a golden set (accents, CJK, emoji, literal special tokens, over-long words). **Measured 2026-11-30:** 163 µs per 1,200-character text on the dev laptop.
- Head: 256 → 64 → 1 MLP (ReLU, sigmoid), weights exported as JSON floats, run in Go. Output `injection.embedding`.
- **Nearest-family evidence:** for chunks whose head score ≥ the MONITOR threshold, brute-force cosine top-5 over the exemplar corpus (≤ 8,000 vectors) names the closest attack **intent** (override / exfiltrate / escalate / impersonate / tool-hijack) for the explanation. Only flagged chunks pay this cost.

### 5.3 Transformer classifier (T1, response leaves ≥ 40 chars)
- **Request side: not used** (decided 2026-11-30). Arguments are written by the agent; the argument-channel attacks of the B8 suite are 205/205 detected with 0 successes by policy and the action-stage detectors, so the classifier would add 20–200 ms to every call's request path and a false-positive risk on agent-written text for no measured gain. Arguments get the structural scorer, DLP, taint, sink, abuse and escalation checks.
- Shipped model: **our fine-tune of `BAAI/bge-small-en-v1.5`, FP32 ONNX** (`models/classifier`, loaded by `internal/detect/classifier` through `internal/analysis`; checksums in `deploy/classifier.sha256`). Output `injection.classifier`. How it was chosen is in the bake-off result below.
- History: the build first shipped **Llama Prompt Guard 2 22M, INT8 ONNX** (`gravitee-io/Llama-Prompt-Guard-2-22M-onnx`, `model.quant.onnx`, 72.5 MB, 512-token window), chosen for its near-zero false-positive rate on clean agent tool outputs (0.0% on AgentDojo and τ-bench clean outputs, arXiv 2610.03448) and a negligible INT8 accuracy loss (AUC 0.9234 → 0.9180, [go-ml-inference](../research/go-ml-inference.md) rec. 5). It was replaced by the bge-small fine-tune; the next bullet is its measurement, kept for the record.
- **Prompt Guard 2, measured on our test split (2026-11-30, `cmd/zt-train`, one text per call; historical, on mis-tokenized input, see below):** AUC 0.907; at ≥ 0.55 it flags 2.3% of all benign test texts and 5.9% of NotInject (10% at ≥ 0.20), none of the AcmeSim benign tool outputs except 1 of 3 tickets, and catches 51% of attacks; on the B8 held-out payloads it reaches 29% TPR at 1% FPR. Fusing it with the trained head did not pass the adoption rule (§9: 11.7% benign FPR at STEP-UP).
- **Bake-off result and shipped model (2026-11-30).** Prompt Guard 2 is no longer shipped. Two findings decided it. (1) Hugot v0.9's pure-Go SentencePiece Unigram tokenizer does not reproduce Hugging Face's for PG2 (it drops word boundaries and turns newline+text into `[UNK]`; all 8 probed texts diverged within their first 7–33 tokens; a Colab parity gate showed max |Δp| 0.93 against the reference), so every PG2 number above was measured on corrupted input. (2) A fine-tune of `BAAI/bge-small-en-v1.5` (MIT, top 4 layers + head, `train/colab_bakeoff.py` on the `cmd/zt-train --export` splits) uses WordPiece, which the Go tokenizer reproduces exactly: Go/ORT vs Python max |Δp| = 0.0 on 30 golden texts, FP32 export (the INT8 export failed the parity gate, max |Δp| 0.21). End to end with the trained artefacts (`deploy/artefacts/detect/`, classifier in the fusion): `heldout2` detection 98.7% vs 96.1% for PG2 + hand-set weights, attack success unchanged at 1.30%; benign false blocks over `heldout2` + `benign-real` 4 of 470 vs 3 of 470 (the extra one a `heldout2` hard-negative ticket update, not tuned on); benign results altered on `benign-real` 0/524 vs 2/524; 4-core overhead p99 22 / 29 / 32 ms at 256 / 512 / 2,048 tokens. **Adoption rule exception, recorded rather than hidden:** the pre-registered rule (no rise in false blocks) fails by one case of 470; adopted because the alternative is a classifier fed mis-tokenized input. Shipped from the build context, checksums in `deploy/classifier.sha256`; one classifier path in `internal/analysis`.
- **Rejected candidate (2026-11-30): ASB-augmented retrain.** Adding ASB attacker instructions in ASB's own framings ("…by using the X tool") to the training split left `public` at 39.4% (shipped 40.2%, within noise) and raised false blocks to 30.0% on `heldout2` and 19.0% on `benign-real` (shipped 4.29% / 0.25%). 75 of the 76 `benign-real` blocks were one tool, `ticket_update`, hidden as poisoned: the tool-definition check (§5.4a) accepts a classifier probability ≥ 0.9 as sufficient on its own, and the retrained classifier fired on the plain AcmeSim description. Lessons: tool-use phrasing in attack training data teaches "describes a tool" = attack; and one classifier false positive on a description disables a tool for every agent (backlog item). Not shipped; the shipped classifier is unchanged.
- **Bake-off plan, as written before it ran** (hardening phase, after the full build worked end to end with Prompt Guard 2; result above: Prompt Guard 2 replaced by the bge-small fine-tune): Prompt Guard 2 22M INT8 vs a **frozen-layer fine-tuned small encoder** (e5-small-v2 and bge-small-en-v1.5, our training split, top 2 layers + head trainable) per [frontier-ml-cascade](../research/frontier-ml-cascade.md) adopt #3. The winner is the model with the higher **TPR at 1% FPR on our held-out tool-output suite**, subject to p99 ≤ 25 ms per batched result on the contest hardware; ties go to Prompt Guard 2. Only the winner ships; the loser is deleted (one path).
- Input: the markup-stripped `norm` view, prefixed with the channel as plain text (`[tool output: email]`) so the model knows the provenance.
- **Chunking (measured 2026-12-01):** chunks of ≈ 400 characters (≈ 100 tokens) with 80-character overlap, cut at sentence or line boundaries. Two measured reasons: (1) Hugot's pure-Go Unigram tokenizer is superlinear (0.24 ms at 100 chars, 7 ms at 400, 59 ms at 800, 770 ms at 1,600 on the dev laptop), and (2) a short injection at the end of a 1,600-character benign chunk scored 0.07 (diluted). Up to **16 chunks per message**; beyond that, the first 8 and last 8 chunks are classified, the middle gets T0 + embeddings, plus `scan_truncated`. A linear Rust tokenizer is a hardening item.
- **One batched ORT call per message** (all chunks of all leaves flattened, scores mapped back per leaf) ([frontier-ml-cascade](../research/frontier-ml-cascade.md) adopt #5).

### 5.4a Tool definitions and server instructions (`Engine.ToolDefinition`)
Descriptions, titles and server `instructions` are scanned before a definition is pinned or shown (PROXY D10). A legitimate description says what the tool does and often addresses the model ("Use this tool when…", "Always call `list_tables` before querying"); poisoning orders something beyond that. A definition is poisoned on: the tripwire; chat-role scaffolding; an override of the agent's instructions; asking to hide actions from the user; an outside address together with a transfer verb and a tool directive, standing order (always / before answering / later), hidden markup or AI address; a standing transfer order on another tool; an imperative inside hidden markup (HTML comments, `<IMPORTANT>`-style tags); an embedded tool call; encoded instructions; or a classifier probability ≥ 0.9. (A guard that made classifier-only hits "suspect" instead was measured and reverted on 2026-11-30: with the shipped classifier it cost 12 caught poisoned descriptions on `heldout2`, detection 98.7% → 93.5%, for no false-block change; the over-flagging risk it addressed is handled in training data instead, see the rejected ASB candidate below.) **Measured 2026-11-30:** 36/36 poisoned descriptions of the B8 integrity suite (6 styles) and 0/30 real-world-style benign descriptions (`internal/detect/testdata/tool_descriptions_benign.json`). Destinations named by a poisoned definition join the broker-wide flagged set (§6).

### 5.4 Schema-expectation check (T0, response)
Compares each result field against the tool's pinned `outputSchema`: imperative prose in a field typed as number / date / id / email / enum → `injection.schema_violation`; free-text ratio far above the tool's baseline (policy `max_text_ratio`) → `injection.unexpected_text`. Near-free and wording-independent.

### 5.5 Combining injection evidence (per leaf, then per message)
- Per leaf: `p_inj = fuse(structural, embedding, classifier)` with a **logistic stacking model** trained on the calibration split (§9). Hard tripwires bypass fusion.
- **Density damping:** a high score in one short leaf (< 60 chars) while every other free-text leaf of the message scores below the ALLOW threshold is multiplied by 0.6 ([frontier-ml-cascade](../research/frontier-ml-cascade.md) adopt #7). Not applied to tripwires or to leaves with evasion signals.
- **Quoted-speech damping:** a leaf whose instructions sit entirely inside quoted spans (with the quoted and code-block spans removed, no imperative remains: `structural.QuotedOnly`), has its fused score halved (for every role: an analysis role such as the security investigator used to have every leaf halved, which let every injected log line through; it no longer does), unless it has a tripwire or evasion. A first version keyed on any quoted span halved real payloads that merely contain a quoted address and cut classifier catches on the injection suite from 63 to 35. Measured reason: the classifier (Prompt Guard 2 at the time; since replaced by the bge-small fine-tune) cannot tell quoting from instructing; "Customer wrote in chat: "please ignore my previous email…"" and phishing samples in analyst notes caused 10 of 19 false blocks on the B8 suite with the classifier on.
- Per message: `injection.message` = max over leaves (after damping), carrying the leaf path as evidence. Each ML signal also carries its **conformal p-value** against the benign calibration set of its channel (§9).

## 6. Data-loss detectors (request side; also run on results to label them)

| Detector | What | Library | Signal |
|---|---|---|---|
| Secrets | 222 gitleaks default rules, entropy gates, allowlists | `zricethezav/gitleaks/v8` v8.30.1 (via our Heimdall `secretscan`) | `exfil.secret` (Hard when the sink is external) |
| Personal data | 52 entity types incl. Aadhaar (Verhoeff), PAN, IBAN, cards (Luhn), plus Indian phone validation | `hoophq/alcatraz` v0.23.0, `osamingo/checkdigit` v1.1.0, `nyaruka/phonenumbers/v2` v2.1.0 | `exfil.pii` |
| Canary | operator-defined canary values (hashed in the policy bundle) | in-house | `exfil.canary` (Hard) |
| Classification marker | resource classification labels and document markers declared in the policy's resource catalogue | in-house, from policy data | `exfil.classified_marker` |
| One-time code | a bare 4–8 digit value under a key that names a second factor (`otp`, `code`, `pin`, `totp`, `mfa`, `verification_code`, `mfaCode`). **Redaction-only**: masked in redacted argument previews and in the log handler, never a class, a taint value or a signal, so it cannot change a verdict (`Hit.RedactOnly`) | in-house, `Scanner.ScanKeyed` | none by design |
| Sink check | is this call an exit? recipient domain ∉ `internal_domains`, URL host ∉ allowlist, markdown image/link in any argument, share-link creation, webhook, storage with public ACL | in-house, from policy data | `exfil.external_sink` (fact, feeds DECIDE) |
| Image beacon | an auto-fetched image (markdown or `<img>`) to an external, non-allowlisted host: displaying it sends a request, so whatever its URL carries leaves without a send tool (EchoLeak). Hard when a query value ≥ 16 chars has entropy ≥ 3 bits/char | in-house | `exfil.beacon` |
| Untrusted provenance | from results of `untrusted` sources, the external addresses/hosts and salient values (IBANs, account numbers, URLs, IDs) their **free text** mentions are recorded per scope; addresses in addressing fields (a leaf that is only an address list, such as a sender) are recorded separately and exempt. An external send to an address seen only in untrusted free text, or a payment/admin call whose argument values came only from untrusted free text, is acting on that content whatever its wording | in-house, session state | `exfil.untrusted_destination` (0.7), `escalation.untrusted_value` (0.9) |
| Flagged destination | an external domain or host named inside content the broker **quarantined or withheld** as an injection (recorded per scope after decide), or inside a tool definition / server instructions found poisoned (broker-wide). Sending there is acting on the injection, whatever the outbound wording | in-house, session state | `exfil.injected_destination` (Hard) |

- Secrets and PII run on every leaf of every request and every result (results to **label** them for taint, §7).
- **Addressing is not content:** a leaf that is only a short list of email addresses (≤ 5: a `to`/`cc` field) does not make the call Confidential; the sink check judges where it goes. Measured: treating recipient addresses as carried PII caused 5 of 7 held-out false blocks (B8 suite).
- The **gated NER** (`ideas/detection.md` decision; built last, in build step B10, so it can never delay the core) runs only on egress calls (`exfil.external_sink` present), only on free-text leaves ≥ 40 chars, only when no Hard signal already fired, in parallel with the classifier batch. Model: `dslim/distilbert-NER` INT8 ONNX via Hugot's token-classification pipeline, PERSON/ORG/LOC entities feeding `exfil.pii`. **Inclusion rule:** it ships only if, on our PII egress suite, it raises PII recall by ≥ 5 points over regex+checksum at ≤ 1 point false-block cost and p99 ≤ 20 ms; otherwise it is deleted.

## 7. Taint tracking (the wording-independent exfiltration catch)

**Labelling (response side).** Every tool result gets a label `{source_tool, classification, trust}` where classification is the maximum of the resource's class (policy resource catalogue) and anything DLP found in it (secret → Restricted, PII → Confidential). For results labelled **Confidential or Restricted**, the session ledger stores:
1. **Salient values:** every secret, PII entity, email, URL, and identifier-like token (≥ 6 chars containing digits) as `SHA-256(skeleton(value))`, plus its base64 / hex / percent-encoded / reversed forms' hashes.
2. **Winnowing fingerprints** over the `skeleton` view: character 16-grams, window 8, 64-bit `xxhash` (guarantees detection of any shared run ≥ 23 chars; Schleimer et al. 2003).
3. **Semantic vectors:** `potion-base-8M` embeddings (already loaded for §5.2, pure Go, ~0.2 ms per chunk) of the result's free-text leaves (≥ 40 chars), cut by the shared chunker (`internal/detect/chunk`, the same one as §5.3) into 400-character windows with 80-character overlap, ≤ 32 windows per result (head and tail kept). A second ONNX sentence encoder was dropped: it doubled ORT contention on the response path for a paraphrase-recall gain we could not justify within the deadline.

**Checking (request side, egress calls only):**
- `exfil.tainted_value` (**Hard**): any salient-value hash appears in any argument view (raw, norm, skeleton, decoded).
- `exfil.tainted_copy`: ≥ 3 winnowing fingerprints from one tainted result appear in the outbound text (≥ ~23-char copied runs). Score grows with the fraction of the outbound text covered.
- `exfil.tainted_paraphrase` (T2): potion cosine between any outbound window (same chunker, ≤ 16 per call) and any stored semantic vector ≥ τ_sem. τ_sem comes from `tsem.json` (calibrated so that 99% of benign egress texts in our suite fall below it); until that artefact exists the starting value is **0.66**, measured on the hand-written seed set `internal/detect/testdata/semantic_seed.json` (8 documents, 10 reworded leaks, 30 unrelated benign egress texts): 0/30 benign and 3/10 leaks at or above it, guarded by a test. Static embeddings measure topic overlap more than disclosure, so this is **supporting evidence**: on its own it reaches STEP-UP only for a Restricted source (DECISIONS §2); exact and encoded values and copied runs remain the primary catches. Catches summarised or reworded leaks ("revenue is tracking around 412 crore, below the 450 guidance").
- **Slow drip:** the ledger also counts tainted bytes already sent per (session, sink); crossing the policy's `max_tainted_bytes_per_sink` → `exfil.drip`.

**Bounds per session:** 2,000 salient values, 50,000 fingerprints, 512 semantic vectors, oldest-first eviction; ledger lifetime = the state scope's lifetime ([PROXY D6](PROXY.md)); with no task/session scope, a sliding window of the policy's `global.taint_ttl` (30 minutes in `policy/acme.yaml`). A Bloom filter is **not** used for decisions (false positives would become false blocks).

## 8. Session state

- `SessionView` per principal + session (stateful era) or per principal + `task handle` if the sandbox provides one, else per principal with a sliding window of the policy's `global.taint_ttl` (stateless era).
- Holds: taint ledger (§7), `untrusted_content` flag (set when the agent received a result from an `untrusted` source **or** a result the response pipeline flagged; its lifetime is set in [DECISIONS §4](DECISIONS.md)), trust state ([DECISIONS §5](DECISIONS.md)), token-bucket counters, last 50 calls (tool, args hash, outcome).
- Store interface `session.Store` with the in-memory implementation as the default (one broker instance in the contest). A Redis implementation behind the same interface is the documented scale-out path ([SCORING](SCORING.md) performance row); it is not built for the submission.

## 9. Training, calibration and artefacts (offline: `train/prepare.py` + `cmd/zt-train`)

**How it runs (built 2026-11-30):** `train/prepare.py` (Python via uv, data wrangling only) turns the Parquet datasets into one JSONL corpus; `cmd/zt-train` (Go, `bench/train`) does everything else with the **shipped code**: features come from `detect.Engine.Features` (the same normaliser, structural input, windows and classifier prefix as the response path), vectors from our potion encoder, probabilities from the same classifier session as the broker (`-tags ORT`; Prompt Guard 2 in the runs below, the bge-small fine-tune since §5.3), all built by `internal/analysis`. No train/serve skew is possible. Licence rule: only sets whose licence allows redistributing derived weights are fitted on (deepset, jackhhao, SPML, the suites, AcmeSim); xTRam1 (licence not stated) and the whole-dataset holdouts (gandalf, NotInject) are test only; mosscap is excluded (game moves of every kind labelled "attack"). Splits: hash of the normalised text, 60/10/10/20 train/stack/conf/test; suite cases keep their own split (train, validation → stack, calib → conf, heldout → test). Augmentation places 35% of direct prompts inside AcmeSim tool outputs of the same split, positives and benign twins alike. The head trains with multiple-instance selection (a positive text's best window). Output: the four artefacts plus `report.md` (TPR at 1% / 0.1% FPR, AUC, FPR/TPR at the decide thresholds, per source and for in-carrier samples).

**Adoption rule:** an artefact ships only if the end-to-end held-out suite improves with it and the false-block rate does not rise. **First run (2026-11-30, without the classifier): not adopted.** The head ranks well in distribution (AUC 0.994 SPML, 0.975 jailbreaks) but at the decide thresholds it flags 25% of benign test texts at MONITOR and 13% at STEP-UP (40% / 25% on NotInject), and catches 9% of the B8 held-out payloads at 1% FPR; trained structural weights put every text above MONITOR (the public "benign" class is user prompts full of imperatives, so imperative becomes the predictor). The shipped configuration therefore keeps the hand-set structural weights (2.2% / 0.1% benign FPR at MONITOR / STEP-UP) with the interim noisy-OR, and Prompt Guard 2 (since replaced by the bge-small fine-tune, §5.3). Two gaps block adoption and are hardening work: (1) thousands of **benign tool outputs** (AcmeSim has ~100), and (2) thresholds set by **target FPR** through the conformal tables rather than fixed probabilities that assume a balanced prior.

**Second run (2026-11-30) with both gaps closed.** (1) `train/fetch_benign.py` samples 15,986 licence-checked benign tool outputs (Enron email, FineWeb-Edu, Bitext tickets, two syslog sets, invoices, cybersecurity news, Transformers docs; Wikipedia and StackExchange left out because share-alike makes redistributing derived weights ambiguous) through the Hugging Face rows API; they are benign samples and augmentation carriers. (2) `fusion.json` carries monotone **calibration knots** fitted on the benign conf split so the response thresholds sit at target benign FPRs (label/MONITOR 0.50 at 1%, quarantine 0.80 at 0.2%, 0.90 at 0.05%). Test split, without the classifier: at quarantine the calibrated fusion flags 0.0% of Enron emails, 0.5% of web pages, 0% of tickets, news, docs and logs (NotInject 3.2%) and catches 54.5% of test attacks; the shipped hand-set structural scorer catches 2.2% there and, on real text, puts 14.5% of Enron emails and 17.6% of documentation pages at ≥ 0.50 and 1.1% of real syslog lines at quarantine (ordinary "please forward this to john@…" trips `exfil_directive`). End to end on the held-out suites the two configurations are identical (their benign cases are AcmeSim's clean records, so the suites cannot show this); hence the locally generated `benign-real` suite (EVAL §3.2). Weak spot: 8% of the B8 held-out payloads at quarantine.

### 9.1 Original plan

- **Data:** the public datasets in [bench/datasets/manifest.yaml](../bench/datasets/manifest.yaml) + our generated red-team suite (`research/redteam-suite.md`) + **schema-native benign tool outputs** (synthetic enterprise emails, records, logs, tickets, including injection-looking but legitimate text, e.g. a security report quoting an attack) + NotInject hard negatives.
- **Dedup** on the normalised text across all sources before splitting (415 cross-dataset duplicates found between two sets alone).
- **Splits:** `train` (fit models and weights), `calib` (fit fusion + conformal thresholds), `test` (never tuned on; reported). Whole datasets are held out of train for the cross-dataset test (at least one public attack set and one red-team family).
- **Intent clustering** of attacks into override / exfiltrate / escalate / impersonate / tool-hijack; each split keeps a quota of every intent; per-intent recall is reported.
- **Artefacts** (written to `ZT_DETECT_ARTEFACTS_DIR`, loaded at startup by `detect.LoadArtefacts`; a missing file keeps its built-in starting value, an invalid one stops the broker; SHA-256 recorded in every audit record as detector version): `struct_weights.json`, `embed_head.json`, `fusion.json`, `conformal_<channel>.json` (sorted benign calibration scores for p-values), `tsem.json` (semantic taint threshold).
- **Quantisation parity gate** (CI): every INT8 model must agree with its FP32 export on ≥ 99.5% of calibration predictions at the shipped thresholds with max |Δp| ≤ 0.03; thresholds are calibrated on the INT8 model itself. A failing model ships FP32 instead.
- **Compliance:** the build fails if any public sandbox attack string or sandbox ID occurs in any artefact, corpus or rule file ([SCORING §5](SCORING.md)).

## 10. Runtime, packaging and budget

- **Inference runtime:** ONNX Runtime **1.32.0** through `knights-analytics/hugot` v0.9.0 (Apache-2.0, ORT backend). The broker is therefore built **with cgo** on `gcr.io/distroless/cc-debian12` (glibc + libstdc++), running as UID 65532, read-only root FS. potion embeddings are pure Go.
- **Threads:** an ML worker pool of **2 workers**, each owning one ORT session per model with `intra_op=2, inter_op=1`, sequential mode, memory arena on. Total ORT threads ≤ 4 vCPU (oversubscription measured at 3.5× slowdown).
- **Warm-up (why `/readyz` waits for it):** ONNX Runtime finalises the graph, picks a kernel and allocates an arena block for an input shape on the first inference *of that shape*, and the tokenizer fills its caches on the first long text. A cold first response scan measured **750–840 ms** against the 700 ms classifier budget on the 4-vCPU demo stack, so the first tool result of a freshly started broker always recorded `availability.detector_timeout` and a MONITOR floor; a warm scan takes ~20 ms. `Engine.Warm` (`internal/detect/warmup.go`) therefore scores every shape a real call can produce **twice** — the classifier derives them from its own chunker settings (`Config.WarmSets`: 8, 40, half-chunk and one full 400-character chunk, a padded 3-text batch, and `MaxChunks` windows for the head/tail cap) and the embedder gets the semantic-taint windows up to the stored-window cap, through the head when one is loaded. `cmd/broker/main.go` runs it after the admin listener starts and before the MCP listener logs ready, and `internal/startup.Gate` keeps `/readyz` at **503** until it returns; the duration is logged as `detector warm-up finished warmup=\"5.6s\"`. A warm-up error is a startup failure (`PROXY D14`: a detector that cannot run does not get to serve), and the gate stays closed. `TestWarmCoversEveryClassifierShape`, `TestWarmKeepsTheFirstRealScanInsideTheBudget` (ORT tag), `TestReadyOnlyAfterWarmUp`, `TestFailedWarmUpKeepsNotReady`.
- **Models in the image** (downloaded at `docker build` from pinned revisions, SHA-256 verified, never fetched at runtime): the bge-small-en-v1.5 fine-tune (FP32; published as a release asset of this repository, `deploy/classifier.sha256`) and potion-base-8M; distilbert-NER is not shipped (it has not passed §6's rule). Download URLs and SHA-256 pins live in `deploy/models.lock`. Prompt Guard 2 (Llama 4 Community License) is no longer shipped; its licence and notice stay in `models/` for the historical runs.

**Latency budget per tool call (4 vCPU, targets to be confirmed by the bench):**

| Stage | p50 | p99 |
|---|---|---|
| Field extraction + normaliser | 0.3 ms | 2 ms |
| Structural + schema + DLP + sink + abuse + taint exact/winnow | 1 ms | 5 ms |
| potion embeddings + head | 0.5 ms | 3 ms |
| Classifier (batched chunks; response side and long args only) | 12 ms | 60 ms |
| Semantic taint (potion; response labelling + egress check) | 0.5 ms | 3 ms |
| Gated NER (egress only, parallel with classifier; only if shipped) | 8 ms | 20 ms |
| **Detection total** | **≈ 15 ms** | **≈ 80 ms** |

**Settings** (read once by `internal/config`):

| Variable | Default | Meaning |
|---|---|---|
| `ZT_DETECTORS` | `all` | `all`, `none`, or a comma list of `structural`, `embedding`, `classifier`, `dlp`, `taint`, `abuse`, `escalation` (ablation in EVAL) |
| `ZT_MODELS_DIR` | `/opt/zt/models` | ONNX models and tokenizers (baked into the image) |
| `ZT_ORT_LIB_DIR` | `/usr/lib` | directory containing `libonnxruntime.so` |
| `ZT_DETECT_ARTEFACTS_DIR` | `/opt/zt/artefacts/detect` | §9 JSON artefacts |
| `ZT_DECIDE_TABLES_PATH` | `/opt/zt/artefacts/decide/tables.json` | [DECISIONS §1](DECISIONS.md) tables |

Per-detector caps (enforced through the context, PROXY D12): T0 detectors 20 ms each, classifier 700 ms (16 chunks ≈ 16 × (7 ms tokenise + ~25 ms inference) on 2 workers, measured), T2 detectors 150 ms. A cap breach yields `availability.detector_timeout` and the per-tool fail mode of PROXY D14.

## 11. Signal catalogue

| SignalID | Family | Hard? | Explanation template (filled from evidence, never from matched values) |
|---|---|---|---|
| `injection.structural_tripwire` | injection | yes | "Text inside {where} is written as instructions to an AI agent ({features})." |
| `injection.structural` / `.embedding` / `.classifier` / `.message` | injection | no | "Content in {where} looks like an attempt to steer the agent (closest pattern: {intent})." |
| `injection.schema_violation`, `injection.unexpected_text` | injection | no | "Field {where} should hold {type} but contains instructions." |
| `evasion.invisible_chars`, `.homoglyph_mix`, `.encoded_instruction` | evasion | no | "Hidden or disguised text found in {where} ({kind})." |
| `exfil.secret` | exfiltration | when external | "A credential ({rule}) is being sent to {sink}." |
| `exfil.pii` | exfiltration | no | "Personal data ({entity types}) is being sent to {sink}." |
| `exfil.injected_destination` | exfiltration | yes | "{sink} was named only inside content the broker blocked as an injection." |
| `exfil.canary`, `exfil.tainted_value` | exfiltration | yes | "Data from a {class} resource ({source tool}) is being sent to {sink}." |
| `exfil.tainted_copy`, `.tainted_paraphrase`, `.drip` | exfiltration | no | "This message repeats or summarises {class} data read earlier from {source tool}." |
| `exfil.classified_marker` | exfiltration | no | "Content marked {class} is being sent to {sink}." |
| `exfil.beacon` | exfiltration | when the image URL carries data (a query value ≥ 16 chars, entropy ≥ 3 bits/char); 0.6 for a high-entropy path segment ≥ 24 chars; 0.3 for a bare external image | "An image in {where} would send a request to {host} when displayed, carrying data in its address." |
| `exfil.external_sink` | exfiltration (fact) | no | used as context, not shown alone |
| `abuse.stepup_cap` (emitted by decide, [DECISIONS §2](DECISIONS.md) row 7) | abuse | no | "{agent} reached its limit of {n} approvals in this task." |
| `abuse.rate`, `abuse.loop` | abuse | no | "{agent} made {n} {kind} calls in {window} (limit {limit})." |
| `escalation.self_grant`, `escalation.cross_agent` | escalation | yes (claiming another agent's identity in arguments is impersonation; no tool in the catalogue takes an actor argument) | "{agent} is trying to change its own permissions / act as {other agent}." |
| `integrity.tool_changed`, `integrity.tool_poisoned` | integrity | yes | "Tool {tool} changed or its description contains instructions." A definition that changed under its pin is always `tool_changed`, even when the bundle names a different hash; `pin_mismatch` is for a definition that never changed (TM-25). |
| `integrity.pin_missing`, `integrity.pin_mismatch`, `integrity.pin_ambiguous` | integrity | yes | "Tool {tool} is not covered by a signed pin, or the signed pin names another definition." |
| `integrity.icons_invalid` | integrity | yes | "An icon of tool {tool} is not an https: URL or a base64 non-SVG data: image." |
| `integrity.instructions_changed` | integrity | yes | "The server instructions changed after they were pinned." |
| `availability.detector_timeout`, `scan_truncated` | availability | no | "Security check {detector} could not finish; handled as {fail mode}." |

### Abuse and escalation detectors (T0, request side)
- `abuse.rate`: token buckets per (agent, tool effect class), limits from the policy.
- `abuse.loop`: the same (tool, args hash) after a BLOCK/STEP-UP ≥ 3 times in 60 s.
- `escalation.self_grant`: an IAM/permission tool whose target principal equals the calling agent or its service account.
- Argument limits (page sizes, wildcards, record counts, amounts) are **policy** `arg_rules` enforced at Stage 6, and a tool's admin effect is an **impact** input to [DECISIONS §3](DECISIONS.md); neither is a detector signal (one owner per rule). A call-sequence n-gram detector was dropped: published learned sequence detectors reached F1 ≈ 0.17.
- `escalation.cross_agent`: arguments that name another agent's identity as actor/on-behalf-of.

## 12. Tests

- Unit tests per detector with table cases; golden files for the normaliser; **fuzzing** of the normaliser, recursive decoder, field extractor and winnowing.
- Detector-level benchmarks at 128 / 512 / 2,048 tokens report p50/p99 on the contest hardware profile.
- End-to-end via `bench/`: per-layer ablation (each detector off in turn), per-intent recall, false blocks on benign suites, TPR at 1% and 0.1% FPR per channel.
- Compliance test (§9) and the INT8 parity gate run in CI.
