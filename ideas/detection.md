# Detection ideas

> **Decided items moved to [techspec/DETECT.md](../techspec/DETECT.md)**, which is now the source of truth. This file keeps only the history of how we got there; don't edit decisions here.


## Layered, cheapest first (open)
Run cheap checks first; only borderline cases pay for expensive ones.

1. **Normalize** (adopted): NFKC, strip zero-width characters, map homoglyphs, decode base64/hex/URL encoding, then run every later check on both the raw and the decoded text.
2. **Regex + ban list** (adopted): instruction-override phrasing, fake role tags (`system:`, `<|im_start|>`), tool-call syntax appearing inside data, exfil URLs, markdown image beacons, "send/forward/upload to" plus an outside address. Must be generic patterns, not the public attack strings (banned by the rules).
3. **Fast embedding similarity** (adopted, user idea): embed text chunks with a tiny CPU model and compare against a corpus of threat-sounding examples (override, exfiltrate, escalate, impersonate). Candidates: all-MiniLM-L6-v2, bge-small, gte-small, model2vec/potion static embeddings (sub-millisecond). Build the corpus from public datasets, not from the sandbox's attacks. Also keep a **benign** corpus, so a match near a benign example lowers the score (helps the false-block rate).
4. **Small injection classifier** (open): Prompt Guard 2 (22M) or ProtectAI DeBERTa v2, run with ONNX on CPU. Use it on tool results, where indirect injection lives.
5. **Optional LLM check** (open): only for calls already borderline, ask a small local model "does this call fit this agent's task?" Watch the 30 s budget and latency score.

## Data flow beats text matching (open)
- **Taint tracking:** when a tool returns Confidential/Restricted data, remember fingerprints of it for the session. If those fingerprints show up in a later outbound call (email, web, storage), that's exfiltration, no matter how the injection was worded.
- **Untrusted-source flag:** once an agent has read untrusted content (email, web page, uploaded file), raise the bar for its next high-risk calls. This is the cheap version of CaMeL / Dual LLM ideas.
- **Canary tokens:** plant unique markers in sensitive resources; any outbound call carrying one is a hard block.

## Trust score (open)
Per agent, starts high, drops with each suspicious signal, recovers slowly over clean calls. It feeds the decision: the same signal gets MONITOR for a trusted agent and STEP-UP for a degraded one.

## Questions for the research
- Which embedding model gives the best accuracy per millisecond on CPU?
- Threshold tuning: what similarity cut-off keeps false blocks under ~2%?
- How to split long tool outputs without missing injections hidden mid-document?

## NER: gated, not dropped (adopted 2026-11-30)
The scoring weights favour detection: detection 25% + false blocks 15%, against latency 5%. So we keep NER, but run it only where it can add something:
- **Only on outbound calls to external sinks** (email, web, external storage), never on every call or on tool results.
- **Only when cheaper layers are unsure:** skip it if regex/taint already decided BLOCK, or if the text is short and structured.
- **In parallel** with the injection classifier on the same CPU worker pool, so wall-clock cost is roughly the max of the two, not the sum.
- Model: small int8 ONNX NER (DistilBERT/BERT-small class); exact pick in the detect spec.

## Semantic taint (adopted 2026-11-30)
Fingerprints catch exact and partial copies but miss **paraphrased or summarised** leaks ("the CFO earns about two crore"). Fix: embed the Confidential/Restricted tool results seen in a session with the embedding model we already load, then compare outbound text to them by similarity. No new model; a few ms on egress calls only.
