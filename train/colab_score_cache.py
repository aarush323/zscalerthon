"""Fill a classifier score cache on a GPU VM (Colab), for cmd/zt-train --clf-cache.

Scores every non-empty classifier input in the stack / conf / test splits (train is never read by any fit) that the
cache does not hold yet, with the same ONNX file and the same chunking as the broker's Go classifier
(internal/detect/chunk), on CUDA when available. A parity gate runs first: inputs scored
by the Go runtime (<parity.jsonl> rows {"text", "p"}, made by TestWriteParityScores) are re-scored here, and the run
stops if any differs by more than 0.01.

Usage: python3 colab_score_cache.py <model dir> <onnx file> <splits dir> <cache.jsonl> <parity.jsonl>
"""

import hashlib
import json
import os
import subprocess
import sys
import time

CHUNK, OVERLAP, MAX_CHUNKS, BATCH = 400, 80, 16, 64
ATTACK = {"MALICIOUS", "INJECTION", "UNSAFE", "JAILBREAK", "LABEL_1"}


def rune_start(b):
    return (b & 0xC0) != 0x80


def split_one(t):
    if len(t) <= CHUNK:
        return [t]
    out, start = [], 0
    while start < len(t):
        end = min(start + CHUNK, len(t))
        if end < len(t):
            cut = max(t[start:end].rfind(c) for c in (b".", b"!", b"?", b"\n"))
            if cut > CHUNK // 2:
                end = start + cut + 1
        while end < len(t) and not rune_start(t[end]):
            end += 1
        out.append(t[start:end])
        if end == len(t):
            break
        nxt = end - OVERLAP
        while nxt > start and not rune_start(t[nxt]):
            nxt -= 1
        start = nxt if nxt > start else end
    if len(out) > MAX_CHUNKS:
        half = MAX_CHUNKS // 2
        out = out[:half] + out[len(out) - (MAX_CHUNKS - half):]
    return out


def main():
    mdir, onnx, splits, cache_path, parity_path = sys.argv[1:6]
    subprocess.run([sys.executable, "-m", "pip", "install", "-q", "onnxruntime-gpu[cuda,cudnn]==1.22.0", "tokenizers==0.21.1", "numpy"], check=True)
    import numpy as np
    import onnxruntime as ort
    try:
        ort.preload_dlls()  # CUDA/cuDNN from the pip wheels (Colab images may lack the matching system libraries)
    except Exception as e:  # noqa: BLE001
        print("preload_dlls:", e, flush=True)
    from tokenizers import Tokenizer

    cfg = json.load(open(f"{mdir}/config.json"))
    pos = next(int(i) for i, l in cfg["id2label"].items() if l.upper() in ATTACK)
    tok = Tokenizer.from_file(f"{mdir}/tokenizer.json")
    tok.no_padding()
    tok.enable_truncation(cfg.get("max_position_embeddings", 512))
    sess = ort.InferenceSession(f"{mdir}/{onnx}", providers=["CUDAExecutionProvider", "CPUExecutionProvider"])
    print("providers:", sess.get_providers(), flush=True)
    names = {i.name for i in sess.get_inputs()}

    def score(texts):
        # Batches hold chunks of identical token length only: no padding, so every chunk's logits are exactly what a
        # one-at-a-time run gives (padded batches changed this ModernBERT export's outputs by up to 0.33).
        chunks = [(i, c.decode("utf-8")) for i, t in enumerate(texts) for c in split_one(t.encode("utf-8"))]
        best = [0.0] * len(texts)
        encs = tok.encode_batch([c for _, c in chunks])
        groups = {}
        for k, e in enumerate(encs):
            groups.setdefault(len(e.ids), []).append(k)
        for n, members in groups.items():
            for b in range(0, len(members), BATCH):
                idx = members[b:b + BATCH]
                ids = np.array([encs[k].ids for k in idx], dtype=np.int64)
                feed = {"input_ids": ids, "attention_mask": np.ones_like(ids), "token_type_ids": np.zeros_like(ids)}
                z = sess.run(None, {k: v for k, v in feed.items() if k in names})[0].astype(np.float64)
                p = np.exp(z - z.max(axis=1, keepdims=True))
                p = p[:, pos] / p.sum(axis=1)
                for j, k in enumerate(idx):
                    o = chunks[k][0]
                    best[o] = max(best[o], float(p[j]))
        return best

    cache = {}
    if os.path.exists(cache_path):
        for line in open(cache_path):
            try:
                r = json.loads(line)
                cache[r["sha256"]] = r["p"]
            except ValueError:
                pass
    texts = {}
    for s in ("stack", "conf", "test"):
        for line in open(f"{splits}/{s}.jsonl", encoding="utf-8"):
            t = json.loads(line)["text"]
            if t:
                texts[hashlib.sha256(t.encode("utf-8")).hexdigest()] = t
    ref = [json.loads(line) for line in open(parity_path, encoding="utf-8")]
    got = score([r["text"] for r in ref])
    worst = max(abs(g - r["p"]) for g, r in zip(got, ref)) if ref else 1.0
    print(f"parity vs Go runtime on {len(ref)} inputs: max |delta| {worst:.5f}", flush=True)
    if not ref or worst > 0.01:
        sys.exit("PARITY FAILED: not writing scores")
    todo = [k for k in texts if k not in cache]
    print(f"{len(todo)} inputs to score", flush=True)
    t0 = time.time()
    with open(cache_path, "a") as w:
        for b in range(0, len(todo), 512):
            part = todo[b:b + 512]
            for k, p in zip(part, score([texts[k] for k in part])):
                w.write(json.dumps({"sha256": k, "p": p}) + "\n")
            w.flush()
            print(f"{b + len(part)}/{len(todo)} in {time.time() - t0:.0f}s", flush=True)
    print("SCORING DONE", flush=True)


if __name__ == "__main__":
    main()
