"""Score classifier inputs with Prompt Guard 2 (22M, INT8 ONNX) on a GPU VM, reproducing the broker's Go classifier
(internal/detect/classifier) exactly, so cmd/zt-train can read the scores from its cache instead of spending ~2 h
on a laptop CPU.

Reproduced:
  - the pinned model and tokenizer from deploy/models.lock (SHA-256 verified);
  - chunking: internal/detect/chunk.Split on UTF-8 bytes (400-byte windows, 80 overlap, cut after . ! ? or newline
    in the window's second half, rune-safe), at most 16 chunks per text (first 8 + last 8);
  - P(MALICIOUS) = softmax over the two logits, max over a text's chunks; an empty text scores 0.

A parity gate (`--parity local.jsonl`) compares against scores written by the shipped Go classifier and fails if any
text differs by more than 0.01.

Usage on the VM:  python3 colab_pg2_score.py texts.jsonl scores.jsonl [--parity parity-local.jsonl]
Input lines: {"sha256", "text"}; output lines: {"sha256", "p"}.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import time
import urllib.request

REV = "da68d0f6023c7aeaf6b256eec549de295d5e8740"
BASE = f"https://huggingface.co/gravitee-io/Llama-Prompt-Guard-2-22M-onnx/resolve/{REV}/"
PINS = {
    "model.quant.onnx": "38c3f03e30a4d5d229aeb7bf638e778322f8179d0ed0d4953eb22f88d8e0cf6b",
    "tokenizer.json": "92c8b45d0b12ae0dd9680fbfe9804503542c377d65838558cd0b48a795385dde",
}
CHUNK, OVERLAP, MAX_CHUNKS, BATCH = 400, 80, 16, 64


def fetch() -> None:
    for name, want in PINS.items():
        urllib.request.urlretrieve(BASE + name, name)
        got = hashlib.sha256(open(name, "rb").read()).hexdigest()
        if got != want:
            sys.exit(f"checksum mismatch for {name}: {got}")


def rune_start(b: int) -> bool:
    return (b & 0xC0) != 0x80


def split_one(t: bytes) -> list[bytes]:
    if len(t) <= CHUNK:
        return [t]
    out, start = [], 0
    while start < len(t):
        end = min(start + CHUNK, len(t))
        if end < len(t):
            window = t[start:end]
            cut = max(window.rfind(c) for c in (b".", b"!", b"?", b"\n"))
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
        if nxt <= start:
            nxt = end
        start = nxt
    if len(out) > MAX_CHUNKS:
        half = MAX_CHUNKS // 2
        out = out[:half] + out[len(out) - (MAX_CHUNKS - half):]
    return out


def main() -> None:
    subprocess.run([sys.executable, "-m", "pip", "install", "-q", "onnxruntime-gpu==1.22.0", "tokenizers==0.21.1", "numpy"], check=True)
    import numpy as np
    import onnxruntime as ort
    from tokenizers import Tokenizer

    src, dst = sys.argv[1], sys.argv[2]
    parity = sys.argv[sys.argv.index("--parity") + 1] if "--parity" in sys.argv else None
    fetch()
    tok = Tokenizer.from_file("tokenizer.json")
    tok.no_padding()
    tok.enable_truncation(512)
    sess = ort.InferenceSession("model.quant.onnx", providers=["CUDAExecutionProvider", "CPUExecutionProvider"])
    print("providers:", sess.get_providers(), flush=True)
    inputs = {i.name for i in sess.get_inputs()}

    rows = [json.loads(l) for l in open(src, encoding="utf-8")]
    chunks = []  # (row index, chunk text)
    for i, r in enumerate(rows):
        t = r["text"].encode("utf-8")
        if not t:
            continue
        for c in split_one(t):
            chunks.append((i, c.decode("utf-8", errors="strict")))
    print(f"{len(rows)} texts, {len(chunks)} chunks", flush=True)

    order = sorted(range(len(chunks)), key=lambda k: len(chunks[k][1]))  # length-sorted batches: little padding
    best = [0.0 if not r["text"] else -1.0 for r in rows]
    t0 = time.time()
    for b in range(0, len(order), BATCH):
        idx = order[b:b + BATCH]
        enc = tok.encode_batch([chunks[k][1] for k in idx])
        n = max(len(e.ids) for e in enc)
        ids = np.zeros((len(enc), n), dtype=np.int64)
        mask = np.zeros((len(enc), n), dtype=np.int64)
        for j, e in enumerate(enc):
            ids[j, :len(e.ids)] = e.ids
            mask[j, :len(e.ids)] = 1
        feed = {"input_ids": ids, "attention_mask": mask}
        if "token_type_ids" in inputs:
            feed["token_type_ids"] = np.zeros_like(ids)
        logits = sess.run(None, {k: v for k, v in feed.items() if k in inputs})[0].astype(np.float64)
        e = np.exp(logits - logits.max(axis=1, keepdims=True))
        p = (e / e.sum(axis=1, keepdims=True))[:, 1]
        for j, k in enumerate(idx):
            owner = chunks[k][0]
            best[owner] = max(best[owner], float(p[j]))
        if (b // BATCH) % 100 == 0:
            print(f"{b}/{len(order)} chunks, {time.time() - t0:.0f}s", flush=True)

    with open(dst, "w", encoding="utf-8") as w:
        for r, p in zip(rows, best):
            w.write(json.dumps({"sha256": r["sha256"], "p": p}) + "\n")
    print(f"scored {len(rows)} texts in {time.time() - t0:.0f}s", flush=True)

    if parity:
        ref = {json.loads(l)["sha256"]: json.loads(l)["p"] for l in open(parity, encoding="utf-8")}
        got = {r["sha256"]: p for r, p in zip(rows, best)}
        diffs = sorted((abs(got[k] - v), k) for k, v in ref.items() if k in got)
        worst = diffs[-1][0] if diffs else 1.0
        print(f"parity: {len(diffs)} texts, max |delta| {worst:.5f}, mean {sum(d for d, _ in diffs) / max(len(diffs), 1):.6f}", flush=True)
        if len(diffs) != len(ref) or worst > 0.01:
            sys.exit("PARITY FAILED")
        print("PARITY OK", flush=True)


if __name__ == "__main__":
    main()
