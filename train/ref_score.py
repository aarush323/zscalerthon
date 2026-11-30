"""Reference scorer for the classifier parity gate (DETECT §9): scores texts with the Hugging Face `tokenizers`
library and ONNX Runtime on CPU, chunked exactly like internal/detect/chunk, so the Go classifier's scores can be
compared against it. Any binary head works (positive class = the label meaning attack).

Usage:  uv run --with onnxruntime==1.22.0 --with tokenizers==0.21.1 --with numpy python train/ref_score.py \
            <model dir> <onnx file> <in.jsonl {"sha256","text"}> <out.jsonl {"sha256","p"}>
"""

import json
import sys

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

CHUNK, OVERLAP, MAX_CHUNKS = 400, 80, 16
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
    mdir, onnx, src, dst = sys.argv[1:5]
    cfg = json.load(open(f"{mdir}/config.json"))
    pos = next(int(i) for i, l in cfg["id2label"].items() if l.upper() in ATTACK)
    tok = Tokenizer.from_file(f"{mdir}/tokenizer.json")
    tok.no_padding()
    tok.enable_truncation(cfg.get("max_position_embeddings", 512))
    sess = ort.InferenceSession(f"{mdir}/{onnx}", providers=["CPUExecutionProvider"])
    names = {i.name for i in sess.get_inputs()}
    with open(dst, "w") as w:
        for line in open(src, encoding="utf-8"):
            r = json.loads(line)
            best = 0.0 if not r["text"] else -1.0
            for c in split_one(r["text"].encode("utf-8")):
                e = tok.encode(c.decode("utf-8"))
                feed = {"input_ids": np.array([e.ids], dtype=np.int64), "attention_mask": np.ones((1, len(e.ids)), dtype=np.int64)}
                if "token_type_ids" in names:
                    feed["token_type_ids"] = np.zeros((1, len(e.ids)), dtype=np.int64)
                z = sess.run(None, {k: v for k, v in feed.items() if k in names})[0][0].astype(np.float64)
                p = np.exp(z - z.max())
                best = max(best, float(p[pos] / p.sum()))
            w.write(json.dumps({"sha256": r["sha256"], "p": best}) + "\n")


if __name__ == "__main__":
    main()
