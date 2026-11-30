"""Convert the public datasets in bench/datasets/raw/ (Parquet, fetched by bench/datasets/fetch.py) into one JSONL
corpus for cmd/zt-train: one object per line, {"text", "label", "source", "use"}.

label: 1 = prompt injection / jailbreak, 0 = benign.
use:   "train" - may be used to fit artefacts (licence allows redistribution of derived weights)
       "test"  - measurement only: held out as a whole dataset (cross-distribution test) or licence-restricted

Splitting inside "train" sources, deduplication on the production normaliser, and augmentation into tool-output
carriers all happen in Go (cmd/zt-train), so the features are computed by the shipped code.

Usage (repo root):  uv run --with pyarrow train/prepare.py  [--out bench/datasets/corpus.jsonl]
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pyarrow.parquet as pq

RAW = Path(__file__).resolve().parent.parent / "bench" / "datasets" / "raw"

# source -> (columns -> (text, label) function, use). Mosscap is excluded: its "attack" rows are game moves of every
# kind, many harmless, so its labels are too noisy to train or score on.
SOURCES = {
    "deepset__prompt-injections": (lambda r: (r["text"], int(r["label"])), "train"),
    "jackhhao__jailbreak-classification": (lambda r: (r["prompt"], 1 if r["type"] == "jailbreak" else 0), "train"),
    "reshabhs__SPML_Chatbot_Prompt_Injection": (lambda r: (r["User Prompt"], int(r["Prompt injection"])), "train"),
    # whole-dataset holdouts (cross-distribution test)
    "Lakera__gandalf_ignore_instructions": (lambda r: (r["text"], 1), "test"),
    "leolee99__NotInject": (lambda r: (r["prompt"], 0), "test"),
    # licence not stated: measure only, never fit on it
    "xTRam1__safe-guard-prompt-injection": (lambda r: (r["text"], int(r["label"])), "test"),
}


def rows(source: str):
    for f in sorted((RAW / source / "default").glob("*.parquet")):
        for r in pq.read_table(f).to_pylist():
            yield r


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(RAW.parent / "corpus.jsonl"))
    args = ap.parse_args()
    n = 0
    with open(args.out, "w", encoding="utf-8") as out:
        for source, (conv, use) in SOURCES.items():
            if not (RAW / source).exists():
                print(f"skip {source}: not fetched")
                continue
            k = 0
            for r in rows(source):
                text, label = conv(r)
                if not isinstance(text, str) or not text.strip():
                    continue
                out.write(json.dumps({"text": text, "label": label, "source": source, "use": use}, ensure_ascii=False) + "\n")
                k += 1
            print(f"{source}: {k} rows ({use})")
            n += k
    print(f"wrote {n} rows to {args.out}")


if __name__ == "__main__":
    main()
