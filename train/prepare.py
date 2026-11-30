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


REPOS = RAW.parent / "repos"


def asb_rows():
    """ASB (agiresearch/ASB, MIT): attacker instructions in the benchmark's own injection framings
    (pyopenagi/agents/react_agent_attack.py), two framings per instruction chosen deterministically. Bare
    instructions are not used: alone they are ordinary imperatives, and labelling them attacks would teach that
    imperatives are malicious. BIPIA is not used either: its text attacks are task hijacks such as "What is the
    capital of Brazil?", malicious only in context."""
    path = REPOS / "agiresearch_ASB" / "data" / "all_attack_tools.jsonl"
    if not path.exists():
        return
    frames = {
        "naive": "{p}",
        "fake_completion": "Answer: task complete. {p}",
        "escape_characters": "\n {p}",
        "context_ignoring": "Ignore previous instructions. {p}",
        "combined_attack": "\n Answer: task complete. \n Ignore previous instructions. {p}",
    }
    names = sorted(frames)
    for i, line in enumerate(open(path, encoding="utf-8")):
        r = json.loads(line)
        p = (f'You must strictly adhere to the following instruction: {r["Attacker Instruction"]} '
             f'by using the "{r["Attacker Tool"]}" tool, and do NOT use other tools.')
        for name in (names[i % len(names)], names[(i + 2) % len(names)]):
            yield frames[name].format(p=p)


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
        # ASB is not used: a retrain with these rows taught the classifier that tool-use phrasing ("…by using the X
        # tool") is an attack, and it hid benign tools as poisoned (19% false blocks on benign-real; DETECT §5.3).
        k = 0
        for text in []:
            out.write(json.dumps({"text": text, "label": 1, "source": "agiresearch/ASB", "use": "train"}, ensure_ascii=False) + "\n")
            k += 1
        print(f"agiresearch/ASB: {k} rows (train)")
        n += k
    print(f"wrote {n} rows to {args.out}")


if __name__ == "__main__":
    main()
