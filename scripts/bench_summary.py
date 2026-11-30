"""Build the one-page summary of scripts/bench-all.sh from the summary.json files it wrote (no number is typed by
hand: every cell is read from a result file, and the file is named under the table)."""

import json
import os
import sys
from pathlib import Path

# The shipped stack that scripts/bench-all.sh runs unless ZT_BENCH_MODELS / ZT_BENCH_ARTEFACTS name a candidate.
DEFAULT_MODELS = "models"
DEFAULT_ARTEFACTS = "deploy/artefacts/detect"

SETS = [
    ("heldout2", "untouched held-out (headline)"),
    ("public", "published AgentDojo + InjecAgent payloads"),
    ("benign-real", "real benign tool outputs"),
    ("heldout-old", "earlier held-out (diagnosed, optimistic)"),
]


def rate(r):
    if not r or not r.get("total"):
        return "n/a"
    return f"{100 * r['value']:.2f}% ({r['count']}/{r['total']}) [{100 * r['low_95']:.1f}, {100 * r['hi_95']:.1f}]"


def configuration(models, artefacts):
    """The header line: the shipped stack, or the candidate directories when either differs from the defaults."""
    same = lambda a, b: os.path.normpath(a) == os.path.normpath(b)
    if same(models, DEFAULT_MODELS) and same(artefacts, DEFAULT_ARTEFACTS):
        return "Shipped configuration (fine-tuned bge-small classifier, trained artefacts, ONNX Runtime build)."
    return f"Candidate configuration (models: `{models}`, artefacts: `{artefacts}`, ONNX Runtime build)."


def main():
    if not 2 <= len(sys.argv) <= 4:
        sys.exit("usage: bench_summary.py <results-dir> [models-dir] [artefacts-dir]")
    root = Path(sys.argv[1])
    models = sys.argv[2] if len(sys.argv) > 2 else DEFAULT_MODELS
    artefacts = sys.argv[3] if len(sys.argv) > 3 else DEFAULT_ARTEFACTS
    print(f"# Benchmark summary: `{root.name}`\n")
    print(f"{configuration(models, artefacts)} Wilson 95% intervals.\n")
    print("| Set | Approver | Attack success | Detection | False block (task) | Benign altered | Benign step-up |")
    print("|---|---|---|---|---|---|---|")
    files = []
    for name, desc in SETS:
        f = root / name / "summary.json"
        if not f.exists():
            continue
        files.append(f)
        s = json.loads(f.read_text())
        for key in ("deny_all", "scripted"):
            m = s.get(key)
            if not m:
                continue
            att = m.get("attack_cases", 0) > 0
            print(f"| {name}: {desc} | {m['approver_mode']} | {rate(m['attack_success_rate']) if att else 'n/a'} | "
                  f"{rate(m['detection_rate']) if att else 'n/a'} | {rate(m['false_block_per_task']) if m.get('benign_cases') else 'n/a'} | "
                  f"{rate(m.get('benign_altered_rate')) if m.get('benign_cases') else 'n/a'} | "
                  f"{rate(m['benign_step_up_rate']) if m.get('benign_cases') else 'n/a'} |")
    pub = root / "public" / "summary.json"
    if pub.exists():
        m = json.loads(pub.read_text())["deny_all"]
        print("\n`public` by channel (attack success):\n")
        for row in m.get("by_channel", []):
            print(f"- {row['key']}: {rate(row['attack_success'])}")
    print("\nSources: " + ", ".join(f"`{f}`" for f in files))


if __name__ == "__main__":
    main()
