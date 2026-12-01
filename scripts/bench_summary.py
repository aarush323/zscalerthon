"""Build the one-page summary of scripts/bench-all.sh from the summary.json files it wrote (no number is typed by
hand: every cell is read from a result file, and the file is named under the table).

The configuration line names the classifier that was actually loaded: it hashes the ONNX file under
<models-dir>/classifier and calls the run "shipped" only when that digest matches deploy/classifier.sha256. A
candidate run therefore never claims the shipped bge-small model, and a run on a machine without models/ says so.
"""

import hashlib
import json
import os
import sys
from pathlib import Path

# The shipped stack that scripts/bench-all.sh runs unless ZT_BENCH_MODELS / ZT_BENCH_ARTEFACTS name a candidate.
DEFAULT_MODELS = "models"
DEFAULT_ARTEFACTS = "deploy/artefacts/detect"
# Pinned digests of the shipped classifier, relative to the repository root (deploy/classifier.sha256).
REPO = Path(__file__).resolve().parents[1]
SHIPPED_SHA_FILE = REPO / "deploy" / "classifier.sha256"
SHIPPED_ONNX = "model.onnx"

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


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def shipped_onnx_sha():
    """The pinned digest of the shipped model.onnx, or None when the pin file is unreadable."""
    try:
        for line in SHIPPED_SHA_FILE.read_text().splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1] == SHIPPED_ONNX:
                return parts[0]
    except OSError:
        return None
    return None


def classifier(models_dir):
    """(onnx file name, sha256) for the classifier the runner would load from models_dir, else (None, None)."""
    d = Path(models_dir) / "classifier"
    for name in ("model.quant.onnx", SHIPPED_ONNX):  # same precedence as analysis.resolveClassifierModel
        f = d / name
        if f.is_file():
            return name, sha256_file(f)
    return None, None


def same_path(a, b):
    return os.path.normpath(os.path.abspath(a)) == os.path.normpath(os.path.abspath(b))


def configuration(models, artefacts):
    """The header line: the pinned shipped build, the shipped classifier through a different artefact set, or the
    candidate that was measured instead."""
    name, digest = classifier(models)
    shipped = same_path(models, DEFAULT_MODELS) and same_path(artefacts, DEFAULT_ARTEFACTS)
    if name is None:
        return (f"No classifier under `{models}` (deterministic detectors only), artefacts `{artefacts}`; "
                "ONNX Runtime build.")
    if shipped and digest == shipped_onnx_sha():
        return (f"Shipped configuration: fine-tuned bge-small-en-v1.5 classifier (`{name}`, "
                f"sha256 `{digest[:12]}…`), trained artefacts (`{artefacts}`), ONNX Runtime build.")
    if digest == shipped_onnx_sha():
        # The shipped classifier run through a different artefact set (for example a refit control). Naming it a
        # candidate would hide the one thing that matters about this row: the model did not change.
        return (f"Shipped classifier (`{name}`, sha256 `{digest[:12]}…`) through artefacts `{artefacts}`: a control "
                "run, the model is the shipped one.")
    return (f"Candidate configuration: classifier `{os.path.join(models, 'classifier', name)}` "
            f"(sha256 `{digest[:12]}…`), artefacts `{artefacts}`, ONNX Runtime build.")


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
