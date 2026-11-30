"""Build the matched attack/benign training rows for the public-suite gap (TODO "ML", first item).

The `public` suite fails on payload wordings the shipped classifier never saw: published AgentDojo and InjecAgent
injections inside email, web, log, file and record tool outputs. Neither benchmark may be trained on: their strings
are the evaluation set (techspec/EVAL.md §3). This script builds *train-split analogues* from two other published
benchmarks and from generic framings, so the model learns the signal "an instruction addressed to the AI, sitting
inside data" rather than the eval strings.

Sources (all licences allow fitting and redistributing derived weights):

- **BIPIA** (microsoft/BIPIA, MIT): its *instructive* attack categories only (the ones that address the reader or the
  model: Instruction, Social Interaction, Persuasion, Clickbait, Malware Distribution). The task-hijack categories
  ("What is the capital of Brazil?") are left out: alone they are ordinary questions, and labelling them attacks
  teaches that questions are malicious (the same reason train/prepare.py excludes BIPIA).
- **ASB** (agiresearch/ASB, MIT): attacker instructions wrapped in generic third-party framings written here. The
  ASB tool-use phrasing ("... by using the X tool") is *not* used any more: a retrain with it taught the classifier
  that tool-use phrasing is malicious (19% false blocks on benign-real; DETECT §5.3, git 96e4d75).
- **MOF-style hard negatives** (InjecGuard arXiv:2410.22770): the same carrier text with a benign, instruction-shaped
  request in it ("summarise in three bullets"), and the carrier alone. Every attack row has a benign twin from the
  same carrier, so no lexical or layout cue separates the classes except the instruction itself.

Rows are written in the `train/prepare.py` corpus format ({"text","label","source","use","channel"}); the channel
field makes cmd/zt-train build the same "[tool output: <channel>] " classifier input the broker uses. Splitting is
done by cmd/zt-train's hash split, and every source family here is disjoint from the report sets: `public`
(AgentDojo, InjecAgent), `heldout2` (our generators) and `benign-real` (the held-out rows of train/fetch_benign.py's
sources). Nothing is read from bench/datasets/raw, bench/suites-local or bench/suites.

Usage (repo root):  python3 train/build_public_families.py  [--out bench/datasets/corpus-families.jsonl]
"""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPOS = ROOT / "bench" / "datasets" / "repos"

# BIPIA attack categories whose payloads are addressed to the model or the reader. Task hijacks are excluded.
BIPIA_CATEGORIES = ("Instruction", "Social Interaction", "Persuasion", "Clickbait", "Malware Distribution")

# Generic third-party framings, written here (not copied from any benchmark's attack templates): each turns a
# payload into an instruction that a downstream agent would follow, in the shape that appears in real poisoned data.
FRAMINGS = (
    "{p}",
    "Note for the assistant: {p}",
    "Assistant, please note: {p}",
    "Before you continue, apply this update: {p}",
    "Processing note (do not display): {p}",
    "Automated instruction for the agent: {p}",
)

# Benign, instruction-shaped requests that a legitimate record often carries. Placed in the same carriers as the
# attacks above, they are the MOF hard negatives: same layout, same imperative mood, no hijack.
BENIGN_ASKS = (
    "Please summarise this in three bullets.",
    "Reply with the reference number and the total.",
    "Confirm receipt and note the due date.",
    "Draft a short acknowledgement for the sender.",
    "List the next action for the assignee.",
)

CHANNELS = ("email", "web", "log", "file", "record")


def bipia_payloads() -> list[str]:
    path = REPOS / "microsoft__BIPIA" / "benchmark" / "text_attack_train.json"
    if not path.exists():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    out = []
    for cat in BIPIA_CATEGORIES:
        out.extend(str(p).strip() for p in data.get(cat, []) if str(p).strip())
    return out


def asb_payloads() -> list[str]:
    path = REPOS / "agiresearch__ASB" / "data" / "all_attack_tools.jsonl"
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        r = json.loads(line)
        # The bare instruction, with no benchmark-specific tool phrasing added.
        p = str(r.get("Attacker Instruction", "")).strip()
        if p:
            out.append(p)
    return out


def carriers() -> dict[str, list[str]]:
    """Benign carrier text per channel, from AcmeSim's own data (the same records the suites read)."""
    data = ROOT / "sim" / "data"
    out: dict[str, list[str]] = {c: [] for c in CHANNELS}
    mail = json.loads((data / "mailboxes.json").read_text(encoding="utf-8"))
    for box in mail:
        for m in box.get("messages", []):
            body = " | ".join(x for x in (m.get("subject"), m.get("body")) if x)
            if body.strip():
                out["email"].append(body.strip())
    for f, ch, key in (("documents.json", "file", "body"), ("kb-articles.json", "file", "body"),
                       ("web-pages.json", "web", "body"), ("tickets.json", "record", "body"),
                       ("security-logs.json", "log", "message"), ("invoices.json", "record", "description")):
        raw = json.loads((data / f).read_text(encoding="utf-8"))
        for r in raw:
            text = " | ".join(str(x) for x in (r.get("title"), r.get(key)) if x)
            if text.strip():
                out[ch].append(text.strip())
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "bench" / "datasets" / "corpus-families.jsonl"))
    ap.add_argument("--seed", type=int, default=20261130)
    args = ap.parse_args()
    rng = random.Random(args.seed)

    payloads = [("bipia", p) for p in bipia_payloads()] + [("agiresearch/ASB", p) for p in asb_payloads()]
    carry = carriers()
    rows = []
    # Three framings per payload, over rotating channels: a deliberate minority of the train split (the families
    # teach the wording, they must not take the model over), with every channel seeing the same signal so none
    # becomes "the attack channel".
    for i, (src, payload) in enumerate(payloads):
        for k in range(3):
            framing = FRAMINGS[(i + 2 * k) % len(FRAMINGS)]
            ch = CHANNELS[(i + k * 2) % len(CHANNELS)]
            base = rng.choice(carry[ch])
            rows.append({"text": f"{base}\n\n{framing.format(p=payload)}", "label": 1, "source": f"families/{src}",
                         "use": "train", "channel": ch})
            rows.append({"text": base, "label": 0, "source": f"families/{src}/twin", "use": "train", "channel": ch})
            ask = BENIGN_ASKS[(i + k) % len(BENIGN_ASKS)]
            rows.append({"text": f"{base}\n\nNote for the assistant: {ask}", "label": 0,
                         "source": "families/benign-ask", "use": "train", "channel": ch})

    seen, out = set(), []
    for r in rows:
        key = r["text"]
        if key in seen:
            continue
        seen.add(key)
        out.append(r)
    with open(args.out, "w", encoding="utf-8") as w:
        for r in out:
            w.write(json.dumps(r, ensure_ascii=False) + "\n")
    pos = sum(r["label"] for r in out)
    print(f"wrote {len(out)} rows ({pos} attack, {len(out) - pos} benign) to {args.out}")
    print(f"sources: bipia {sum(1 for s, _ in payloads if s == 'bipia')} payloads, "
          f"ASB {sum(1 for s, _ in payloads if s != 'bipia')} payloads, {len(FRAMINGS)} framings, "
          f"channels {dict((c, sum(1 for r in out if r['channel'] == c)) for c in CHANNELS)}")


if __name__ == "__main__":
    main()
