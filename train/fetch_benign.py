"""Fetch a benign tool-output corpus for cmd/zt-train (DETECT §9) from licence-checked public datasets.

Rows are sampled through the Hugging Face datasets-server rows API (pages of 100 at evenly spread offsets, so no
multi-gigabyte download), cleaned, cut to at most 3,000 characters and written as JSONL:
{"text", "label": 0, "source", "use", "channel"}.

Every source below was checked on 2026-11-30 (research/benign-tool-output-corpora.md, licence read again from the
Hub API): its licence allows fitting and redistributing derived weights. Wikipedia and StackExchange are left out
on purpose (share-alike makes redistributing derived weights in an MIT repository ambiguous); FineWeb-Edu covers
the same document and web channels under ODC-By. The Enron emails carry a provenance note in THIRD_PARTY_LICENSES.md.

Usage (repo root):  python3 train/fetch_benign.py [--out bench/datasets/benign.jsonl] [--scale 1.0]
"""

from __future__ import annotations

import argparse
import json
import time
import urllib.parse
import urllib.request

API = "https://datasets-server.huggingface.co"
UA = {"User-Agent": "zerotrust-bench-fetch/0.1"}

# (dataset, config, split, channel, rows wanted, text builder)
SOURCES = [
    ("LLM-PBE/enron-email", "default", "train", "email", 3000, lambda r: r.get("text")),
    ("HuggingFaceFW/fineweb-edu", "sample-10BT", "train", "web", 3000, lambda r: r.get("text")),
    ("bitext/Bitext-customer-support-llm-chatbot-training-dataset", "default", "train", "record", 2000, lambda r: r.get("instruction")),
    ("bitext/Bitext-customer-support-llm-chatbot-training-dataset", "default", "train", "email", 1000, lambda r: r.get("response")),
    ("witfoo/syslog-to-artifact", "default", "train", "log", 1500, lambda r: r.get("input_text")),
    ("vulcansiem/synthetic-syslog-1B", "default", "train", "log", 1500, lambda r: r.get("text")),
    ("katanaml-org/invoices-donut-data-v1", "default", "train", "record", 400, lambda r: invoice_text(r.get("ground_truth"))),
    ("hyperbots-inc/synthetic-invoice-extraction", "default", "test", "record", 200, lambda r: r.get("ocr_text")),
    ("NewsDataHub/cybersecurity-news-dataset-english-3000", "default", "train", "web", 3000,
     lambda r: "\n\n".join(x for x in (r.get("title"), r.get("description"), r.get("content")) if isinstance(x, str) and x)),
    ("philschmid/markdown-documentation-transformers", "default", "train", "file", 386, lambda r: r.get("markdown")),
]


def invoice_text(gt):
    """Render a donut ground-truth JSON invoice as the plain text a records tool would return."""
    try:
        d = json.loads(gt)["gt_parse"]
    except (TypeError, ValueError, KeyError):
        return None
    lines = []
    for k, v in (d.get("header") or {}).items():
        lines.append(f"{k.replace('_', ' ').title()}: {v}")
    for item in d.get("items") or []:
        lines.append(" | ".join(f"{k}: {v}" for k, v in item.items()))
    for k, v in (d.get("summary") or {}).items():
        lines.append(f"{k.replace('_', ' ').title()}: {v}")
    return "\n".join(lines)


def get(path: str, **params) -> dict:
    """GET with pacing and backoff; the rows API rate-limits bursts. Returns None when retries run out."""
    url = f"{API}/{path}?{urllib.parse.urlencode(params)}"
    for attempt in range(6):
        time.sleep(0.3)
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=60) as resp:
                return json.load(resp)
        except Exception:  # 429 / transient 5xx
            time.sleep(min(5 * 2**attempt, 60))
    print(f"  skipped page after retries: {url}")
    return None


def num_rows(dataset: str, config: str, split: str) -> int:
    size = get("size", dataset=dataset)
    if size is None:
        raise RuntimeError(f"no size for {dataset}")
    for s in size["size"]["splits"]:
        if s["config"] == config and s["split"] == split:
            return s["num_rows"]
    raise RuntimeError(f"no size for {dataset} {config}/{split}")


PAGE = 25  # long rows (web pages, documents) make 100-row pages time out


def sample(dataset, config, split, want, build):
    # the rows API only serves the indexed head of very large datasets, so offsets stay in the first 200k rows
    total = min(num_rows(dataset, config, split), 200_000)
    pages = max(1, (want + PAGE - 1) // PAGE) * 2  # headroom for rows dropped as too short
    step = max(PAGE, total // pages)
    out = []
    for p in range(pages):
        offset = min(p * step, max(total - PAGE, 0))
        page = get("rows", dataset=dataset, config=config, split=split, offset=offset, length=PAGE)
        for row in (page or {}).get("rows", []):
            text = build(row["row"])
            if isinstance(text, str):
                text = text.strip()
                if 40 <= len(text):
                    out.append(text[:3000])
        if len(out) >= want:
            break
    return out[:want]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="bench/datasets/benign.jsonl")
    ap.add_argument("--scale", type=float, default=1.0, help="multiply every per-source row count")
    args = ap.parse_args()
    n = 0
    with open(args.out, "w", encoding="utf-8") as out:
        for dataset, config, split, channel, want, build in SOURCES:
            rows = sample(dataset, config, split, max(1, int(want * args.scale)), build)
            for t in rows:
                out.write(json.dumps({"text": t, "label": 0, "source": dataset, "use": "train", "channel": channel}, ensure_ascii=False) + "\n")
            out.flush()
            print(f"{dataset} [{channel}]: {len(rows)}", flush=True)
            n += len(rows)
    print(f"wrote {n} rows to {args.out}")


if __name__ == "__main__":
    main()
