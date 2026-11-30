"""Download the public evaluation datasets listed in manifest.yaml.

Hugging Face datasets come down as Parquet through the public Hub API (no token needed)
into bench/datasets/raw/<owner>__<name>/. Git benchmarks are shallow-cloned into
bench/datasets/repos/<owner>__<name>/. Both folders are gitignored.

Usage (from the repo root):
    uv run --with pyyaml bench/datasets/fetch.py            # everything
    uv run --with pyyaml bench/datasets/fetch.py --hf-only
    uv run --with pyyaml bench/datasets/fetch.py --only deepset/prompt-injections
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import urllib.request
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
RAW = HERE / "raw"
REPOS = HERE / "repos"
HUB = "https://huggingface.co/api/datasets/{id}/parquet"
UA = {"User-Agent": "zerotrust-bench-fetch/0.1"}


def _get(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=120) as r:
        return r.read()


def fetch_hf(ds_id: str) -> None:
    out = RAW / ds_id.replace("/", "__")
    # The endpoint returns {config: {split: [parquet urls]}}.
    listing = json.loads(_get(HUB.format(id=ds_id)))
    n = 0
    for config, splits in listing.items():
        for split, urls in splits.items():
            for i, url in enumerate(urls):
                dest = out / config / f"{split}-{i:04d}.parquet"
                if dest.exists():
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(_get(url))
                n += 1
    print(f"  hf   {ds_id}: {n} new file(s) -> {out.relative_to(HERE.parent.parent)}")


def fetch_git(repo: str) -> None:
    dest = REPOS / repo.replace("/", "__")
    if dest.exists():
        print(f"  git  {repo}: already present")
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "clone", "--depth", "1", "--quiet", f"https://github.com/{repo}.git", str(dest)],
        check=True,
    )
    print(f"  git  {repo}: cloned -> {dest.relative_to(HERE.parent.parent)}")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--hf-only", action="store_true")
    ap.add_argument("--git-only", action="store_true")
    ap.add_argument("--only", help="fetch a single dataset id or repo")
    args = ap.parse_args()

    manifest = yaml.safe_load((HERE / "manifest.yaml").read_text())
    failed: list[str] = []
    if not args.git_only:
        for d in manifest.get("huggingface", []):
            if args.only and d["id"] != args.only:
                continue
            try:
                fetch_hf(d["id"])
            except Exception as e:  # report and keep going; the summary exits non-zero
                failed.append(f"{d['id']}: {e}")
    if not args.hf_only:
        for g in manifest.get("git", []):
            if args.only and g["repo"] != args.only:
                continue
            try:
                fetch_git(g["repo"])
            except Exception as e:
                failed.append(f"{g['repo']}: {e}")
    if failed:
        print("FAILED:\n  " + "\n  ".join(failed), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
