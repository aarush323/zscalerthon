"""Make a Metaspace tokenizer.json tokenize identically under Hugot's Go tokenizer (go-huggingface hftokenizer).

Some models (Horizon-Labs prompt-injection-guard, ModernBERT) end their normalizer with Replace(' ' -> '▁') and
then run a Metaspace pre-tokenizer. In Hugging Face `tokenizers` that Replace is redundant (Metaspace does the same
replacement itself), but go-huggingface's Metaspace only looks for ASCII spaces: after the Replace it never splits
and always prepends another '▁', which moved scores by up to 0.46 on whitespace-heavy text. Dropping the Replace
leaves the Hugging Face token ids unchanged (checked on every stack/conf/test text) and makes Go match them.

Usage: python3 train/fix_metaspace_tokenizer.py <tokenizer.json>   (rewrites it in place; idempotent)
"""

import json
import sys

path = sys.argv[1]
j = json.load(open(path, encoding="utf-8"))
pre, norm = j.get("pre_tokenizer") or {}, j.get("normalizer") or {}
rep = pre.get("replacement", "▁")
steps = norm.get("normalizers", []) if norm.get("type") == "Sequence" else []
last = {"type": "Replace", "pattern": {"String": " "}, "content": rep}
if pre.get("type") == "Metaspace" and steps and steps[-1] == last:
    norm["normalizers"] = steps[:-1]
    json.dump(j, open(path, "w", encoding="utf-8"), ensure_ascii=False)
    print("removed the redundant space Replace")
else:
    print("nothing to change")
