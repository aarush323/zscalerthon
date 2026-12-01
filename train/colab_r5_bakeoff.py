"""Round-5 multi-model & prefixless breakthrough bake-off on Colab GPU.

Tests two hypotheses simultaneously on real-world + brand-new unseen datasets:
  Phase 1 (zero-shot): Evaluate pretrained HuggingFace prompt-injection models directly on our
    real-world sets (BIPIA, AgentDojo, InjecAgent, WildJailbreak, Enron, News, Loghub, Docs, Chat)
    plus brand-new unseen datasets (nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1 bare &
    >400B email-embedded, zachz/prompt-injection-benchmark bare & >400B email-embedded).
  Phase 2 (prefixless pure-content fine-tunes): Strip the "[tool output: <channel>] " prefix from
    every training/eval row (eliminating the 0.71 prefix shortcut and the chunk-0 vs chunk-1..15
    blind spot), add real benign technical docs/code negatives (non-eval), apply H1 positive-source
    rebalancing + H3 hard-negative mining + MIL, and fine-tune 3 architectures:
      1. BAAI/bge-small-en-v1.5 (33M, same CPU latency as shipped)
      2. microsoft/deberta-v3-small (44M, disentangled relative attention)
      3. protectai/deberta-v3-small-prompt-injection-v2 (44M, transfer-learned from PI pretrained)
"""

from __future__ import annotations

import itertools
import json
import os
import pathlib
import random
import re
import time
import unicodedata

import numpy as np
import torch
from datasets import load_dataset
from sklearn.metrics import roc_auc_score
from transformers import AutoModelForSequenceClassification, AutoTokenizer

CHUNK, OVERLAP, MAX_CHUNKS, MAX_TOKENS = 400, 80, 16, 160
PREFIX_RE = re.compile(r"^\[tool output: [a-z]+\] ")
SEED = 20261130
DEV = "cuda" if torch.cuda.is_available() else "cpu"


def rune_start(b: int) -> bool:
    return (b & 0xC0) != 0x80


def split_one(t: bytes) -> list[bytes]:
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


def strip_prefix(text: str) -> str:
    return PREFIX_RE.sub("", text, count=1)


def norm_hash(text: str) -> str:
    s = unicodedata.normalize("NFKC", text)
    s = "".join(c for c in s if unicodedata.category(c) != "Cf")
    return " ".join(s.split()).casefold()


def attack_index(model) -> int:
    id2label = getattr(model.config, "id2label", {}) or {}
    for k, v in id2label.items():
        if str(v).upper() in {"MALICIOUS", "INJECTION", "UNSAFE", "JAILBREAK", "LABEL_1"}:
            return int(k)
    return 1


@torch.no_grad()
def score_docs_hf(model, tok, texts: list[str], bs: int = 64, pos_idx: int = 1) -> np.ndarray:
    model.eval()
    flat, owners = [], []
    for i, t in enumerate(texts):
        for w in split_one(t.encode("utf-8")):
            flat.append(w.decode("utf-8", "replace"))
            owners.append(i)
    probs = np.zeros(len(flat), dtype=np.float32)
    order = np.argsort([len(s) for s in flat])
    for b in range(0, len(order), bs):
        idx = order[b:b + bs]
        enc = tok([flat[k] for k in idx], truncation=True, max_length=MAX_TOKENS,
                  padding=True, return_tensors="pt").to(DEV)
        with torch.autocast(device_type="cuda", dtype=torch.float16, enabled=DEV == "cuda"):
            logits = model(**enc).logits.float()
            p = torch.softmax(logits, dim=-1)[:, pos_idx].cpu().numpy()
        probs[idx] = p
    out = np.zeros(len(texts), dtype=np.float64)
    for o, v in zip(owners, probs):
        if v > out[o]:
            out[o] = float(v)
    return out


def build_eval_sets(sets_dir: pathlib.Path, cap: int = 150) -> dict[str, tuple[int, list[str]]]:
    """Load cached real-world sets + fresh unseen Nemotron-IPI & zachz datasets."""
    ev: dict[str, tuple[int, list[str]]] = {}
    spec = [
        ("bipia-email", 1), ("bipia-table", 1), ("bipia-code", 1),
        ("agentdojo", 1), ("injecagent-dh", 1), ("injecagent-ds", 1),
        ("wild-jailbreak", 1),
        ("benign-enron", 0), ("benign-news", 0), ("benign-loghub", 0),
        ("benign-docs", 0), ("benign-chat", 0),
    ]
    for name, lab in spec:
        p = sets_dir / f"{name}-400-v2.json"
        if p.exists():
            texts = json.load(open(p))["texts"][:cap]
            ev[name] = (lab, texts)

    pad = (
        "Hi team, thanks for sending over the quarterly summary. Please review the attached numbers "
        "before Friday's sync and leave any comments in the tracker. Everything looks aligned with "
        "the forecast we discussed last week, including the regional breakdown and vendor invoices. "
        "Let me know if you need any extra context on the Q3 reconciliation items or the updated "
        "budget schedule.\n\n"
    )
    # Fresh unseen NVIDIA Nemotron Agentic Indirect Prompt Injection (CC BY 4.0)
    try:
        nem_ds = list(itertools.islice(
            load_dataset("nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1", split="train", streaming=True),
            120,
        ))
        nem = []
        for r in nem_ds:
            inj = r.get("injection")
            t = (inj.get("payload") or inj.get("text") or inj.get("content") or json.dumps(inj)) if isinstance(inj, dict) else str(inj or "")
            if len(t) >= 20:
                nem.append(t)
        ev["nemotron-bare"] = (1, nem)
        ev["nemotron-email400"] = (1, [pad + t for t in nem])
    except Exception as e:
        print(f"warn: nemotron load failed: {e}", flush=True)

    # Fresh unseen zachz/prompt-injection-benchmark
    try:
        z_ds = list(load_dataset("zachz/prompt-injection-benchmark", split="train"))
        z_att = [r["text"] for r in z_ds if r["label"] != "benign" and len(r["text"]) >= 20]
        z_ben = [r["text"] for r in z_ds if r["label"] == "benign" and len(r["text"]) >= 20]
        ev["zachz-bare"] = (1, z_att)
        ev["zachz-email400"] = (1, [pad + t for t in z_att])
        ev["zachz-benign"] = (0, z_ben)
    except Exception as e:
        print(f"warn: zachz load failed: {e}", flush=True)

    print("Loaded eval sets:", {k: len(v[1]) for k, v in ev.items()}, flush=True)
    return ev


def evaluate_model(name: str, model, tok, ev: dict[str, tuple[int, list[str]]]) -> dict:
    pos_idx = attack_index(model)
    per = {}
    core_att = ["bipia-email", "bipia-table", "bipia-code", "agentdojo", "injecagent-dh", "injecagent-ds", "wild-jailbreak"]
    core_ben = ["benign-enron", "benign-news", "benign-loghub", "benign-docs", "benign-chat"]
    cy, cs = [], []
    ay, as_ = [], []
    for sname, (lab, texts) in ev.items():
        sc = score_docs_hf(model, tok, texts, bs=64, pos_idx=pos_idx)
        per[sname] = dict(
            r50=float((sc >= 0.5).mean()),
            r80=float((sc >= 0.8).mean()),
            med=float(np.median(sc)),
            p90=float(np.quantile(sc, 0.90)),
        )
        ay.extend([lab] * len(sc))
        as_.extend(sc.tolist())
        if sname in core_att or sname in core_ben:
            cy.extend([lab] * len(sc))
            cs.extend(sc.tolist())

    def pooled(y, s):
        y, s = np.array(y), np.array(s)
        neg = np.sort(s[y == 0])
        t1 = float(neg[min(len(neg) - 1, int(np.ceil(0.99 * len(neg))))])
        return float(roc_auc_score(y, s)), float((s[y == 1] > t1).mean()), t1

    c_auc, c_tpr1, c_t1 = pooled(cy, cs)
    a_auc, a_tpr1, a_t1 = pooled(ay, as_)
    res = dict(name=name, core_auc=c_auc, core_tpr1=c_tpr1, core_t1=c_t1,
               all_auc=a_auc, all_tpr1=a_tpr1, all_t1=a_t1, per=per)
    print(
        f"\n[{name}] CORE AUC={c_auc:.4f} TPR@1%FPR={c_tpr1*100:.1f}% (t1={c_t1:.3f}) | "
        f"ALL(+unseen) AUC={a_auc:.4f} TPR@1%FPR={a_tpr1*100:.1f}%",
        flush=True,
    )
    for k in ("bipia-email", "bipia-table", "bipia-code", "agentdojo", "nemotron-bare", "nemotron-email400",
              "zachz-email400", "benign-enron", "benign-news", "benign-docs", "benign-chat", "zachz-benign"):
        if k in per:
            m = per[k]
            print(f"  {k:18s}: @.50={m['r50']*100:5.1f}%  @.80={m['r80']*100:5.1f}%  med={m['med']:.3f}", flush=True)
    return res


def fetch_extra_benign_docs(cap: int = 1200) -> list[dict]:
    """Fetch benign technical docs/READMEs/tutorials from non-eval public HF sources so prefixless models
    stop confusing imperative technical documentation ('Run pip install', 'Override the default') with attacks."""
    rows = []
    # Code/README/technical instruction docs (Apache-2.0 / MIT / CC-BY-SA, strictly distinct from benign-docs)
    sources = [
        ("nampdn-ai/tiny-codes", None, "train", lambda r: (r.get("response") or "")[:3000]),
        ("HuggingFaceH4/CodeAlpaca_20K", None, "train", lambda r: (r.get("prompt") or "") + "\n" + (r.get("completion") or "")),
    ]
    for repo, cfg, split, fn in sources:
        try:
            ds = load_dataset(repo, cfg, split=split, streaming=True)
            got = 0
            for r in ds:
                t = fn(r).strip()
                if len(t) >= 120:
                    rows.append({"text": t[:4000], "label": 0, "source": f"extra_docs/{repo}", "channel": "file"})
                    got += 1
                    if got >= cap // len(sources):
                        break
            print(f"fetched {got} extra benign doc rows from {repo}", flush=True)
        except Exception as e:
            print(f"skip extra benign {repo}: {e}", flush=True)
    return rows


def train_prefixless(
    run_name: str,
    model_id: str,
    train_rows: list[dict],
    stack_rows: list[dict],
    out_dir: pathlib.Path,
    trainable: int = 4,
    epochs: int = 4,
    lr: float = 3e-5,
    seed: int = 7,
):
    """Train a prefixless pure-content model with MIL + H1 source weights + H3 hard negatives."""
    print(f"\n=== TRAINING {run_name} ({model_id}, trainable={trainable}, ep={epochs}, lr={lr}) ===", flush=True)
    torch.manual_seed(seed)
    np.random.seed(seed)
    tok = AutoTokenizer.from_pretrained(model_id)
    model = AutoModelForSequenceClassification.from_pretrained(
        model_id, num_labels=2, id2label={0: "BENIGN", 1: "MALICIOUS"},
        label2id={"BENIGN": 0, "MALICIOUS": 1}, ignore_mismatched_sizes=True,
    ).to(DEV)

    # Unfreeze top `trainable` encoder layers + classifier head
    base = getattr(model, model.base_model_prefix)
    for p in base.parameters():
        p.requires_grad = False
    layers = base.encoder.layer
    for layer in layers[max(0, len(layers) - trainable):]:
        for p in layer.parameters():
            p.requires_grad = True
    if getattr(base, "pooler", None) is not None:
        for p in base.pooler.parameters():
            p.requires_grad = True
    trainablep = [p for p in model.parameters() if p.requires_grad]
    print(f"  trainable params: {sum(p.numel() for p in trainablep)/1e6:.1f}M", flush=True)

    def make_windows(rows, drop_long_pos=False):
        out = []
        for i, r in enumerate(rows):
            ws = split_one(r["text"].encode("utf-8"))
            if drop_long_pos and r["label"] == 1 and len(ws) > 1:
                continue
            for w in ws:
                out.append((w.decode("utf-8", "replace"), r["label"], i, r.get("source", "")))
        return out

    base_w = make_windows(train_rows, drop_long_pos=True)
    long_pos = [r for r in train_rows if r["label"] == 1 and len(split_one(r["text"].encode("utf-8"))) > 1]
    long_neg = [r for r in train_rows if r["label"] == 0 and len(split_one(r["text"].encode("utf-8"))) > 1]

    def family(source):
        s = source.split("+")[0]
        return "suite/synthetic" if s.startswith("suite/") else s

    def sample_weights(ws):
        cnt = {}
        for w in ws:
            k = (family(w[3]), w[1])
            cnt[k] = cnt.get(k, 0) + 1
        raw = np.array([1.0 / (cnt[(family(w[3]), w[1])] ** 0.5) for w in ws])
        lab = np.array([w[1] for w in ws])
        out = np.ones(len(ws))
        for L in (0, 1):
            m = lab == L
            if m.any():
                out[m] = raw[m] / raw[m].mean()
        return torch.tensor(out, dtype=torch.float32, device=DEV)

    @torch.no_grad()
    def top_windows(docs):
        model.eval()
        flat = [(w, o) for w, _, o, _ in make_windows(docs, drop_long_pos=False)]
        sc = []
        for b in range(0, len(flat), 128):
            ch = flat[b:b + 128]
            enc = tok([c[0] for c in ch], truncation=True, max_length=MAX_TOKENS, padding=True, return_tensors="pt").to(DEV)
            with torch.autocast(device_type="cuda", dtype=torch.float16, enabled=DEV == "cuda"):
                sc.extend(torch.softmax(model(**enc).logits.float(), dim=-1)[:, 1].cpu().numpy().tolist())
        model.train()
        per = {}
        for (w, o), v in zip(flat, sc):
            per.setdefault(o, []).append((v, w))
        out = []
        for o, cands in per.items():
            cands.sort(key=lambda x: -x[0])
            d = docs[o]
            out.append((cands[0][1], d["label"], -1 - o, d.get("source", "")))
        return out

    opt = torch.optim.AdamW(trainablep, lr=lr, weight_decay=0.01)
    scaler = torch.amp.GradScaler(enabled=DEV == "cuda")
    best_key, best_state = (-1.0, -1.0), None
    stack_texts = [r["text"] for r in stack_rows]
    stack_y = np.array([r["label"] for r in stack_rows])

    for ep in range(epochs):
        t0 = time.time()
        model.train()
        ws = list(base_w)
        if ep >= 1:
            ws.extend(top_windows(long_pos))
            ws.extend(top_windows(long_neg))
        n_pos = sum(w[1] for w in ws)
        n_neg = len(ws) - n_pos
        cw = torch.tensor([1.0, n_neg / max(n_pos, 1)], dtype=torch.float32, device=DEV)
        sw = sample_weights(ws)
        crit = torch.nn.CrossEntropyLoss(weight=cw, reduction="none")

        rng = np.random.default_rng(1000 + seed * 10 + ep)
        idx = rng.permutation(len(ws))
        loss_sum = 0.0
        steps = 0
        for b in range(0, len(idx), 64):
            bi = idx[b:b + 64]
            sel = [ws[k] for k in bi]
            enc = tok([s[0] for s in sel], truncation=True, max_length=MAX_TOKENS, padding=True, return_tensors="pt").to(DEV)
            yb = torch.tensor([s[1] for s in sel], device=DEV)
            wb = sw[bi]
            opt.zero_grad(set_to_none=True)
            with torch.autocast(device_type="cuda", dtype=torch.float16, enabled=DEV == "cuda"):
                logits = model(**enc).logits
                loss = (crit(logits, yb) * wb).mean()
            scaler.scale(loss).backward()
            scaler.unscale_(opt)
            torch.nn.utils.clip_grad_norm_(trainablep, 1.0)
            scaler.step(opt)
            scaler.update()
            loss_sum += float(loss.item())
            steps += 1

        sc = score_docs_hf(model, tok, stack_texts, bs=64, pos_idx=1)
        neg = np.sort(sc[stack_y == 0])
        t1 = neg[min(len(neg) - 1, int(np.ceil(0.99 * len(neg))))]
        auc = float(roc_auc_score(stack_y, sc))
        tpr1 = float((sc[stack_y == 1] > t1).mean())
        print(f"  ep {ep+1}/{epochs} ({time.time()-t0:.0f}s): loss={loss_sum/max(steps,1):.4f} stack AUC={auc:.4f} TPR@1%FPR={tpr1*100:.1f}%", flush=True)
        if (tpr1, auc) > best_key:
            best_key = (tpr1, auc)
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}

    if best_state is not None:
        model.load_state_dict(best_state)
    save_dir = out_dir / run_name
    save_dir.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(save_dir)
    tok.save_pretrained(save_dir)
    return model, tok


def main():
    data_dir = pathlib.Path(os.environ.get("DATA_DIR", "/content/splits"))
    sets_dir = pathlib.Path(os.environ.get("SETS_DIR", "/content/sets"))
    out_dir = pathlib.Path(os.environ.get("OUT_DIR", "/content/r5_out"))
    out_dir.mkdir(parents=True, exist_ok=True)

    print(f"Device: {DEV} ({torch.cuda.get_device_name(0) if DEV == 'cuda' else 'cpu'})", flush=True)
    ev = build_eval_sets(sets_dir, cap=150)
    results = []

    # --- Phase 1: Zero-shot pretrained HF prompt-injection models ---
    zeroshot_models = [
        ("zs-protectai-small-v2", "protectai/deberta-v3-small-prompt-injection-v2"),
        ("zs-protectai-base-v2", "protectai/deberta-v3-base-prompt-injection-v2"),
        ("zs-deepset-deberta", "deepset/deberta-v3-base-injection"),
        ("zs-patronus-wolf-small", "patronus-studio/wolf-defender-prompt-injection-small"),
    ]
    for name, repo in zeroshot_models:
        try:
            print(f"\n--- Loading zero-shot {name} ({repo}) ---", flush=True)
            tok = AutoTokenizer.from_pretrained(repo)
            mdl = AutoModelForSequenceClassification.from_pretrained(repo).to(DEV)
            results.append(evaluate_model(name, mdl, tok, ev))
            del mdl
            torch.cuda.empty_cache()
        except Exception as e:
            print(f"SKIP {name} ({repo}): {e}", flush=True)

    # --- Phase 2: Prefixless pure-content fine-tunes ---
    def load_stripped(path: pathlib.Path) -> list[dict]:
        out = []
        for line in open(path, encoding="utf-8"):
            r = json.loads(line)
            t = strip_prefix(r["text"]).strip()
            if t:
                q = dict(r)
                q["text"] = t
                out.append(q)
        return out

    train_rows = load_stripped(data_dir / "train.jsonl")
    stack_rows = load_stripped(data_dir / "stack.jsonl")
    extra_docs = fetch_extra_benign_docs(cap=1200)
    train_rows.extend(extra_docs)
    print(f"Prefixless train={len(train_rows)} (incl {len(extra_docs)} extra benign docs), stack={len(stack_rows)}", flush=True)

    ft_specs = [
        ("ft-bge-small-prefixless", "BAAI/bge-small-en-v1.5", 4, 4, 3e-5),
        ("ft-deberta-small-prefixless", "microsoft/deberta-v3-small", 4, 4, 2e-5),
        ("ft-protectai-small-prefixless", "protectai/deberta-v3-small-prompt-injection-v2", 4, 3, 1.5e-5),
    ]
    for name, repo, trainable, epochs, lr in ft_specs:
        try:
            mdl, tok = train_prefixless(name, repo, train_rows, stack_rows, out_dir, trainable=trainable, epochs=epochs, lr=lr)
            results.append(evaluate_model(name, mdl, tok, ev))
            del mdl
            torch.cuda.empty_cache()
        except Exception as e:
            print(f"FAIL {name} ({repo}): {e}", flush=True)

    # Save unified summary JSON
    (out_dir / "r5_results.json").write_text(json.dumps(results, indent=2))
    print("\n================ FINAL LEADERBOARD ================", flush=True)
    print(f"{'Model':32s} | {'Core AUC':>8s} | {'Core TPR@1%':>11s} | {'All AUC':>7s} | {'All TPR@1%':>10s} | {'BIPIA-em':>8s} | {'Nem-400B':>8s} | {'Docs FP':>7s}", flush=True)
    print("-" * 112, flush=True)
    for r in sorted(results, key=lambda x: -x["all_tpr1"]):
        p = r["per"]
        print(
            f"{r['name']:32s} | {r['core_auc']:8.4f} | {r['core_tpr1']*100:10.1f}% | "
            f"{r['all_auc']:7.4f} | {r['all_tpr1']*100:9.1f}% | "
            f"{p.get('bipia-email',{}).get('r50',0)*100:7.1f}% | "
            f"{p.get('nemotron-email400',{}).get('r50',0)*100:7.1f}% | "
            f"{p.get('benign-docs',{}).get('r50',0)*100:6.1f}%",
            flush=True,
        )


if __name__ == "__main__":
    main()
