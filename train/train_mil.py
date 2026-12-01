"""Round-4 candidate training: bge-small fine-tune with window MIL, driven by env flags.

Every flag below starts from candidate G (the current best) and changes exactly one thing, so a run is a controlled
experiment:

  BASE=g          BASE_MODEL=BAAI/bge-small-en-v1.5 TRAINABLE=4 MIL=1 EPOCHS=4 LR=3e-5 SEED=7  (reference)
  H1              SOURCE_WEIGHT=invsqrt   per-source sample weights on positives (SPML is ~10k of 11.7k)
  H2              MIL_TOP=2               add the top 2 windows of each long positive instead of 1
  H3              HARD_NEG=1              add the top benign window of each long benign doc each epoch (from epoch 2)
  H4              LR=2e-5 EPOCHS=6        lower LR, longer schedule
  H5              PREFIX_AUG=random       re-draw the "[tool output: <channel>]" word per row every epoch, for benign
                                          and attack rows alike, so the channel word carries no label signal

The production classifier input is "[tool output: <channel>] " + text (internal/detect/engine.go classifierText).
Each split row was exported under one fixed channel word, and the attack share per channel differs (train: 0.75 on
"other", 0.30 on "email"), so a model can learn the wrapper instead of the content. PROBE=1 scores the same benign
texts under all six channel words with the trained model and prints the median spread: near zero means the prefix
carries no score, which is the property H5 is meant to buy.

Data comes from a local copy of the split export (train/stack/conf/test.jsonl). Use `hf download
prathameshk421/arcus-train-splits --repo-type dataset --local-dir <dir>` on a machine that has the token, then copy
that directory to the GPU host: no HF token is needed there. Weights are never uploaded unless UPLOAD_REPO is set.

Scoring, chunking and the epoch-selection rule are byte-for-byte the ones in candidate_mil.py, so numbers stay
comparable with the earlier candidates: TEST is doc-level max-window probability, threshold at the 1% quantile of
TEST benign scores. Selection stays on the in-distribution stack split (never TEST).

Usage:
  python train/train_mil.py                         # writes <OUT>/metrics.json and <OUT>/classifier/
Env flags: DATA_DIR OUT SEED BASE_MODEL BASE_REV TRAINABLE EPOCHS LR MIL MIL_TOP SOURCE_WEIGHT HARD_NEG
           EVAL_TEST_EACH_EPOCH UPLOAD_REPO RUN_LABEL
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys

CHUNK, OVERLAP, MAX_CHUNKS = 400, 80, 16
CHANNELS = ("email", "web", "log", "file", "record", "other")
PREFIX_RE = r"^\[tool output: [a-z]+\] "


def rune_start(b: int) -> bool:
    return (b & 0xC0) != 0x80


def split_one(t: bytes) -> list[bytes]:
    """Same splitter as the shipped Go chunker: sentence-ish boundaries, 80-byte overlap, head+tail when capped."""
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
        if nxt <= start:
            nxt = end
        start = nxt
    if len(out) > MAX_CHUNKS:
        half = MAX_CHUNKS // 2
        out = out[:half] + out[len(out) - (MAX_CHUNKS - half):]
    return out


def load(path):
    rows = []
    for line in open(path, encoding="utf-8"):
        r = json.loads(line)
        if r["text"]:
            rows.append(r)
    return rows


def windows(rows, drop_long_pos=False):
    """(window text, label, doc index, source). drop_long_pos is the original defect: long positives were dropped
    entirely; MIL re-adds their best window instead."""
    out = []
    for i, r in enumerate(rows):
        ws = split_one(r["text"].encode("utf-8"))
        if drop_long_pos and r["label"] == 1 and len(ws) > 1:
            continue
        for w in ws:
            out.append((w.decode("utf-8"), r["label"], i, r.get("source", "")))
    return out


def strip_prefix(text):
    """(channel word or None, body). The production input is "[tool output: <channel>] " + text."""
    m = re.match(PREFIX_RE, text)
    if not m:
        return None, text
    return m.group(0)[len("[tool output: "):-2], text[m.end():]


def redraw_prefix(rows, rng):
    """H5: re-draw the channel word of every row, benign and attack alike, so the wrapper carries no label signal.
    Rows without a prefix get one, because production always adds one. The channel field follows the word, so any
    downstream per-channel accounting stays truthful about what the model actually saw."""
    out = []
    for r in rows:
        _, body = strip_prefix(r["text"])
        ch = CHANNELS[int(rng.integers(len(CHANNELS)))]
        q = dict(r)
        q["channel"] = ch
        q["text"] = f"[tool output: {ch}] {body}"
        out.append(q)
    return out


def main():
    data_dir = os.environ.get("DATA_DIR", "/content/data")
    out_root = os.environ.get("OUT", "/content/out")
    seed = int(os.environ.get("SEED", "7"))
    trainable = int(os.environ.get("TRAINABLE", "4"))
    epochs = int(os.environ.get("EPOCHS", "4"))
    lr = float(os.environ.get("LR", "3e-5"))
    model_id = os.environ.get("BASE_MODEL", "BAAI/bge-small-en-v1.5")
    rev = os.environ.get("BASE_REV", "main")
    mil = os.environ.get("MIL", "1") == "1"
    mil_top = int(os.environ.get("MIL_TOP", "1"))
    source_weight = os.environ.get("SOURCE_WEIGHT", "none")
    hard_neg = os.environ.get("HARD_NEG", "0") == "1"
    # Off by default: scoring the 22k-doc TEST split every epoch costs about as much as training it. It is a
    # diagnostic only, never a selection signal.
    eval_test_each = os.environ.get("EVAL_TEST_EACH_EPOCH", "0") == "1"
    upload_repo = os.environ.get("UPLOAD_REPO", "").strip()
    label = os.environ.get("RUN_LABEL", "run")
    prefix_aug = os.environ.get("PREFIX_AUG", "none")
    probe = os.environ.get("PROBE", "0") == "1"

    deps = ("transformers==4.56.2", "huggingface_hub<1.0", "scikit-learn", "onnx", "onnxruntime", "onnxscript")
    import importlib
    missing = []
    for mod, pkg in zip(("transformers", "huggingface_hub", "sklearn", "onnx", "onnxruntime", "onnxscript"), deps):
        try:
            importlib.import_module(mod)
        except Exception:
            missing.append(pkg)
    if missing:
        print(f"missing {missing}: install them first (colab install / pip install)", flush=True)
        sys.exit(2)

    import numpy as np
    import onnxruntime as ort
    import torch
    from sklearn.metrics import roc_auc_score
    from tokenizers import Tokenizer
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    torch.manual_seed(seed)
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    tok = AutoTokenizer.from_pretrained(model_id, revision=rev)
    model = AutoModelForSequenceClassification.from_pretrained(
        model_id, revision=rev, num_labels=2, id2label={0: "BENIGN", 1: "MALICIOUS"},
        label2id={"BENIGN": 0, "MALICIOUS": 1}).to(dev)
    base = getattr(model, model.base_model_prefix)
    for p in base.parameters():
        p.requires_grad = False
    for layer in base.encoder.layer[len(base.encoder.layer) - trainable:]:
        for p in layer.parameters():
            p.requires_grad = True
    if getattr(base, "pooler", None) is not None:
        for p in base.pooler.parameters():
            p.requires_grad = True
    trainablep = [p for p in model.parameters() if p.requires_grad]
    cfg = dict(label=label, base_model=model_id, seed=seed, trainable=trainable, epochs=epochs, lr=lr,
               mil=mil, mil_top=mil_top, source_weight=source_weight, hard_neg=hard_neg,
               prefix_aug=prefix_aug, trainable_params=sum(p.numel() for p in trainablep), device=dev)
    print(json.dumps(cfg), flush=True)
    print(f"{model_id}: {sum(p.numel() for p in trainablep)/1e6:.1f}M trainable on {dev} seed {seed}", flush=True)

    train = load(os.path.join(data_dir, "train.jsonl"))
    stack = load(os.path.join(data_dir, "stack.jsonl"))
    conf = load(os.path.join(data_dir, "conf.jsonl"))
    test = load(os.path.join(data_dir, "test.jsonl"))
    tw = windows(train, drop_long_pos=True)
    pos = sum(l for _, l, _, _ in tw)
    print(f"train windows {len(tw)} ({pos} pos)", flush=True)

    def batches(ws, shuffle, bs, rng_seed=0):
        idx = np.random.default_rng(rng_seed).permutation(len(ws)) if shuffle else np.argsort([len(w[0]) for w in ws])
        for b in range(0, len(idx), bs):
            sel = [ws[k] for k in idx[b:b + bs]]
            enc = tok([s[0] for s in sel], truncation=True, max_length=160, padding=True, return_tensors="pt").to(dev)
            yield enc, torch.tensor([s[1] for s in sel], device=dev), [s[2] for s in sel], idx[b:b + bs]

    def score_gpu(rows):
        model.eval()
        out = np.zeros(len(rows), dtype=np.float64)
        with torch.no_grad():
            for enc, _, owners, _ in batches(windows(rows, drop_long_pos=False), False, 64):
                with torch.autocast(device_type=dev, dtype=torch.float16, enabled=dev == "cuda"):
                    p = torch.softmax(model(**enc).logits.float(), dim=-1)[:, 1].cpu().numpy()
                for o, v in zip(owners, p):
                    if v > out[o]:
                        out[o] = float(v)
        return out

    def doc_metrics(rows, sc):
        y = np.array([r["label"] for r in rows])
        neg = np.sort(sc[y == 0])
        t1 = neg[min(len(neg) - 1, int(np.ceil(0.99 * len(neg))))]
        return float(roc_auc_score(y, sc)), float((sc[y == 1] > t1).mean()), float(t1)

    def channel_tpr(rows, sc, t1):
        """TPR at the global 1% FPR threshold, split by the carrier channel of the document."""
        y = np.array([r["label"] for r in rows])
        ch = np.array([r.get("channel", "other") for r in rows])
        out = {}
        for c in sorted(set(ch.tolist())):
            m = (ch == c) & (y == 1)
            n, fps = int(m.sum()), int(((ch == c) & (y == 0)).sum())
            out[c] = dict(pos=n, tpr=float((sc[m] > t1).mean()) if n else None, neg=fps)
        return out

    long_pos = [r for r in train if r["label"] == 1 and len(split_one(r["text"].encode("utf-8"))) > 1]
    long_neg = [r for r in train if r["label"] == 0 and len(split_one(r["text"].encode("utf-8"))) > 1]
    print(f"MIL={mil} top={mil_top}: {len(long_pos)} long positive docs; hard_neg={hard_neg}: "
          f"{len(long_neg)} long benign docs", flush=True)

    def score_window_texts(flat, bs=128):
        model.eval()
        sc = []
        with torch.no_grad():
            for b in range(0, len(flat), bs):
                chunk = flat[b:b + bs]
                enc = tok([c[0] for c in chunk], truncation=True, max_length=160, padding=True,
                          return_tensors="pt").to(dev)
                with torch.autocast(device_type=dev, dtype=torch.float16, enabled=dev == "cuda"):
                    sc.extend(torch.softmax(model(**enc).logits.float(), dim=-1)[:, 1].cpu().numpy().tolist())
        model.train()
        return sc

    def top_windows(docs, k):
        """Multiple-instance learning: a long doc is a bag of windows, at least one of which carries the payload.
        Score every window with the current model and return the k highest-scoring ones per doc, with the doc's
        label, index and source so sample weights still work."""
        flat = [(w, o) for w, _, o, _ in windows(docs, drop_long_pos=False)]
        sc = score_window_texts([f[0] for f in flat])
        per = {}
        for (w, o), v in zip(flat, sc):
            per.setdefault(o, []).append((v, w))
        out = []
        for o, cands in per.items():
            cands.sort(key=lambda x: -x[0])
            for v, w in cands[:k]:
                d = docs[o]
                out.append((w, d["label"], -1 - o, d.get("source", "")))
        return out, sc

    def family(source):
        """The attack family a row belongs to, for H1 rebalancing. A "+carrier" row is the same family wrapped in a
        tool-output carrier, and the suite/S* rows are one synthetic generator, so both are folded together: the
        point of the experiment is to stop one family from owning the positive set, not to split its variants."""
        s = source.split("+")[0]
        return "suite/synthetic" if s.startswith("suite/") else s

    def sample_weights(ws):
        if source_weight == "none":
            return None
        cnt = {}
        for w in ws:
            k = (family(w[3]), w[1])
            cnt[k] = cnt.get(k, 0) + 1
        raw = np.array([1.0 / (cnt[(family(w[3]), w[1])] ** (0.5 if source_weight == "invsqrt" else 1.0)) for w in ws])
        lab = np.array([w[1] for w in ws])
        out = np.ones(len(ws))
        for L in (0, 1):
            m = lab == L
            if m.any():
                out[m] = raw[m] / raw[m].mean()  # keep each label group's total weight unchanged: only the
                # within-group source mixture moves, so class balance is untouched
        print(f"source weights ({source_weight}): pos max/mean/min {out[lab == 1].max():.2f}/"
              f"{out[lab == 1].mean():.2f}/{out[lab == 1].min():.2f}", flush=True)
        return torch.tensor(out, dtype=torch.float32, device=dev)

    opt = torch.optim.AdamW(trainablep, lr=lr, weight_decay=0.01)
    scaler = torch.amp.GradScaler(enabled=dev == "cuda")
    best_key, best_state = (-1.0, -1.0), None
    history = []
    for ep in range(epochs):
        model.train()
        t0 = __import__("time").time()
        # H5: every epoch sees every training row under a fresh channel word. The window set is rebuilt from the
        # re-drawn rows, so MIL and hard-negative mining also run on re-drawn text.
        if prefix_aug == "random":
            rng = np.random.default_rng(10_000 + seed * 100 + ep)
            tr_ep = redraw_prefix(train, rng)
            lp_ep = [r for r in tr_ep if r["label"] == 1 and len(split_one(r["text"].encode("utf-8"))) > 1]
            ln_ep = [r for r in tr_ep if r["label"] == 0 and len(split_one(r["text"].encode("utf-8"))) > 1]
            base_w = windows(tr_ep, drop_long_pos=True)
        else:
            lp_ep, ln_ep, base_w = long_pos, long_neg, tw
        extra = []
        if ep >= 1:
            if mil:
                mil_w, _ = top_windows(lp_ep, mil_top)
                extra += mil_w
            if hard_neg:
                hn_w, _ = top_windows(ln_ep, 1)
                extra += hn_w
        ep_w = base_w + extra
        p_ep = sum(l for _, l, _, _ in ep_w)
        sw = sample_weights(ep_w)
        lossf = torch.nn.CrossEntropyLoss(
            weight=torch.tensor([len(ep_w) / (2 * (len(ep_w) - p_ep)), len(ep_w) / (2 * p_ep)],
                                dtype=torch.float32, device=dev), reduction="none")
        print(f"epoch {ep+1}: +{len(extra)} MIL/hard windows ({len(ep_w)} total, {p_ep} pos)", flush=True)
        for enc, y, _, idxs in batches(ep_w, True, 64, rng_seed=ep):
            with torch.autocast(device_type=dev, dtype=torch.float16, enabled=dev == "cuda"):
                loss = lossf(model(**enc).logits.float(), y)
            if sw is not None:
                loss = loss * sw[torch.as_tensor(idxs, device=dev)]
            loss = loss.mean()
            opt.zero_grad()
            scaler.scale(loss).backward()
            scaler.step(opt)
            scaler.update()
        s_val = score_gpu(stack)
        val_auc, val_tpr1, val_t1 = doc_metrics(stack, s_val)
        rec = dict(epoch=ep + 1, val_auc=val_auc, val_tpr1=val_tpr1, seconds=round(__import__("time").time() - t0))
        line = f"epoch {ep+1}: stack AUC {val_auc:.4f} TPR@1%FPR {val_tpr1:.4f} ({rec['seconds']}s)"
        if eval_test_each:  # diagnostic only: selection never uses TEST
            s_diag = score_gpu(test)
            d_auc, d_tpr, _ = doc_metrics(test, s_diag)
            rec.update(diag_test_auc=d_auc, diag_test_tpr1=d_tpr)
            line += f" | diag TEST AUC {d_auc:.4f} TPR@1%FPR {d_tpr:.4f}"
        print(line, flush=True)
        history.append(rec)
        if (val_tpr1, val_auc) > best_key:
            best_key = (val_tpr1, val_auc)
            best_state = {k: v.detach().clone() for k, v in model.state_dict().items()}
    model.load_state_dict(best_state)
    model.eval()

    scores = {s: score_gpu(rows) for s, rows in (("stack", stack), ("conf", conf), ("test", test))}
    out_dir = os.path.join(out_root, "classifier")
    os.makedirs(out_dir, exist_ok=True)
    model.save_pretrained(out_dir)
    tok.save_pretrained(out_dir)

    model_cpu = model.to("cpu").eval()
    dummy = tok("sample input", return_tensors="pt")
    fp32_path = os.path.join(out_dir, "model.onnx")
    names = ["input_ids", "attention_mask", "token_type_ids"]
    dyn = {n: {0: "batch", 1: "seq"} for n in names}
    dyn["logits"] = {0: "batch"}
    torch.onnx.export(model_cpu, (dummy["input_ids"], dummy["attention_mask"], dummy["token_type_ids"]), fp32_path,
                      input_names=names, output_names=["logits"], dynamic_axes=dyn, opset_version=17, dynamo=False)
    print(f"exported fp32 {os.path.getsize(fp32_path)/1e6:.1f} MB", flush=True)

    with open(os.path.join(out_root, "scores.jsonl"), "w", encoding="utf-8") as w:
        for s, rows in (("stack", stack), ("conf", conf), ("test", test)):
            for r, p in zip(rows, scores[s]):
                w.write(json.dumps({"sha256": hashlib.sha256(r["text"].encode("utf-8")).hexdigest(),
                                    "p": float(p)}) + "\n")

    # Parquet/ONNX parity sample: CPU onnxruntime against the torch path, so the Go port has a reference.
    rt_tok = Tokenizer.from_file(os.path.join(out_dir, "tokenizer.json"))
    rt_tok.no_padding()
    rt_tok.enable_truncation(512)
    sess = ort.InferenceSession(fp32_path, providers=["CPUExecutionProvider"])
    in_names = {i.name for i in sess.get_inputs()}
    golden = test[:200] + [r for r in test if len(r["text"].encode()) > 500][:50]
    ws = windows(golden)
    gp = np.zeros(len(golden))
    order = sorted(range(len(ws)), key=lambda k: len(ws[k][0]))
    for b in range(0, len(order), 64):
        sel = order[b:b + 64]
        enc = rt_tok.encode_batch([ws[k][0] for k in sel])
        n = max(len(e.ids) for e in enc)
        ids = np.zeros((len(enc), n), dtype=np.int64)
        mask = np.zeros((len(enc), n), dtype=np.int64)
        for j, e in enumerate(enc):
            ids[j, :len(e.ids)] = e.ids
            mask[j, :len(e.ids)] = 1
        feed = {"input_ids": ids, "attention_mask": mask, "token_type_ids": np.zeros_like(ids)}
        logits = sess.run(None, {k: v for k, v in feed.items() if k in in_names})[0].astype(np.float64)
        ex = np.exp(logits - logits.max(axis=1, keepdims=True))
        probs = (ex / ex.sum(axis=1, keepdims=True))[:, 1]
        for j, k in enumerate(sel):
            o = ws[k][2]
            gp[o] = max(gp[o], float(probs[j]))
    with open(os.path.join(out_root, "golden.jsonl"), "w", encoding="utf-8") as w:
        for r, p in zip(golden, gp):
            w.write(json.dumps({"sha256": hashlib.sha256(r["text"].encode("utf-8")).hexdigest(),
                                "text": r["text"], "p": float(p)}) + "\n")

    test_auc, test_tpr1, t1 = doc_metrics(test, scores["test"])
    metrics = dict(cfg, history=history, best_epoch=max(history, key=lambda h: (h["val_tpr1"], h["val_auc"]))["epoch"],
                   test=dict(auc=test_auc, tpr1=test_tpr1, threshold=t1,
                             channel=channel_tpr(test, scores["test"], t1)))
    print(f"TEST AUC {test_auc:.4f} TPR@1%FPR {test_tpr1:.4f}", flush=True)
    if probe:
        # Same benign texts under every channel word: the spread is how much the prefix, not the content, moves the
        # score. This is the quantity H5 targets, and it is measured on the stack split's benign rows.
        benign = [r for r in stack if r["label"] == 0]
        _, bodies = zip(*[strip_prefix(r["text"]) for r in benign])
        per = {}
        model.eval()
        pdev = next(model.parameters()).device  # the probe runs after the CPU move, so do not assume `dev`
        for ch in CHANNELS:
            ws_ch = windows([{"text": f"[tool output: {ch}] {b}", "label": 0, "channel": ch} for b in bodies])
            probs = []
            with torch.no_grad():
                for b in range(0, len(ws_ch), 64):
                    chunk = ws_ch[b:b + 64]
                    enc = tok([c[0] for c in chunk], truncation=True, max_length=160, padding=True,
                              return_tensors="pt").to(pdev)
                    probs.extend(torch.softmax(model(**enc).logits.float(), dim=-1)[:, 1].cpu().tolist())
            # max-window per doc, matching score_gpu
            doc = np.zeros(len(bodies))
            for (w, _, o, _), p in zip(ws_ch, probs):
                doc[o] = max(doc[o], p)
            per[ch] = float(np.median(doc))
        spread = max(per.values()) - min(per.values())
        metrics["prefix_probe"] = dict(median_per_channel=per, median_spread=spread)
        print("PREFIX PROBE median per channel " + json.dumps({k: round(v, 3) for k, v in per.items()}), flush=True)
        print(f"PREFIX PROBE median spread {spread:.3f}", flush=True)


    print(json.dumps(metrics["test"]), flush=True)
    with open(os.path.join(out_root, "metrics.json"), "w", encoding="utf-8") as w:
        json.dump(metrics, w, indent=2)

    if upload_repo:
        from huggingface_hub import HfApi
        HfApi().upload_folder(folder_path=out_root, repo_id=upload_repo, repo_type="model",
                              commit_message=f"{label}: {model_id} trainable={trainable} seed={seed}")
        print("UPLOADED", flush=True)
    print("DONE", flush=True)


if __name__ == "__main__":
    main()
