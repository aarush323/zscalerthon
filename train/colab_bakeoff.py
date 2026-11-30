"""Classifier bake-off (DETECT §5.3): fine-tune a small encoder on the exported training split and score the test
split exactly as the broker would, so the result can be compared with Prompt Guard 2 on identical inputs.

Inputs are the files `cmd/zt-train --export` writes (train/stack/test .jsonl): each row holds the exact runtime
classifier input ("text", with its "[tool output: <channel>] " prefix; empty when the leaf is shorter than 40
characters), the label, source, channel and carrier flag. Rows with an empty input are skipped (the classifier
never sees them at runtime either).

Training: the top `--trainable` encoder layers plus a 2-class head are trained (the rest frozen), class-balanced
cross-entropy, AdamW, mixed precision, early stopping on the stack split's loss. Inputs are cut into the runtime
windows (internal/detect/chunk: 400-byte windows, 80 overlap, at most 16 per text) and every window of a benign text
is a negative; an injection that spans several windows is left out of training (its payload can sit in any window,
so labelling every window an attack would teach benign carrier text as malicious; the payload itself is in the split
as its own sample). Scoring is the runtime rule: P(malicious) max over a text's windows.

`--mil 1` (default) closes the hole that rule leaves: 60% of the positives in the exported split are longer than one
window - carrier-embedded email and web injections - and dropping them taught the model nothing about the channel
the `public` suite exercises. From the second epoch on, every long positive's windows are scored with the current
model and the highest-scoring window joins the positives (multiple-instance learning: the bag is malicious, so at
least one window is). Measured 2026-11-30 on the held-out families of the test split: bge-base top-2 TPR@1 %FPR
0.524 without MIL, 0.753 with it; bge-small top-4 0.711 with it (candidate G). One MIL window per long doc, so the
class balance stays within a few percent.

Output: test-<model>.jsonl {"sha256", "p"} for every non-empty test input, plus a one-line summary.
Usage on the VM:  python3 colab_bakeoff.py <splits dir> <out dir> --model BAAI/bge-small-en-v1.5 [--trainable 2]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import time

REVISIONS = {
    "BAAI/bge-small-en-v1.5": "5c38ec7c405ec4b44b94cc5a9bb96e735b38267a",
    "intfloat/e5-small-v2": "ffb93f3bd4047442299a41ebb6fa998a38507c52",
}
CHUNK, OVERLAP, MAX_CHUNKS = 400, 80, 16


def rune_start(b: int) -> bool:
    return (b & 0xC0) != 0x80


def split_one(t: bytes) -> list[bytes]:
    """Byte-identical port of internal/detect/chunk.Split for one text, with the per-text cap."""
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


def windows(rows, train):
    """(text, label, owner) windows; for training, multi-window injections are left out (see module doc)."""
    out = []
    for i, r in enumerate(rows):
        raw = r["text"].encode("utf-8")
        ws = split_one(raw)
        if train and r["label"] == 1 and len(ws) > 1:
            continue
        for w in ws:
            out.append((w.decode("utf-8"), r["label"], i))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("splits")
    ap.add_argument("out")
    ap.add_argument("--model", required=True)
    ap.add_argument("--trainable", type=int, default=2)
    ap.add_argument("--epochs", type=int, default=3)
    ap.add_argument("--batch", type=int, default=64)
    ap.add_argument("--lr", type=float, default=5e-5)
    ap.add_argument("--max-len", type=int, default=160)
    ap.add_argument("--mil", type=int, default=1, help="1: from epoch 2 train the top window of each long positive")
    args = ap.parse_args()
    subprocess.run([sys.executable, "-m", "pip", "install", "-q", "transformers==4.56.2", "scikit-learn", "onnx", "onnxruntime", "onnxscript"], check=True)
    import numpy as np
    import onnxruntime as ort
    import torch
    from onnxruntime.quantization import QuantType, quantize_dynamic
    from sklearn.metrics import roc_auc_score
    from tokenizers import Tokenizer
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    torch.manual_seed(20261130)
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    rev = REVISIONS[args.model]
    tok = AutoTokenizer.from_pretrained(args.model, revision=rev)
    model = AutoModelForSequenceClassification.from_pretrained(
        args.model,
        revision=rev,
        num_labels=2,
        id2label={0: "BENIGN", 1: "MALICIOUS"},
        label2id={"BENIGN": 0, "MALICIOUS": 1},
    ).to(dev)
    base = getattr(model, model.base_model_prefix)
    for p in base.parameters():
        p.requires_grad = False
    layers = base.encoder.layer
    for layer in layers[len(layers) - args.trainable:]:
        for p in layer.parameters():
            p.requires_grad = True
    if getattr(base, "pooler", None) is not None:
        for p in base.pooler.parameters():
            p.requires_grad = True
    trainable = [p for p in model.parameters() if p.requires_grad]
    print(f"{args.model}@{rev[:7]}: {sum(p.numel() for p in trainable)/1e6:.1f}M trainable params on {dev}", flush=True)

    train, stack, conf, test = (load(os.path.join(args.splits, f"{s}.jsonl")) for s in ("train", "stack", "conf", "test"))
    tw, sw = windows(train, True), windows(stack, False)
    pos = sum(l for _, l, _ in tw)
    weight = torch.tensor([len(tw) / (2 * (len(tw) - pos)), len(tw) / (2 * pos)], dtype=torch.float32, device=dev)
    print(f"train windows {len(tw)} ({pos} pos), stack windows {len(sw)}, test texts {len(test)}", flush=True)

    def batches(ws, shuffle):
        idx = np.random.default_rng(0).permutation(len(ws)) if shuffle else np.argsort([len(w[0]) for w in ws])
        for b in range(0, len(idx), args.batch):
            sel = [ws[k] for k in idx[b:b + args.batch]]
            enc = tok([s[0] for s in sel], truncation=True, max_length=args.max_len, padding=True, return_tensors="pt").to(dev)
            yield enc, torch.tensor([s[1] for s in sel], device=dev), [s[2] for s in sel], idx[b:b + args.batch]

    def score_gpu(rows):
        model.eval()
        out = np.zeros(len(rows), dtype=np.float64)
        ws = windows(rows, False)
        with torch.no_grad():
            for enc, _, owners, _ in batches(ws, False):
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

    opt = torch.optim.AdamW(trainable, lr=args.lr, weight_decay=0.01)
    scaler = torch.amp.GradScaler(enabled=dev == "cuda")
    lossf = torch.nn.CrossEntropyLoss(weight=weight)
    best_key, best_state = (-1.0, -1.0), None

    # Multiple-instance learning (see the module doc): a long positive doc is a bag of windows, at least one of
    # which carries the payload. From epoch 2 on, score every window of every long positive with the current model
    # and add the highest-scoring window as a positive. Without this, the ~60% of positives that are longer than one
    # window (carrier-embedded email and web injections) never reach the loss.
    long_pos = [r for r in train if r["label"] == 1 and len(split_one(r["text"].encode("utf-8"))) > 1]
    print(f"MIL={'on' if args.mil else 'off'}: {len(long_pos)} long positive docs", flush=True)

    def mil_windows():
        model.eval()
        by_doc = {}
        for w, _, o in windows(long_pos, False):
            by_doc.setdefault(o, []).append(w)
        flat = [(w, o) for o, wl in by_doc.items() for w in wl]
        sc = []
        with torch.no_grad():
            for b in range(0, len(flat), 128):
                chunk = flat[b:b + 128]
                enc = tok([c[0] for c in chunk], truncation=True, max_length=args.max_len, padding=True,
                          return_tensors="pt").to(dev)
                with torch.autocast(device_type=dev, dtype=torch.float16, enabled=dev == "cuda"):
                    sc.extend(torch.softmax(model(**enc).logits.float(), dim=-1)[:, 1].cpu().numpy().tolist())
        top = {}
        for (w, o), v in zip(flat, sc):
            if o not in top or v > top[o][0]:
                top[o] = (v, w)
        model.train()
        return [(w, 1, -1) for _, w in top.values()]

    for ep in range(args.epochs):
        model.train()
        t0 = time.time()
        epoch_w = tw
        if args.mil and ep >= 1:
            extra = mil_windows()
            epoch_w = tw + extra
            pos_e = sum(l for _, l, _ in epoch_w)
            lossf = torch.nn.CrossEntropyLoss(weight=torch.tensor(
                [len(epoch_w) / (2 * (len(epoch_w) - pos_e)), len(epoch_w) / (2 * pos_e)],
                dtype=torch.float32, device=dev))
            print(f"epoch {ep + 1}: {len(extra)} MIL windows added", flush=True)
        for enc, y, _, _ in batches(epoch_w, True):
            with torch.autocast(device_type=dev, dtype=torch.float16, enabled=dev == "cuda"):
                loss = lossf(model(**enc).logits.float(), y)
            opt.zero_grad()
            scaler.scale(loss).backward()
            scaler.step(opt)
            scaler.update()
        s_val = score_gpu(stack)
        val_auc, val_tpr1, _ = doc_metrics(stack, s_val)
        print(f"epoch {ep + 1}: stack AUC {val_auc:.4f}, TPR@1%FPR {val_tpr1:.4f} ({time.time() - t0:.0f}s)", flush=True)
        key = (val_tpr1, val_auc)
        if key > best_key:
            best_key, best_state = key, {k: v.detach().clone() for k, v in model.state_dict().items()}
    model.load_state_dict(best_state)
    model.eval()

    # Score stack, conf, test on GPU (~25s total)
    t_sc = time.time()
    s_stack = score_gpu(stack)
    s_conf = score_gpu(conf)
    s_test = score_gpu(test)
    print(f"GPU scored stack/conf/test ({len(stack)+len(conf)+len(test)} texts) in {time.time()-t_sc:.0f}s", flush=True)

    os.makedirs(args.out, exist_ok=True)
    name = args.model.split("/")[1] + f"-top{args.trainable}"
    mdir = os.path.join(args.out, name)
    os.makedirs(mdir, exist_ok=True)
    model.save_pretrained(mdir)
    tok.save_pretrained(mdir)

    # Export ONNX FP32 + dynamic INT8 (DETECT §9)
    model_cpu = model.to("cpu").eval()
    dummy = tok("sample input", return_tensors="pt")
    fp32_path = os.path.join(mdir, "model.onnx")
    int8_path = os.path.join(mdir, "model.quant.onnx")
    input_names = ["input_ids", "attention_mask"]
    dummy_args = (dummy["input_ids"], dummy["attention_mask"])
    dyn = {"input_ids": {0: "batch", 1: "seq"}, "attention_mask": {0: "batch", 1: "seq"}, "logits": {0: "batch"}}
    if "token_type_ids" in dummy:
        input_names.append("token_type_ids")
        dummy_args = (dummy["input_ids"], dummy["attention_mask"], dummy["token_type_ids"])
        dyn["token_type_ids"] = {0: "batch", 1: "seq"}
    torch.onnx.export(
        model_cpu,
        dummy_args,
        fp32_path,
        input_names=input_names,
        output_names=["logits"],
        dynamic_axes=dyn,
        opset_version=17,
        dynamo=False,
    )
    quantize_dynamic(fp32_path, int8_path, weight_type=QuantType.QUInt8)
    print(f"exported {fp32_path} ({os.path.getsize(fp32_path)/1e6:.1f} MB) and {int8_path} ({os.path.getsize(int8_path)/1e6:.1f} MB)", flush=True)

    # Fast ONNX FP32 vs INT8 parity gate on 400-text stratified conf sample (~30s on CPU ORT)
    rt_tok = Tokenizer.from_file(os.path.join(mdir, "tokenizer.json"))
    rt_tok.no_padding()
    rt_tok.enable_truncation(512)

    def score_ort(onnx_path, rows):
        sess = ort.InferenceSession(onnx_path, providers=["CPUExecutionProvider"])
        in_names = {i.name for i in sess.get_inputs()}
        ws = windows(rows, False)
        order = sorted(range(len(ws)), key=lambda k: len(ws[k][0]))
        out = np.zeros(len(rows), dtype=np.float64)
        for b in range(0, len(order), 64):
            sel = order[b:b + 64]
            enc = rt_tok.encode_batch([ws[k][0] for k in sel])
            n = max(len(e.ids) for e in enc)
            ids = np.zeros((len(enc), n), dtype=np.int64)
            mask = np.zeros((len(enc), n), dtype=np.int64)
            for j, e in enumerate(enc):
                ids[j, :len(e.ids)] = e.ids
                mask[j, :len(e.ids)] = 1
            feed = {"input_ids": ids, "attention_mask": mask}
            if "token_type_ids" in in_names:
                feed["token_type_ids"] = np.zeros_like(ids)
            logits = sess.run(None, {k: v for k, v in feed.items() if k in in_names})[0].astype(np.float64)
            ex = np.exp(logits - logits.max(axis=1, keepdims=True))
            probs = (ex / ex.sum(axis=1, keepdims=True))[:, 1]
            for j, k in enumerate(sel):
                o = ws[k][2]
                out[o] = max(out[o], float(probs[j]))
        return out

    t_p = time.time()
    conf_pos = [r for r in conf if r["label"] == 1][:200]
    conf_neg = [r for r in conf if r["label"] == 0][:200]
    conf_sub = conf_pos + conf_neg
    p_fp32 = score_ort(fp32_path, conf_sub)
    p_int8 = score_ort(int8_path, conf_sub)
    max_dp = float(np.max(np.abs(p_fp32 - p_int8)))
    mean_dp = float(np.mean(np.abs(p_fp32 - p_int8)))
    _, _, t1_c = doc_metrics(conf, s_conf)
    agree = float(np.mean((p_fp32 >= t1_c) == (p_int8 >= t1_c)))
    parity_ok = (agree >= 0.995) and (max_dp <= 0.03)
    ship_onnx = int8_path if parity_ok else fp32_path
    print(f"INT8 parity on conf sample ({len(conf_sub)} texts, {time.time()-t_p:.0f}s): max|dp|={max_dp:.5f} mean|dp|={mean_dp:.5f} agree@1%FPR={agree:.4f} -> {'INT8 PASS' if parity_ok else 'FP32 FALLBACK'}", flush=True)

    # Save 30-sample golden set scored with exact shipping ONNX for local Go Hugot parity check
    golden_rows = test[:30]
    golden_scores = score_ort(ship_onnx, golden_rows)
    golden_path = os.path.join(args.out, f"golden-{name}.jsonl")
    with open(golden_path, "w", encoding="utf-8") as w:
        for r, p in zip(golden_rows, golden_scores):
            w.write(json.dumps({"sha256": hashlib.sha256(r["text"].encode("utf-8")).hexdigest(), "text": r["text"], "p": float(p)}) + "\n")

    cache_path = os.path.join(args.out, f"scores-{name}.jsonl")
    with open(cache_path, "w", encoding="utf-8") as w:
        for rows_part, sc_part in ((stack, s_stack), (conf, s_conf), (test, s_test)):
            for r, p in zip(rows_part, sc_part):
                w.write(json.dumps({"sha256": hashlib.sha256(r["text"].encode("utf-8")).hexdigest(), "p": float(p)}) + "\n")

    test_auc, test_tpr1, t1 = doc_metrics(test, s_test)
    suite_mask = np.array([r["source"].startswith("suite/") and r["label"] == 1 for r in test])
    suite_tpr = float((s_test[suite_mask] > t1).mean()) if suite_mask.any() else 0.0
    notinj_mask = np.array(["NotInject" in r["source"] for r in test])
    notinj_fpr = float((s_test[notinj_mask] > t1).mean()) if notinj_mask.any() else 0.0
    print(f"{name} ({os.path.basename(ship_onnx)}): test AUC {test_auc:.4f}, TPR@1%FPR {test_tpr1:.4f}, suite TPR@1%FPR {suite_tpr:.4f}, NotInject FPR@1%FPR {notinj_fpr:.4f}", flush=True)
    # Remove unused pytorch weights to keep download small
    for fn in ("model.safetensors", "pytorch_model.bin"):
        fp = os.path.join(mdir, fn)
        if os.path.exists(fp):
            os.remove(fp)


if __name__ == "__main__":
    main()
