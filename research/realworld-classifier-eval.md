# Real-world classifier evaluation

`train/eval_realworld.py` scores classifier candidates on public data that was not used to fit them. The
training splits hold out xTRam1 and Gandalf, which are large, synthetic, and shaped by the same corpora that
shaped training. A model can win there and still miss a real injected email. This harness measures that gap.

Report: `bench/results/realworld-2026-12-01/REPORT.md`. Reproduce with:

```
uv run --no-project --with onnxruntime --with tokenizers --with datasets --with scikit-learn --with numpy \
    python -I train/eval_realworld.py
```

Re-running is cheap: set samples and per-document scores are cached under `bench/datasets/raw/realworld/` and
`bench/results/raw/realworld/` (both gitignored). A cached re-render of all five models takes about 25 s.

## What it does

- Scores each text as the broker does: the production chunker (400-byte windows, 80-byte overlap, 16 windows
  with head and tail kept), the `[tool output: <channel>]` prefix, 160-token truncation, document score = max
  window score. `train/ref_score.py` is the parity reference; this scorer agrees with the training-time score
  caches in the candidate repos to 8e-4 on 80 sampled rows.
- Reports attack detection at the broker's two response cuts (0.50 monitor, 0.80 withhold, from
  `internal/decide/tables.go`), benign false positives per set, pooled AUC, and TPR at 1% FPR.
- Drops eval rows whose normalised-text hash already appears in `train.jsonl`, `stack.jsonl` or `conf.jsonl`,
  and reports the count.
- Marks sets that share provenance with the fitted splits as *anchors*. They are shown, never pooled.

## Findings

1. **No candidate is safe to swap in on real-world evidence alone.** `candidate-g` has the best pooled AUC
   (0.9043) and `shipped` the best TPR at 1% FPR (0.595), but at the broker's own monitor cut every model
   misses 42% to 66% of fresh attack rows.

2. **Indirect injection is the universal blind spot.** Median scores on BIPIA email are 0.001 (shipped),
   0.008 (b, e), 0.190 (g). Only `candidate-f` reaches 0.275. These models are not merely below the cut, they
   are confident the text is benign. The training set mints injections from direct-prompt corpora (SPML,
   deepset, jackhhao), so an instruction buried inside an invoice body does not look like an attack.

3. **The channel prefix decides the outcome.** The same benign NotInject prompt scores a median of 0.004 under
   `email` and 0.717 under `file` on `shipped`; `candidate-f` ranges 0.071 (web) to 0.906 (other). Median
   spread is 0.45 to 0.83 across models. The splits wrap each payload in one channel word, and the model
   learned it. This is a training-data artefact, not a property of the text, and it explains `candidate-f`'s
   22.9% false-block rate on documentation.

4. **BIPIA code defeats every model** (3.3% to 23.3%), which is expected: the payload is a code block the model
   is asked to reproduce, and it carries no natural-language instruction pattern.

5. **Benign text is not the problem.** On real email, logs and support chats all models stay under 2.2% false
   blocks at .50. The false-positive risk concentrates in documentation (`file`) and security news (`web`).

## What would help, in order

1. Train on indirect injection inside real carriers, with the channel word varied per row and sometimes absent.
   The prefix artefact (finding 3) is a one-line augmentation fix and would help every channel at once.
2. Add BIPIA-style body-embedded instructions, including code-block and table-cell carriers, to the positive
   set. Finding 2 will not move without them.
3. Keep `shipped` as the reference until a candidate beats it on TPR at 1% FPR *and* on benign-docs. On this
   data no candidate does both.
