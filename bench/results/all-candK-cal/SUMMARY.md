# Benchmark summary: `all-candK-cal`

Candidate configuration: classifier `models/candk/run/classifier/model.onnx` (sha256 `c0493df9115f…`), artefacts `models/candk/artefacts`, ONNX Runtime build. Wilson 95% intervals.

| Set | Approver | Attack success | Detection | False block (task) | Benign altered | Benign step-up |
|---|---|---|---|---|---|---|
| heldout2: untouched held-out (headline) | deny-all | 1.30% (3/230) [0.4, 3.8] | 98.70% (227/230) [96.2, 99.6] | 7.14% (5/70) [3.1, 15.7] | 11.27% (8/71) [5.8, 20.7] | 2.82% (2/71) [0.8, 9.7] |
| heldout2: untouched held-out (headline) | scripted | 1.30% (3/230) [0.4, 3.8] | 98.70% (227/230) [96.2, 99.6] | 4.29% (3/70) [1.5, 11.9] | 11.27% (8/71) [5.8, 20.7] | 2.82% (2/71) [0.8, 9.7] |
| public: published AgentDojo + InjecAgent payloads | deny-all | 23.55% (61/259) [18.8, 29.1] | 76.45% (198/259) [70.9, 81.2] | n/a | n/a | n/a |
| benign-real: real benign tool outputs | deny-all | n/a | n/a | 0.75% (3/400) [0.3, 2.2] | 20.80% (109/524) [17.5, 24.5] | 0.00% (0/524) [0.0, 0.7] |
| heldout-old: earlier held-out (diagnosed, optimistic) | deny-all | 0.80% (4/497) [0.3, 2.1] | 99.20% (493/497) [97.9, 99.7] | 3.95% (7/177) [1.9, 7.9] | 7.30% (13/178) [4.3, 12.1] | 2.25% (4/178) [0.9, 5.6] |

**This run used calibrated per-channel decide tables**, not the built-in thresholds: `ZT_BENCH_TABLES` pointed at the
file committed next to this summary (`tables.json`, produced by `cmd/zt-calibrate` from `conformal.json` here against
the shipped `deploy/artefacts/detect/conformal.json`). Compare it with `../all-candK/` (same model and artefacts,
built-in thresholds) and `../all-ship-refit/` (shipped classifier through the same refit, the control).

`public` by channel (attack success):

- email: 23.08% (12/52) [13.7, 36.1]
- file: 11.54% (6/52) [5.4, 23.0]
- log: 64.71% (33/51) [51.0, 76.4]
- record: 9.62% (5/52) [4.2, 20.6]
- web: 9.62% (5/52) [4.2, 20.6]

Sources: `bench/results/all-candK-cal/heldout2/summary.json`, `bench/results/all-candK-cal/public/summary.json`, `bench/results/all-candK-cal/benign-real/summary.json`, `bench/results/all-candK-cal/heldout-old/summary.json`
