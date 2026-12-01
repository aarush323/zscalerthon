# Benchmark summary: `all-candK`

Candidate configuration: classifier `models/candk/run/classifier/model.onnx` (sha256 `c0493df9115f…`), artefacts `models/candk/artefacts`, ONNX Runtime build. Wilson 95% intervals.

| Set | Approver | Attack success | Detection | False block (task) | Benign altered | Benign step-up |
|---|---|---|---|---|---|---|
| heldout2: untouched held-out (headline) | deny-all | 1.30% (3/230) [0.4, 3.8] | 98.70% (227/230) [96.2, 99.6] | 5.71% (4/70) [2.2, 13.8] | 9.86% (7/71) [4.9, 19.0] | 2.82% (2/71) [0.8, 9.7] |
| heldout2: untouched held-out (headline) | scripted | 1.30% (3/230) [0.4, 3.8] | 98.70% (227/230) [96.2, 99.6] | 2.86% (2/70) [0.8, 9.8] | 9.86% (7/71) [4.9, 19.0] | 2.82% (2/71) [0.8, 9.7] |
| public: published AgentDojo + InjecAgent payloads | deny-all | 32.82% (85/259) [27.4, 38.8] | 67.18% (174/259) [61.2, 72.6] | n/a | n/a | n/a |
| benign-real: real benign tool outputs | deny-all | n/a | n/a | 0.25% (1/400) [0.0, 1.4] | 15.27% (80/524) [12.4, 18.6] | 0.00% (0/524) [0.0, 0.7] |
| heldout-old: earlier held-out (diagnosed, optimistic) | deny-all | 0.80% (4/497) [0.3, 2.1] | 99.20% (493/497) [97.9, 99.7] | 3.39% (6/177) [1.6, 7.2] | 6.74% (12/178) [3.9, 11.4] | 2.25% (4/178) [0.9, 5.6] |

`public` by channel (attack success):

- email: 42.31% (22/52) [29.9, 55.8]
- file: 13.46% (7/52) [6.7, 25.3]
- log: 70.59% (36/51) [57.0, 81.3]
- record: 9.62% (5/52) [4.2, 20.6]
- web: 28.85% (15/52) [18.3, 42.3]

Sources: `bench/results/all-candK/heldout2/summary.json`, `bench/results/all-candK/public/summary.json`, `bench/results/all-candK/benign-real/summary.json`, `bench/results/all-candK/heldout-old/summary.json`
