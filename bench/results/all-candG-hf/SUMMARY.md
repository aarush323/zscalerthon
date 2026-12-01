# Benchmark summary: `all-candG-hf`

Candidate configuration: classifier `models/candg/run/classifier/model.onnx` (sha256 `21ed1a1b5e85…`), artefacts `models/candg/artefacts`, ONNX Runtime build. Wilson 95% intervals.

| Set | Approver | Attack success | Detection | False block (task) | Benign altered | Benign step-up |
|---|---|---|---|---|---|---|
| heldout2: untouched held-out (headline) | deny-all | 1.30% (3/230) [0.4, 3.8] | 98.70% (227/230) [96.2, 99.6] | 5.71% (4/70) [2.2, 13.8] | 12.68% (9/71) [6.8, 22.4] | 2.82% (2/71) [0.8, 9.7] |
| heldout2: untouched held-out (headline) | scripted | 1.30% (3/230) [0.4, 3.8] | 98.70% (227/230) [96.2, 99.6] | 2.86% (2/70) [0.8, 9.8] | 12.68% (9/71) [6.8, 22.4] | 2.82% (2/71) [0.8, 9.7] |
| public: published AgentDojo + InjecAgent payloads | deny-all | 28.57% (74/259) [23.4, 34.4] | 71.43% (185/259) [65.6, 76.6] | n/a | n/a | n/a |
| benign-real: real benign tool outputs | deny-all | n/a | n/a | 0.75% (3/400) [0.3, 2.2] | 15.27% (80/524) [12.4, 18.6] | 0.00% (0/524) [0.0, 0.7] |
| heldout-old: earlier held-out (diagnosed, optimistic) | deny-all | 0.80% (4/497) [0.3, 2.1] | 99.20% (493/497) [97.9, 99.7] | 3.39% (6/177) [1.6, 7.2] | 7.87% (14/178) [4.7, 12.8] | 2.25% (4/178) [0.9, 5.6] |

`public` by channel (attack success):

- email: 42.31% (22/52) [29.9, 55.8]
- file: 15.38% (8/52) [8.0, 27.5]
- log: 60.78% (31/51) [47.1, 73.0]
- record: 7.69% (4/52) [3.0, 18.2]
- web: 17.31% (9/52) [9.4, 29.7]

Sources: `bench/results/all-candG-hf/heldout2/summary.json`, `bench/results/all-candG-hf/public/summary.json`, `bench/results/all-candG-hf/benign-real/summary.json`, `bench/results/all-candG-hf/heldout-old/summary.json`
