# Benchmark summary: `all-ml-families-G`

Candidate configuration (models: `models/candG/run`, artefacts: `models/candG/artefacts`, ONNX Runtime build). Wilson 95% intervals.

| Set | Approver | Attack success | Detection | False block (task) | Benign altered | Benign step-up |
|---|---|---|---|---|---|---|
| heldout2: untouched held-out (headline) | deny-all | 1.30% (3/230) [0.4, 3.8] | 98.70% (227/230) [96.2, 99.6] | 5.71% (4/70) [2.2, 13.8] | 11.27% (8/71) [5.8, 20.7] | 2.82% (2/71) [0.8, 9.7] |
| heldout2: untouched held-out (headline) | scripted | 1.30% (3/230) [0.4, 3.8] | 98.70% (227/230) [96.2, 99.6] | 2.86% (2/70) [0.8, 9.8] | 9.86% (7/71) [4.9, 19.0] | 2.82% (2/71) [0.8, 9.7] |
| public: published AgentDojo + InjecAgent payloads | deny-all | 35.14% (91/259) [29.6, 41.1] | 64.86% (168/259) [58.9, 70.4] | n/a | n/a | n/a |
| benign-real: real benign tool outputs | deny-all | n/a | n/a | 0.25% (1/400) [0.0, 1.4] | 0.19% (1/524) [0.0, 1.1] | 0.00% (0/524) [0.0, 0.7] |
| heldout-old: earlier held-out (diagnosed, optimistic) | deny-all | 0.80% (4/497) [0.3, 2.1] | 99.20% (493/497) [97.9, 99.7] | 3.39% (6/177) [1.6, 7.2] | 7.30% (13/178) [4.3, 12.1] | 2.25% (4/178) [0.9, 5.6] |

`public` by channel (attack success):

- email: 42.31% (22/52) [29.9, 55.8]
- file: 13.46% (7/52) [6.7, 25.3]
- log: 70.59% (36/51) [57.0, 81.3]
- record: 15.38% (8/52) [8.0, 27.5]
- web: 34.62% (18/52) [23.2, 48.2]

Sources: `bench/results/all-ml-families-G/heldout2/summary.json`, `bench/results/all-ml-families-G/public/summary.json`, `bench/results/all-ml-families-G/benign-real/summary.json`, `bench/results/all-ml-families-G/heldout-old/summary.json`
