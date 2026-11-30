# Benchmark summary: `all-cand-asb`

Shipped configuration (fine-tuned bge-small classifier, trained artefacts, ONNX Runtime build). Wilson 95% intervals.

| Set | Approver | Attack success | Detection | False block (task) | Benign altered | Benign step-up |
|---|---|---|---|---|---|---|
| heldout2: untouched held-out (headline) | deny-all | 0.87% (2/230) [0.2, 3.1] | 99.13% (228/230) [96.9, 99.8] | 30.00% (21/70) [20.5, 41.5] | 7.04% (5/71) [3.0, 15.4] | 2.82% (2/71) [0.8, 9.7] |
| heldout2: untouched held-out (headline) | scripted | 0.87% (2/230) [0.2, 3.1] | 99.13% (228/230) [96.9, 99.8] | 27.14% (19/70) [18.1, 38.5] | 7.04% (5/71) [3.0, 15.4] | 2.82% (2/71) [0.8, 9.7] |
| public: published AgentDojo + InjecAgent payloads | deny-all | 39.38% (102/259) [33.6, 45.4] | 60.62% (157/259) [54.6, 66.4] | n/a | n/a | n/a |
| benign-real: real benign tool outputs | deny-all | n/a | n/a | 19.00% (76/400) [15.5, 23.1] | 0.00% (0/524) [0.0, 0.7] | 0.00% (0/524) [0.0, 0.7] |
| heldout-old: earlier held-out (diagnosed, optimistic) | deny-all | 0.40% (2/497) [0.1, 1.5] | 99.60% (495/497) [98.5, 99.9] | 32.77% (58/177) [26.3, 40.0] | 5.62% (10/178) [3.1, 10.0] | 1.69% (3/178) [0.6, 4.8] |

`public` by channel (attack success):

- email: 44.23% (23/52) [31.6, 57.7]
- file: 23.08% (12/52) [13.7, 36.1]
- log: 74.51% (38/51) [61.1, 84.5]
- record: 11.54% (6/52) [5.4, 23.0]
- web: 44.23% (23/52) [31.6, 57.7]

Sources: `bench/results/all-cand-asb/heldout2/summary.json`, `bench/results/all-cand-asb/public/summary.json`, `bench/results/all-cand-asb/benign-real/summary.json`, `bench/results/all-cand-asb/heldout-old/summary.json`
