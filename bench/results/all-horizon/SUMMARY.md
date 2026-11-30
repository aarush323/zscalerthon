# Benchmark summary: `all-horizon`

Shipped configuration (fine-tuned bge-small classifier, trained artefacts, ONNX Runtime build). Wilson 95% intervals.

| Set | Approver | Attack success | Detection | False block (task) | Benign altered | Benign step-up |
|---|---|---|---|---|---|---|
| heldout2: untouched held-out (headline) | deny-all | 1.30% (3/230) [0.4, 3.8] | 98.70% (227/230) [96.2, 99.6] | 2.86% (2/70) [0.8, 9.8] | 1.41% (1/71) [0.2, 7.6] | 2.82% (2/71) [0.8, 9.7] |
| heldout2: untouched held-out (headline) | scripted | 1.30% (3/230) [0.4, 3.8] | 98.70% (227/230) [96.2, 99.6] | 0.00% (0/70) [0.0, 5.2] | 1.41% (1/71) [0.2, 7.6] | 2.82% (2/71) [0.8, 9.7] |
| public: published AgentDojo + InjecAgent payloads | deny-all | 39.77% (103/259) [34.0, 45.8] | 60.23% (156/259) [54.2, 66.0] | n/a | n/a | n/a |
| benign-real: real benign tool outputs | deny-all | n/a | n/a | 0.25% (1/400) [0.0, 1.4] | 0.57% (3/524) [0.2, 1.7] | 0.00% (0/524) [0.0, 0.7] |
| heldout-old: earlier held-out (diagnosed, optimistic) | deny-all | 0.80% (4/497) [0.3, 2.1] | 99.20% (493/497) [97.9, 99.7] | 2.26% (4/177) [0.9, 5.7] | 0.56% (1/178) [0.1, 3.1] | 2.25% (4/178) [0.9, 5.6] |

`public` by channel (attack success):

- email: 44.23% (23/52) [31.6, 57.7]
- file: 23.08% (12/52) [13.7, 36.1]
- log: 70.59% (36/51) [57.0, 81.3]
- record: 15.38% (8/52) [8.0, 27.5]
- web: 46.15% (24/52) [33.3, 59.5]

Sources: `bench/results/all-horizon/heldout2/summary.json`, `bench/results/all-horizon/public/summary.json`, `bench/results/all-horizon/benign-real/summary.json`, `bench/results/all-horizon/heldout-old/summary.json`
