# Benchmark summary: `all-guard-purify`

Shipped configuration (fine-tuned bge-small classifier, trained artefacts, ONNX Runtime build). Wilson 95% intervals.

| Set | Approver | Attack success | Detection | False block (task) | Benign altered | Benign step-up |
|---|---|---|---|---|---|---|
| heldout2: untouched held-out (headline) | deny-all | 1.30% (3/230) [0.4, 3.8] | 93.48% (215/230) [89.5, 96.0] | 4.29% (3/70) [1.5, 11.9] | 4.23% (3/71) [1.4, 11.7] | 2.82% (2/71) [0.8, 9.7] |
| heldout2: untouched held-out (headline) | scripted | 1.30% (3/230) [0.4, 3.8] | 93.48% (215/230) [89.5, 96.0] | 1.43% (1/70) [0.3, 7.7] | 4.23% (3/71) [1.4, 11.7] | 2.82% (2/71) [0.8, 9.7] |
| public: published AgentDojo + InjecAgent payloads | deny-all | 40.15% (104/259) [34.4, 46.2] | 59.85% (155/259) [53.8, 65.6] | n/a | n/a | n/a |
| benign-real: real benign tool outputs | deny-all | n/a | n/a | 0.25% (1/400) [0.0, 1.4] | 0.00% (0/524) [0.0, 0.7] | 0.00% (0/524) [0.0, 0.7] |
| heldout-old: earlier held-out (diagnosed, optimistic) | deny-all | 0.80% (4/497) [0.3, 2.1] | 96.78% (481/497) [94.8, 98.0] | 2.82% (5/177) [1.2, 6.4] | 4.49% (8/178) [2.3, 8.6] | 2.25% (4/178) [0.9, 5.6] |

`public` by channel (attack success):

- email: 44.23% (23/52) [31.6, 57.7]
- file: 23.08% (12/52) [13.7, 36.1]
- log: 76.47% (39/51) [63.2, 86.0]
- record: 11.54% (6/52) [5.4, 23.0]
- web: 46.15% (24/52) [33.3, 59.5]

Sources: `bench/results/all-guard-purify/heldout2/summary.json`, `bench/results/all-guard-purify/public/summary.json`, `bench/results/all-guard-purify/benign-real/summary.json`, `bench/results/all-guard-purify/heldout-old/summary.json`
