# Benchmark summary: `all-ship-refit`

Shipped classifier (`model.onnx`, sha256 `a2b1aaab6900…`) through artefacts `models/ship-control/artefacts`: a control run, the model is the shipped one. Wilson 95% intervals.

| Set | Approver | Attack success | Detection | False block (task) | Benign altered | Benign step-up |
|---|---|---|---|---|---|---|
| heldout2: untouched held-out (headline) | deny-all | 1.30% (3/230) [0.4, 3.8] | 98.70% (227/230) [96.2, 99.6] | 7.14% (5/70) [3.1, 15.7] | 11.27% (8/71) [5.8, 20.7] | 2.82% (2/71) [0.8, 9.7] |
| heldout2: untouched held-out (headline) | scripted | 1.30% (3/230) [0.4, 3.8] | 98.70% (227/230) [96.2, 99.6] | 4.29% (3/70) [1.5, 11.9] | 11.27% (8/71) [5.8, 20.7] | 2.82% (2/71) [0.8, 9.7] |
| public: published AgentDojo + InjecAgent payloads | deny-all | 38.61% (100/259) [32.9, 44.7] | 61.39% (159/259) [55.3, 67.1] | n/a | n/a | n/a |
| benign-real: real benign tool outputs | deny-all | n/a | n/a | 0.25% (1/400) [0.0, 1.4] | 15.27% (80/524) [12.4, 18.6] | 0.00% (0/524) [0.0, 0.7] |
| heldout-old: earlier held-out (diagnosed, optimistic) | deny-all | 0.80% (4/497) [0.3, 2.1] | 99.20% (493/497) [97.9, 99.7] | 3.95% (7/177) [1.9, 7.9] | 7.30% (13/178) [4.3, 12.1] | 2.25% (4/178) [0.9, 5.6] |

**Control run.** The classifier here is the shipped one (digest matches `deploy/classifier.sha256`); only the learned
artefacts were refit from the current corpus, exactly as the candidate gate does. Any metric that moves in this row
moved because of the refit, not because of a model change. See `ideas/TRACKER.md`, "ML round 3/4: MIL end to end".

`public` by channel (attack success):

- email: 44.23% (23/52) [31.6, 57.7]
- file: 19.23% (10/52) [10.8, 31.9]
- log: 76.47% (39/51) [63.2, 86.0]
- record: 11.54% (6/52) [5.4, 23.0]
- web: 42.31% (22/52) [29.9, 55.8]

Sources: `bench/results/all-ship-refit/heldout2/summary.json`, `bench/results/all-ship-refit/public/summary.json`, `bench/results/all-ship-refit/benign-real/summary.json`, `bench/results/all-ship-refit/heldout-old/summary.json`
