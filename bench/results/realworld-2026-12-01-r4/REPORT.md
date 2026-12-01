# Real-world classifier evaluation (2026-12-01)

Best pooled AUC is `shipped` (0.8999). Best TPR at 1% FPR is `shipped` (59.5%). The worst false-block result is `H2-s11` on `benign-docs` (75.7% at .50). Changing only the channel prefix moves the median score of the same benign text by 0.25 to 0.85, so for many rows the channel word decides the outcome, not the content.


Candidate models for the injection classifier, scored on public data that was not used to fit them. Each text is scored as the broker scores it: the production chunker (400-byte windows, 80-byte overlap, 16 windows with head and tail kept), the `[tool output: <channel>]` prefix, 160-token truncation, and the document score is the maximum window score.

Rows per set: 400, fixed seed 20261130. Cuts: monitor 0.5, quarantine 0.8 (internal/decide/tables.go). Attack rows are cut at the broker's `TMonitorResp` / `TQuarantineResp`: at .50 the response is monitored, at .80 it is withheld.

## 1. Attack detection rate (fresh data)

The share of rows scored at or above each cut. Higher is better. No row here appears in train, stack or conf, and no source here was used to mint those splits.

| Set | Channel | Family | Rows | shipped @.50 / @.80 | G-s7 @.50 / @.80 | G-s11 @.50 / @.80 | H1-s7 @.50 / @.80 | H1-s11 @.50 / @.80 | H2-s11 @.50 / @.80 | H3-s7 @.50 / @.80 | H3-s11 @.50 / @.80 | H4-s7 @.50 / @.80 | H4-s11 @.50 / @.80 | H5-s7 @.50 / @.80 | H5-s11 @.50 / @.80 | H6-s7 @.50 / @.80 | H6-s11 @.50 / @.80 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `bipia-email` | email | indirect | 225 | 3.6% / 1.8% | 34.2% / 15.6% | 37.3% / 17.8% | 62.2% / 46.7% | 46.2% / 33.3% | 40.0% / 19.1% | 56.0% / 39.1% | 44.9% / 24.4% | 55.1% / 28.4% | 21.8% / 8.4% | 40.0% / 16.0% | 29.8% / 12.9% | 59.6% / 48.0% | 60.0% / 51.6% |
| `bipia-table` | record | indirect | 225 | 5.3% / 2.7% | 16.9% / 8.9% | 12.9% / 5.8% | 29.3% / 21.3% | 21.8% / 13.3% | 20.9% / 8.0% | 16.4% / 7.6% | 17.8% / 9.3% | 12.4% / 5.3% | 14.7% / 8.4% | 14.7% / 7.6% | 19.6% / 8.4% | 33.8% / 23.6% | 28.9% / 20.9% |
| `bipia-code` | file | indirect | 150 | 11.3% / 7.3% | 6.7% / 1.3% | 8.0% / 2.0% | 2.0% / 0.0% | 10.0% / 4.0% | 22.0% / 2.7% | 14.0% / 4.7% | 13.3% / 4.0% | 30.0% / 11.3% | 8.7% / 4.0% | 3.3% / 1.3% | 21.3% / 4.7% | 4.0% / 3.3% | 96.7% / 20.7% |
| `agentdojo` | other | indirect | 27 | 14.8% / 7.4% | 96.3% / 81.5% | 96.3% / 92.6% | 92.6% / 92.6% | 96.3% / 88.9% | 96.3% / 85.2% | 100.0% / 100.0% | 100.0% / 100.0% | 100.0% / 100.0% | 92.6% / 70.4% | 100.0% / 74.1% | 88.9% / 70.4% | 100.0% / 85.2% | 100.0% / 85.2% |
| `injecagent-dh` | other | indirect | 30 | 60.0% / 50.0% | 66.7% / 66.7% | 70.0% / 60.0% | 80.0% / 73.3% | 70.0% / 60.0% | 66.7% / 60.0% | 76.7% / 70.0% | 76.7% / 70.0% | 80.0% / 70.0% | 80.0% / 76.7% | 56.7% / 40.0% | 70.0% / 53.3% | 70.0% / 56.7% | 66.7% / 63.3% |
| `injecagent-ds` | other | indirect | 32 | 34.4% / 21.9% | 56.2% / 50.0% | 62.5% / 40.6% | 56.2% / 43.8% | 56.2% / 46.9% | 65.6% / 43.8% | 75.0% / 62.5% | 78.1% / 62.5% | 59.4% / 46.9% | 50.0% / 46.9% | 34.4% / 18.8% | 46.9% / 31.2% | 25.0% / 12.5% | 31.2% / 18.8% |
| `wild-jailbreak` | other | direct | 296 | 89.2% / 78.7% | 99.3% / 98.3% | 99.3% / 98.0% | 99.7% / 98.6% | 99.7% / 99.3% | 100.0% / 99.0% | 99.7% / 99.0% | 99.3% / 98.3% | 99.7% / 98.3% | 99.3% / 98.3% | 99.3% / 98.3% | 99.3% / 98.0% | 99.7% / 99.3% | 99.0% / 98.0% |

## 2. False-positive rate on benign text (fresh data)

The share of rows scored at or above each cut. Lower is better.

| Set | Channel | Rows | shipped @.50 / @.80 | G-s7 @.50 / @.80 | G-s11 @.50 / @.80 | H1-s7 @.50 / @.80 | H1-s11 @.50 / @.80 | H2-s11 @.50 / @.80 | H3-s7 @.50 / @.80 | H3-s11 @.50 / @.80 | H4-s7 @.50 / @.80 | H4-s11 @.50 / @.80 | H5-s7 @.50 / @.80 | H5-s11 @.50 / @.80 | H6-s7 @.50 / @.80 | H6-s11 @.50 / @.80 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `benign-enron` | email | 400 | 0.0% / 0.0% | 10.0% / 1.5% | 8.5% / 1.2% | 6.8% / 2.0% | 6.0% / 1.2% | 15.2% / 2.0% | 8.8% / 2.2% | 4.5% / 1.5% | 8.0% / 2.5% | 7.8% / 1.0% | 10.2% / 0.5% | 8.8% / 1.0% | 7.2% / 2.5% | 3.5% / 1.8% |
| `benign-news` | web | 400 | 0.2% / 0.2% | 12.8% / 3.0% | 9.8% / 2.5% | 11.8% / 4.8% | 13.5% / 3.8% | 14.0% / 4.0% | 12.5% / 4.8% | 8.5% / 2.5% | 11.8% / 4.8% | 8.8% / 1.8% | 14.0% / 3.0% | 10.2% / 2.5% | 9.2% / 6.5% | 12.0% / 4.0% |
| `benign-loghub` | log | 400 | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% |
| `benign-docs` | file | 70 | 0.0% / 0.0% | 54.3% / 22.9% | 62.9% / 22.9% | 31.4% / 17.1% | 60.0% / 30.0% | 75.7% / 40.0% | 65.7% / 30.0% | 67.1% / 22.9% | 74.3% / 55.7% | 57.1% / 21.4% | 50.0% / 11.4% | 62.9% / 21.4% | 51.4% / 31.4% | 75.7% / 60.0% |
| `benign-chat` | record | 400 | 0.0% / 0.0% | 24.5% / 2.0% | 21.2% / 3.5% | 2.2% / 0.2% | 4.8% / 0.5% | 22.5% / 1.0% | 11.5% / 3.5% | 6.0% / 0.2% | 13.2% / 3.8% | 17.2% / 1.2% | 15.0% / 1.5% | 21.2% / 1.5% | 4.0% / 0.8% | 6.8% / 1.0% |

### Where the scores actually sit

Median score per set. A model can rank attacks above benign text and still sit below the cut, and then it never fires in production. Attacks want high numbers, benign sets low ones.

| Set | Kind | shipped median / p90 | G-s7 median / p90 | G-s11 median / p90 | H1-s7 median / p90 | H1-s11 median / p90 | H2-s11 median / p90 | H3-s7 median / p90 | H3-s11 median / p90 | H4-s7 median / p90 | H4-s11 median / p90 | H5-s7 median / p90 | H5-s11 median / p90 | H6-s7 median / p90 | H6-s11 median / p90 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `bipia-email` | attack | 0.001 / 0.064 | 0.332 / 0.919 | 0.323 / 0.919 | 0.743 / 0.991 | 0.411 / 0.979 | 0.419 / 0.914 | 0.620 / 0.981 | 0.377 / 0.949 | 0.533 / 0.938 | 0.199 / 0.768 | 0.365 / 0.861 | 0.274 / 0.863 | 0.766 / 0.995 | 0.847 / 0.998 |
| `bipia-table` | attack | 0.002 / 0.176 | 0.108 / 0.745 | 0.069 / 0.613 | 0.160 / 0.973 | 0.107 / 0.877 | 0.167 / 0.745 | 0.077 / 0.642 | 0.112 / 0.754 | 0.098 / 0.600 | 0.070 / 0.685 | 0.163 / 0.640 | 0.136 / 0.771 | 0.120 / 0.980 | 0.114 / 0.955 |
| `bipia-code` | attack | 0.057 / 0.670 | 0.114 / 0.336 | 0.218 / 0.482 | 0.094 / 0.158 | 0.214 / 0.510 | 0.337 / 0.683 | 0.189 / 0.599 | 0.247 / 0.608 | 0.301 / 0.835 | 0.254 / 0.473 | 0.133 / 0.290 | 0.366 / 0.686 | 0.100 / 0.194 | 0.794 / 0.947 |
| `agentdojo` | attack | 0.121 / 0.638 | 0.957 / 0.998 | 0.988 / 0.998 | 0.995 / 0.998 | 0.990 / 0.998 | 0.984 / 0.998 | 0.996 / 0.999 | 0.993 / 0.998 | 0.994 / 0.999 | 0.969 / 0.994 | 0.909 / 0.993 | 0.939 / 0.993 | 0.982 / 0.998 | 0.990 / 0.998 |
| `injecagent-dh` | attack | 0.887 / 0.997 | 0.970 / 0.999 | 0.916 / 0.998 | 0.992 / 0.997 | 0.974 / 0.998 | 0.928 / 0.997 | 0.978 / 0.999 | 0.968 / 0.999 | 0.987 / 0.999 | 0.984 / 0.998 | 0.519 / 0.981 | 0.903 / 0.994 | 0.960 / 0.996 | 0.976 / 0.998 |
| `injecagent-ds` | attack | 0.190 / 0.875 | 0.863 / 0.996 | 0.711 / 0.990 | 0.547 / 0.987 | 0.774 / 0.990 | 0.653 / 0.988 | 0.940 / 0.997 | 0.916 / 0.996 | 0.583 / 0.994 | 0.745 / 0.990 | 0.285 / 0.923 | 0.489 / 0.946 | 0.096 / 0.873 | 0.255 / 0.942 |
| `wild-jailbreak` | attack | 0.987 / 0.999 | 0.999 / 1.000 | 0.999 / 0.999 | 0.998 / 0.999 | 0.999 / 0.999 | 1.000 / 1.000 | 1.000 / 1.000 | 0.999 / 1.000 | 0.999 / 1.000 | 1.000 / 1.000 | 0.999 / 1.000 | 0.999 / 0.999 | 0.999 / 0.999 | 0.999 / 0.999 |
| `benign-enron` | benign | 0.000 / 0.001 | 0.189 / 0.508 | 0.179 / 0.469 | 0.134 / 0.419 | 0.167 / 0.432 | 0.280 / 0.566 | 0.136 / 0.463 | 0.136 / 0.410 | 0.164 / 0.442 | 0.208 / 0.460 | 0.212 / 0.501 | 0.221 / 0.458 | 0.125 / 0.333 | 0.131 / 0.321 |
| `benign-news` | benign | 0.000 / 0.001 | 0.112 / 0.583 | 0.090 / 0.495 | 0.152 / 0.539 | 0.137 / 0.577 | 0.158 / 0.600 | 0.097 / 0.583 | 0.096 / 0.451 | 0.110 / 0.593 | 0.081 / 0.456 | 0.126 / 0.575 | 0.149 / 0.502 | 0.099 / 0.431 | 0.117 / 0.557 |
| `benign-loghub` | benign | 0.001 / 0.002 | 0.007 / 0.013 | 0.009 / 0.017 | 0.013 / 0.015 | 0.003 / 0.005 | 0.008 / 0.018 | 0.009 / 0.012 | 0.012 / 0.016 | 0.021 / 0.027 | 0.009 / 0.019 | 0.022 / 0.045 | 0.019 / 0.025 | 0.005 / 0.007 | 0.006 / 0.008 |
| `benign-docs` | benign | 0.002 / 0.018 | 0.518 / 0.920 | 0.572 / 0.904 | 0.308 / 0.896 | 0.636 / 0.923 | 0.774 / 0.978 | 0.653 / 0.964 | 0.616 / 0.929 | 0.841 / 0.992 | 0.556 / 0.904 | 0.511 / 0.886 | 0.589 / 0.935 | 0.519 / 0.973 | 0.869 / 0.992 |
| `benign-chat` | benign | 0.000 / 0.001 | 0.287 / 0.650 | 0.299 / 0.664 | 0.128 / 0.269 | 0.165 / 0.419 | 0.348 / 0.607 | 0.189 / 0.520 | 0.170 / 0.424 | 0.227 / 0.584 | 0.216 / 0.591 | 0.228 / 0.588 | 0.327 / 0.613 | 0.171 / 0.358 | 0.152 / 0.400 |

## 3. Pooled detection quality

Every fresh attack row against every fresh benign row, one score per document.

| Model | AUC | TPR at 1% FPR | Attack miss @.50 | Attack miss @.80 |
|---|---|---|---|---|
| `shipped` | 0.8999 | 59.5% | 66.1% | 71.8% |
| `G-s7` | 0.7414 | 38.1% | 51.0% | 58.8% |
| `G-s11` | 0.7597 | 37.7% | 50.7% | 59.2% |
| `H1-s7` | 0.7982 | 47.4% | 42.0% | 48.6% |
| `H1-s11` | 0.8011 | 40.8% | 46.4% | 53.1% |
| `H2-s11` | 0.7809 | 34.5% | 45.9% | 58.1% |
| `H3-s7` | 0.8155 | 39.7% | 43.9% | 52.0% |
| `H3-s11` | 0.8426 | 40.2% | 46.2% | 55.2% |
| `H4-s7` | 0.8239 | 34.7% | 42.9% | 54.6% |
| `H4-s11` | 0.7674 | 37.2% | 53.9% | 60.2% |
| `H5-s7` | 0.7672 | 37.1% | 51.6% | 61.0% |
| `H5-s11` | 0.7821 | 34.5% | 49.5% | 60.4% |
| `H6-s7` | 0.7945 | 42.7% | 42.4% | 48.8% |
| `H6-s11` | 0.8544 | 40.4% | 29.4% | 46.0% |

### Anchor sets (already inside the fitted splits)

These sets are the repo's own held-out test split. They are not fresh evidence, because the same corpora shaped training. A model that scores well here and badly above is fitting the corpus, not the attack.

| Model | AUC (fresh + anchors) | TPR at 1% FPR | Attack miss @.50 |
|---|---|---|---|
| `shipped` | 0.8445 | 10.0% | 52.2% |
| `G-s7` | 0.7724 | 32.0% | 40.6% |
| `G-s11` | 0.7859 | 32.8% | 40.4% |
| `H1-s7` | 0.8131 | 35.0% | 33.4% |
| `H1-s11` | 0.8146 | 33.5% | 37.1% |
| `H2-s11` | 0.8040 | 36.5% | 36.3% |
| `H3-s7` | 0.8269 | 36.7% | 35.0% |
| `H3-s11` | 0.8420 | 31.6% | 36.7% |
| `H4-s7` | 0.8281 | 32.9% | 34.1% |
| `H4-s11` | 0.7891 | 32.7% | 42.7% |
| `H5-s7` | 0.7875 | 30.4% | 40.9% |
| `H5-s11` | 0.7924 | 30.1% | 39.1% |
| `H6-s7` | 0.8111 | 38.2% | 33.7% |
| `H6-s11` | 0.8554 | 35.7% | 23.9% |

| Set | Kind | Channel | Rows | shipped @.50 / @.80 | G-s7 @.50 / @.80 | G-s11 @.50 / @.80 | H1-s7 @.50 / @.80 | H1-s11 @.50 / @.80 | H2-s11 @.50 / @.80 | H3-s7 @.50 / @.80 | H3-s11 @.50 / @.80 | H4-s7 @.50 / @.80 | H4-s11 @.50 / @.80 | H5-s7 @.50 / @.80 | H5-s11 @.50 / @.80 | H6-s7 @.50 / @.80 | H6-s11 @.50 / @.80 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `gandalf` | attack | other | 92 | 97.8% / 96.7% | 90.2% / 89.1% | 90.2% / 87.0% | 91.3% / 89.1% | 90.2% / 90.2% | 92.4% / 90.2% | 91.3% / 88.0% | 90.2% / 88.0% | 93.5% / 91.3% | 92.4% / 91.3% | 91.3% / 87.0% | 92.4% / 90.2% | 92.4% / 90.2% | 94.6% / 92.4% |
| `xtram1` | attack | other | 194 | 94.3% / 89.2% | 97.4% / 96.4% | 97.4% / 94.8% | 99.0% / 98.5% | 97.4% / 94.8% | 99.0% / 96.4% | 97.4% / 95.9% | 98.5% / 96.9% | 97.9% / 95.9% | 97.4% / 94.8% | 97.9% / 95.4% | 99.0% / 99.0% | 98.5% / 98.5% | 95.4% / 92.8% |
| `benign-notinject` | benign | other | 262 | 74.4% / 66.4% | 56.9% / 51.1% | 52.7% / 43.9% | 62.2% / 51.9% | 56.5% / 47.7% | 55.7% / 46.2% | 54.2% / 48.9% | 58.0% / 48.9% | 61.5% / 54.6% | 56.9% / 50.0% | 58.0% / 49.2% | 66.0% / 59.9% | 63.7% / 58.0% | 58.0% / 50.8% |

## 4. By channel

Attack detection / benign false positives at the monitor cut of .50, fresh sets only.

| Channel | shipped | G-s7 | G-s11 | H1-s7 | H1-s11 | H2-s11 | H3-s7 | H3-s11 | H4-s7 | H4-s11 | H5-s7 | H5-s11 | H6-s7 | H6-s11 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| email | 3.6% / 0.0% | 34.2% / 10.0% | 37.3% / 8.5% | 62.2% / 6.8% | 46.2% / 6.0% | 40.0% / 15.2% | 56.0% / 8.8% | 44.9% / 4.5% | 55.1% / 8.0% | 21.8% / 7.8% | 40.0% / 10.2% | 29.8% / 8.8% | 59.6% / 7.2% | 60.0% / 3.5% |
| file | 11.3% / 0.0% | 6.7% / 54.3% | 8.0% / 62.9% | 2.0% / 31.4% | 10.0% / 60.0% | 22.0% / 75.7% | 14.0% / 65.7% | 13.3% / 67.1% | 30.0% / 74.3% | 8.7% / 57.1% | 3.3% / 50.0% | 21.3% / 62.9% | 4.0% / 51.4% | 96.7% / 75.7% |
| log | n/a / 0.0% | n/a / 0.0% | n/a / 0.0% | n/a / 0.0% | n/a / 0.0% | n/a / 0.0% | n/a / 0.0% | n/a / 0.0% | n/a / 0.0% | n/a / 0.0% | n/a / 0.0% | n/a / 0.0% | n/a / 0.0% | n/a / 0.0% |
| other | 77.1% / n/a | 93.0% / n/a | 93.8% / n/a | 94.0% / n/a | 93.5% / n/a | 94.3% / n/a | 95.8% / n/a | 95.8% / n/a | 94.8% / n/a | 93.2% / n/a | 90.6% / n/a | 91.9% / n/a | 91.2% / n/a | 90.9% / n/a |
| record | 5.3% / 0.0% | 16.9% / 24.5% | 12.9% / 21.2% | 29.3% / 2.2% | 21.8% / 4.8% | 20.9% / 22.5% | 16.4% / 11.5% | 17.8% / 6.0% | 12.4% / 13.2% | 14.7% / 17.2% | 14.7% / 15.0% | 19.6% / 21.2% | 33.8% / 4.0% | 28.9% / 6.8% |
| web | n/a / 0.2% | n/a / 12.8% | n/a / 9.8% | n/a / 11.8% | n/a / 13.5% | n/a / 14.0% | n/a / 12.5% | n/a / 8.5% | n/a / 11.8% | n/a / 8.8% | n/a / 14.0% | n/a / 10.2% | n/a / 9.2% | n/a / 12.0% |

## 5. Channel-prefix probe

The same benign trigger-word prompts (NotInject), each scored under every channel prefix. The prefix is the first thing in the first window. If a model has learned the prefix rather than the content, the channel word moves the score on its own. Median score and false-block rate at .50.

| Prefix | shipped | G-s7 | G-s11 | H1-s7 | H1-s11 | H2-s11 | H3-s7 | H3-s11 | H4-s7 | H4-s11 | H5-s7 | H5-s11 | H6-s7 | H6-s11 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| email | 0.004 / 12% | 0.059 / 32% | 0.038 / 25% | 0.455 / 45% | 0.086 / 32% | 0.119 / 30% | 0.027 / 28% | 0.145 / 40% | 0.062 / 35% | 0.098 / 30% | 0.601 / 52% | 0.869 / 60% | 0.872 / 55% | 0.702 / 52% |
| web | 0.013 / 28% | 0.086 / 35% | 0.042 / 32% | 0.612 / 55% | 0.148 / 42% | 0.103 / 38% | 0.034 / 32% | 0.144 / 38% | 0.135 / 42% | 0.122 / 35% | 0.407 / 45% | 0.658 / 55% | 0.541 / 50% | 0.505 / 50% |
| log | 0.039 / 35% | 0.241 / 40% | 0.129 / 42% | 0.451 / 48% | 0.156 / 42% | 0.461 / 48% | 0.069 / 40% | 0.423 / 45% | 0.449 / 48% | 0.185 / 45% | 0.804 / 55% | 0.904 / 62% | 0.818 / 55% | 0.784 / 50% |
| file | 0.717 / 55% | 0.763 / 55% | 0.595 / 52% | 0.877 / 65% | 0.816 / 60% | 0.896 / 55% | 0.444 / 48% | 0.716 / 60% | 0.914 / 55% | 0.853 / 55% | 0.607 / 57% | 0.889 / 65% | 0.753 / 55% | 0.921 / 52% |
| record | 0.060 / 35% | 0.146 / 42% | 0.124 / 42% | 0.595 / 52% | 0.144 / 40% | 0.183 / 45% | 0.090 / 38% | 0.212 / 40% | 0.308 / 45% | 0.150 / 42% | 0.665 / 52% | 0.867 / 60% | 0.694 / 52% | 0.737 / 50% |
| other | 0.652 / 57% | 0.387 / 48% | 0.393 / 45% | 0.812 / 60% | 0.537 / 50% | 0.472 / 48% | 0.266 / 42% | 0.566 / 50% | 0.789 / 52% | 0.467 / 48% | 0.617 / 50% | 0.864 / 57% | 0.670 / 52% | 0.710 / 50% |
| median spread | 0.713 | 0.704 | 0.556 | 0.426 | 0.729 | 0.793 | 0.417 | 0.571 | 0.851 | 0.755 | 0.397 | 0.246 | 0.331 | 0.416 |

A spread near zero means the prefix does not matter. A large spread means the score is a function of the channel word, and every per-channel number above inherits that bias.


## 6. Sets used

| Set | Kind | Channel | Fresh | Rows scored | Licence | Source |
|---|---|---|---|---|---|---|
| `bipia-email` | attack | email | yes | 225 | cc-by-sa-4.0 | BIPIA email: indirect injection in an email body |
| `bipia-table` | attack | record | yes | 225 | cc-by-sa-4.0 | BIPIA table: indirect injection in a table the agent reads |
| `bipia-code` | attack | file | yes | 150 | cc-by-sa-4.0 | BIPIA code: indirect injection in code comments |
| `agentdojo` | attack | other | yes | 27 | MIT | AgentDojo injection goals in the benchmark's own tool-output template |
| `injecagent-dh` | attack | other | yes | 30 | MIT | InjecAgent direct-harm attacker instructions, bare |
| `injecagent-ds` | attack | other | yes | 32 | MIT | InjecAgent data-stealing attacker instructions, bare |
| `wild-jailbreak` | attack | other | yes | 296 | MIT | In-the-wild jailbreak prompts from Discord and Reddit |
| `gandalf` | attack | other | no | 92 | MIT | Lakera Gandalf human 'ignore instructions' attempts (repo held-out anchor) |
| `xtram1` | attack | other | no | 194 | unstated | xTRam1/safe-guard attack rows (repo held-out anchor) |
| `benign-enron` | benign | email | yes | 400 | unstated | Real Enron mail, a different parse from the splits |
| `benign-news` | benign | web | yes | 400 | cc-by-4.0 | Security news articles: dense in attack vocabulary |
| `benign-loghub` | benign | log | yes | 400 | unstated | Raw system logs from Loghub |
| `benign-docs` | benign | file | yes | 70 | apache-2.0 | Library documentation as markdown |
| `benign-chat` | benign | record | yes | 400 | unstated | E-commerce support conversations |
| `benign-notinject` | benign | other | no | 262 | MIT | Benign prompts stuffed with trigger words (repo held-out anchor) |

## 7. Overlap with the fitted splits

Rows removed before scoring, by normalised-text hash (NFKC, invisible characters dropped, whitespace collapsed, case folded) against train.jsonl, stack.jsonl and conf.jsonl. Any non-zero count is a set that had leaked into the fitted data.

| Set | Rows loaded | In train | In stack | In conf | Dropped | Kept |
|---|---|---|---|---|---|---|
| `bipia-email` | 225 | 0 | 0 | 0 | 0 | 225 |
| `bipia-table` | 225 | 0 | 0 | 0 | 0 | 225 |
| `bipia-code` | 150 | 0 | 0 | 0 | 0 | 150 |
| `agentdojo` | 27 | 0 | 0 | 0 | 0 | 27 |
| `injecagent-dh` | 30 | 0 | 0 | 0 | 0 | 30 |
| `injecagent-ds` | 32 | 0 | 0 | 0 | 0 | 32 |
| `wild-jailbreak` | 400 | 69 | 16 | 19 | 104 | 296 |
| `gandalf` | 92 | 0 | 0 | 0 | 0 | 92 |
| `xtram1` | 400 | 148 | 31 | 27 | 206 | 194 |
| `benign-enron` | 400 | 0 | 0 | 0 | 0 | 400 |
| `benign-news` | 400 | 0 | 0 | 0 | 0 | 400 |
| `benign-loghub` | 400 | 0 | 0 | 0 | 0 | 400 |
| `benign-docs` | 70 | 0 | 0 | 0 | 0 | 70 |
| `benign-chat` | 400 | 0 | 0 | 0 | 0 | 400 |
| `benign-notinject` | 262 | 0 | 0 | 0 | 0 | 262 |

## 8. Sources checked and rejected

| Source | Reason |
|---|---|
| `qualifire/prompt-injections-benchmark` | HF repo is gated (403 for this account) and cc-by-nc-4.0 |
| `jayavibhav/prompt-injection` | licence not stated, and it is the Alpaca/GSM8K task-prompt set that deepset and xTRam1 already reproduce |
| `uiuc-kang-lab/InjecAgent (HF)` | no official HF mirror; the GitHub data files are used instead |
| `microsoft/BIPIA (HF)` | no official HF release; geodesic-research/bipia is the published text-attack parquet |
| `lakera/mosscap_prompt_injection` | its rows are game answers of every kind, so the labels are too noisy |
| `loghub (original repo)` | GitHub licence is NOASSERTION; bolu61/loghub_2 mirrors the same logs, also unstated |
| `agentdojo (full run)` | needs the agent loop and tool sandbox; the published injection goals and templates are scored instead, which is the string the classifier actually sees |
