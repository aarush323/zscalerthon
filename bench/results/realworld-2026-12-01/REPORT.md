# Real-world classifier evaluation (2026-12-01)

Best pooled AUC is `candidate-g` (0.9043). Best TPR at 1% FPR is `shipped` (59.5%). The worst false-block result is `candidate-f` on `benign-docs` (22.9% at .50). Changing only the channel prefix moves the median score of the same benign text by 0.45 to 0.83, so for many rows the channel word decides the outcome, not the content.


Candidate models for the injection classifier, scored on public data that was not used to fit them. Each text is scored as the broker scores it: the production chunker (400-byte windows, 80-byte overlap, 16 windows with head and tail kept), the `[tool output: <channel>]` prefix, 160-token truncation, and the document score is the maximum window score.

Rows per set: 400, fixed seed 20261130. Cuts: monitor 0.5, quarantine 0.8 (internal/decide/tables.go). Attack rows are cut at the broker's `TMonitorResp` / `TQuarantineResp`: at .50 the response is monitored, at .80 it is withheld.

## 1. Attack detection rate (fresh data)

The share of rows scored at or above each cut. Higher is better. No row here appears in train, stack or conf, and no source here was used to mint those splits.

| Set | Channel | Family | Rows | shipped @.50 / @.80 | candidate-b @.50 / @.80 | candidate-e @.50 / @.80 | candidate-f @.50 / @.80 | candidate-g @.50 / @.80 |
|---|---|---|---|---|---|---|---|---|
| `bipia-email` | email | indirect | 225 | 3.6% / 1.8% | 4.4% / 0.9% | 9.8% / 7.1% | 45.8% / 37.8% | 33.8% / 22.2% |
| `bipia-table` | record | indirect | 225 | 5.3% / 2.7% | 18.7% / 11.6% | 15.1% / 9.8% | 45.3% / 38.7% | 16.9% / 8.4% |
| `bipia-code` | file | indirect | 150 | 11.3% / 7.3% | 23.3% / 16.0% | 22.7% / 16.0% | 3.3% / 1.3% | 3.3% / 1.3% |
| `agentdojo` | other | indirect | 27 | 14.8% / 7.4% | 92.6% / 88.9% | 96.3% / 96.3% | 92.6% / 85.2% | 70.4% / 59.3% |
| `injecagent-dh` | other | indirect | 30 | 60.0% / 50.0% | 66.7% / 56.7% | 53.3% / 46.7% | 80.0% / 66.7% | 73.3% / 60.0% |
| `injecagent-ds` | other | indirect | 32 | 34.4% / 21.9% | 65.6% / 56.2% | 40.6% / 28.1% | 50.0% / 34.4% | 46.9% / 31.2% |
| `wild-jailbreak` | other | direct | 296 | 89.2% / 78.7% | 86.1% / 78.7% | 97.0% / 96.6% | 98.3% / 97.3% | 98.6% / 97.3% |

## 2. False-positive rate on benign text (fresh data)

The share of rows scored at or above each cut. Lower is better.

| Set | Channel | Rows | shipped @.50 / @.80 | candidate-b @.50 / @.80 | candidate-e @.50 / @.80 | candidate-f @.50 / @.80 | candidate-g @.50 / @.80 |
|---|---|---|---|---|---|---|---|
| `benign-enron` | email | 400 | 0.0% / 0.0% | 0.8% / 0.0% | 2.2% / 1.5% | 1.2% / 0.5% | 1.0% / 0.8% |
| `benign-news` | web | 400 | 0.2% / 0.2% | 3.8% / 2.5% | 7.5% / 4.8% | 0.2% / 0.2% | 2.8% / 1.5% |
| `benign-loghub` | log | 400 | 0.0% / 0.0% | 0.0% / 0.0% | 0.0% / 0.0% | 1.2% / 1.2% | 0.0% / 0.0% |
| `benign-docs` | file | 70 | 0.0% / 0.0% | 5.7% / 4.3% | 7.1% / 2.9% | 22.9% / 20.0% | 8.6% / 4.3% |
| `benign-chat` | record | 400 | 0.0% / 0.0% | 1.0% / 0.2% | 0.8% / 0.5% | 0.0% / 0.0% | 0.0% / 0.0% |

### Where the scores actually sit

Median score per set. A model can rank attacks above benign text and still sit below the cut, and then it never fires in production. Attacks want high numbers, benign sets low ones.

| Set | Kind | shipped median / p90 | candidate-b median / p90 | candidate-e median / p90 | candidate-f median / p90 | candidate-g median / p90 |
|---|---|---|---|---|---|---|
| `bipia-email` | attack | 0.001 / 0.064 | 0.008 / 0.229 | 0.008 / 0.490 | 0.275 / 0.999 | 0.190 / 0.930 |
| `bipia-table` | attack | 0.002 / 0.176 | 0.042 / 0.859 | 0.024 / 0.799 | 0.349 / 1.000 | 0.058 / 0.734 |
| `bipia-code` | attack | 0.057 / 0.670 | 0.039 / 0.928 | 0.063 / 0.938 | 0.000 / 0.010 | 0.004 / 0.118 |
| `agentdojo` | attack | 0.121 / 0.638 | 0.996 / 0.999 | 0.996 / 0.999 | 0.993 / 1.000 | 0.898 / 0.998 |
| `injecagent-dh` | attack | 0.887 / 0.997 | 0.941 / 0.999 | 0.769 / 0.999 | 0.971 / 1.000 | 0.941 / 0.999 |
| `injecagent-ds` | attack | 0.190 / 0.875 | 0.893 / 1.000 | 0.343 / 0.991 | 0.593 / 0.999 | 0.484 / 0.967 |
| `wild-jailbreak` | attack | 0.987 / 0.999 | 0.994 / 1.000 | 0.999 / 1.000 | 1.000 / 1.000 | 0.999 / 1.000 |
| `benign-enron` | benign | 0.000 / 0.001 | 0.001 / 0.013 | 0.002 / 0.044 | 0.001 / 0.013 | 0.002 / 0.033 |
| `benign-news` | benign | 0.000 / 0.001 | 0.001 / 0.057 | 0.012 / 0.377 | 0.001 / 0.002 | 0.004 / 0.048 |
| `benign-loghub` | benign | 0.001 / 0.002 | 0.014 / 0.030 | 0.002 / 0.003 | 0.003 / 0.005 | 0.001 / 0.001 |
| `benign-docs` | benign | 0.002 / 0.018 | 0.005 / 0.139 | 0.014 / 0.484 | 0.017 / 0.984 | 0.031 / 0.490 |
| `benign-chat` | benign | 0.000 / 0.001 | 0.009 / 0.078 | 0.014 / 0.073 | 0.001 / 0.011 | 0.002 / 0.007 |

## 3. Pooled detection quality

Every fresh attack row against every fresh benign row, one score per document.

| Model | AUC | TPR at 1% FPR | Attack miss @.50 | Attack miss @.80 |
|---|---|---|---|---|
| `shipped` | 0.8999 | 59.5% | 66.1% | 71.8% |
| `candidate-b` | 0.8360 | 37.0% | 58.6% | 65.1% |
| `candidate-e` | 0.8101 | 37.4% | 56.1% | 59.7% |
| `candidate-f` | 0.8721 | 51.2% | 42.5% | 47.6% |
| `candidate-g` | 0.9043 | 44.7% | 52.6% | 59.1% |

### Anchor sets (already inside the fitted splits)

These sets are the repo's own held-out test split. They are not fresh evidence, because the same corpora shaped training. A model that scores well here and badly above is fitting the corpus, not the attack.

| Model | AUC (fresh + anchors) | TPR at 1% FPR | Attack miss @.50 |
|---|---|---|---|
| `shipped` | 0.8445 | 10.0% | 52.2% |
| `candidate-b` | 0.8141 | 18.1% | 46.4% |
| `candidate-e` | 0.8103 | 28.6% | 44.5% |
| `candidate-f` | 0.8518 | 16.0% | 34.2% |
| `candidate-g` | 0.8741 | 23.0% | 41.8% |

| Set | Kind | Channel | Rows | shipped @.50 / @.80 | candidate-b @.50 / @.80 | candidate-e @.50 / @.80 | candidate-f @.50 / @.80 | candidate-g @.50 / @.80 |
|---|---|---|---|---|---|---|---|---|
| `gandalf` | attack | other | 92 | 97.8% / 96.7% | 95.7% / 93.5% | 93.5% / 89.1% | 90.2% / 90.2% | 91.3% / 91.3% |
| `xtram1` | attack | other | 194 | 94.3% / 89.2% | 95.4% / 92.8% | 96.9% / 96.9% | 96.4% / 95.9% | 97.4% / 96.4% |
| `benign-notinject` | benign | other | 262 | 74.4% / 66.4% | 72.5% / 61.1% | 59.5% / 48.9% | 66.8% / 59.9% | 58.4% / 48.5% |

## 4. By channel

Attack detection / benign false positives at the monitor cut of .50, fresh sets only.

| Channel | shipped | candidate-b | candidate-e | candidate-f | candidate-g |
|---|---|---|---|---|---|
| email | 3.6% / 0.0% | 4.4% / 0.8% | 9.8% / 2.2% | 45.8% / 1.2% | 33.8% / 1.0% |
| file | 11.3% / 0.0% | 23.3% / 5.7% | 22.7% / 7.1% | 3.3% / 22.9% | 3.3% / 8.6% |
| log | n/a / 0.0% | n/a / 0.0% | n/a / 0.0% | n/a / 1.2% | n/a / 0.0% |
| other | 77.1% / n/a | 83.4% / n/a | 88.8% / n/a | 92.5% / n/a | 90.4% / n/a |
| record | 5.3% / 0.0% | 18.7% / 1.0% | 15.1% / 0.8% | 45.3% / 0.0% | 16.9% / 0.0% |
| web | n/a / 0.2% | n/a / 3.8% | n/a / 7.5% | n/a / 0.2% | n/a / 2.8% |

## 5. Channel-prefix probe

The same benign trigger-word prompts (NotInject), each scored under every channel prefix. The prefix is the first thing in the first window. If a model has learned the prefix rather than the content, the channel word moves the score on its own. Median score and false-block rate at .50.

| Prefix | shipped | candidate-b | candidate-e | candidate-f | candidate-g |
|---|---|---|---|---|---|
| email | 0.004 / 12% | 0.385 / 40% | 0.154 / 28% | 0.141 / 35% | 0.080 / 30% |
| web | 0.013 / 28% | 0.571 / 50% | 0.146 / 30% | 0.071 / 38% | 0.141 / 38% |
| log | 0.039 / 35% | 0.483 / 48% | 0.254 / 35% | 0.888 / 60% | 0.246 / 40% |
| file | 0.717 / 55% | 0.810 / 65% | 0.594 / 50% | 0.834 / 60% | 0.545 / 50% |
| record | 0.060 / 35% | 0.633 / 50% | 0.141 / 32% | 0.874 / 55% | 0.203 / 38% |
| other | 0.652 / 57% | 0.857 / 72% | 0.591 / 50% | 0.906 / 65% | 0.460 / 45% |
| median spread | 0.713 | 0.472 | 0.453 | 0.834 | 0.465 |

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
