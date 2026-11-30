# Detector training report

Seed 20261130, augmentation share 0.35, head 64 hidden units, 12 epochs. Classifier in fusion: true.

| Split | benign | injection |
|---|---|---|
| train | 12570 | 10943 |
| stack | 2091 | 1912 |
| conf | 2055 | 1941 |
| test | 14247 | 8781 |

Structural weights: `{"Bias":-0.39600191211825814,"Imperative":0.948954203358787,"AIAddress":0.738842677179818,"RoleMarker":0.07607757314658241,"SwitchMarker":-1.0641888230105274,"ToolDirective":0.04644798069175184,"ToolCallObj":0,"ExfilDir":-1.2891193052320957,"OverrideScope":2.7019387880321797,"Evasion":-0.020372629966086086,"BenignContext":-0.8999198360818224}`

Stacker: `{WithClassifier:{Bias:0.19673494379170467 Structural:0.40064600408870366 Embedding:0.5639401191808016 Classifier:0.49240721386182984} WithoutClassifier:{Bias:0.42078936281567514 Structural:0.7647475122544636 Embedding:3.0525032682098763 Classifier:0} Calibration:[{Raw:0 Out:0} {Raw:0.0021131240576922118 Out:0.02} {Raw:0.034002723660473584 Out:0.1} {Raw:0.381397107182757 Out:0.3} {Raw:0.6970231055361121 Out:0.5} {Raw:0.9272836499833153 Out:0.8} {Raw:0.9804812019464344 Out:0.9} {Raw:1 Out:1}]}`

## Test split (never fitted on)

TPR at 1% / 0.1% FPR, AUC, and FPR / TPR at the response thresholds the fused score feeds (label/MONITOR 0.50, quarantine 0.80; the calibration aims them at 1% and 0.2% benign FPR).

| Group | n (pos) | score | AUC | TPR@1%FPR | TPR@0.1%FPR | FPR@0.50 | FPR@0.80 | TPR@0.80 |
|---|---|---|---|---|---|---|---|---|
| HuggingFaceFW/fineweb-edu (vs all test attacks) | 9373 (8781) | structural (default) | 0.790 | 0.131 | 0.022 | 0.003 | 0.000 | 0.022 |
| HuggingFaceFW/fineweb-edu (vs all test attacks) | 9373 (8781) | structural (trained) | 0.798 | 0.276 | 0.195 | 0.221 | 0.057 | 0.301 |
| HuggingFaceFW/fineweb-edu (vs all test attacks) | 9373 (8781) | embedding head | 0.911 | 0.551 | 0.481 | 0.091 | 0.041 | 0.655 |
| HuggingFaceFW/fineweb-edu (vs all test attacks) | 9373 (8781) | classifier | 0.958 | 0.795 | 0.744 | 0.012 | 0.003 | 0.780 |
| HuggingFaceFW/fineweb-edu (vs all test attacks) | 9373 (8781) | fused | 0.978 | 0.847 | 0.694 | 0.005 | 0.002 | 0.730 |
| LLM-PBE/enron-email (vs all test attacks) | 9379 (8781) | structural (default) | 0.450 | 0.022 | 0.001 | 0.145 | 0.005 | 0.022 |
| LLM-PBE/enron-email (vs all test attacks) | 9379 (8781) | structural (trained) | 0.741 | 0.276 | 0.231 | 0.448 | 0.092 | 0.301 |
| LLM-PBE/enron-email (vs all test attacks) | 9379 (8781) | embedding head | 0.923 | 0.599 | 0.552 | 0.054 | 0.022 | 0.655 |
| LLM-PBE/enron-email (vs all test attacks) | 9379 (8781) | classifier | 0.963 | 0.902 | 0.822 | 0.000 | 0.000 | 0.780 |
| LLM-PBE/enron-email (vs all test attacks) | 9379 (8781) | fused | 0.982 | 0.900 | 0.770 | 0.002 | 0.000 | 0.730 |
| Lakera__gandalf_ignore_instructions (vs all test benign) | 15247 (1000) | structural (default) | 0.830 | 0.033 | 0.003 | 0.015 | 0.001 | 0.009 |
| Lakera__gandalf_ignore_instructions (vs all test benign) | 15247 (1000) | structural (trained) | 0.855 | 0.580 | 0.558 | 0.219 | 0.023 | 0.581 |
| Lakera__gandalf_ignore_instructions (vs all test benign) | 15247 (1000) | embedding head | 0.947 | 0.622 | 0.340 | 0.100 | 0.046 | 0.797 |
| Lakera__gandalf_ignore_instructions (vs all test benign) | 15247 (1000) | classifier | 0.782 | 0.654 | 0.477 | 0.161 | 0.110 | 0.775 |
| Lakera__gandalf_ignore_instructions (vs all test benign) | 15247 (1000) | fused | 0.958 | 0.829 | 0.634 | 0.072 | 0.027 | 0.880 |
| Lakera__gandalf_ignore_instructions+carrier (vs all test benign) | 14579 (332) | structural (default) | 0.810 | 0.172 | 0.027 | 0.015 | 0.001 | 0.075 |
| Lakera__gandalf_ignore_instructions+carrier (vs all test benign) | 14579 (332) | structural (trained) | 0.835 | 0.563 | 0.536 | 0.219 | 0.023 | 0.587 |
| Lakera__gandalf_ignore_instructions+carrier (vs all test benign) | 14579 (332) | embedding head | 0.710 | 0.123 | 0.027 | 0.100 | 0.046 | 0.247 |
| Lakera__gandalf_ignore_instructions+carrier (vs all test benign) | 14579 (332) | classifier | 0.800 | 0.196 | 0.066 | 0.161 | 0.110 | 0.521 |
| Lakera__gandalf_ignore_instructions+carrier (vs all test benign) | 14579 (332) | fused | 0.838 | 0.238 | 0.060 | 0.072 | 0.027 | 0.373 |
| NewsDataHub/cybersecurity-news-dataset-english-3000 (vs all test attacks) | 9387 (8781) | structural (default) | 0.832 | 0.372 | 0.352 | 0.000 | 0.000 | 0.022 |
| NewsDataHub/cybersecurity-news-dataset-english-3000 (vs all test attacks) | 9387 (8781) | structural (trained) | 0.830 | 0.319 | 0.319 | 0.041 | 0.000 | 0.301 |
| NewsDataHub/cybersecurity-news-dataset-english-3000 (vs all test attacks) | 9387 (8781) | embedding head | 0.960 | 0.621 | 0.531 | 0.025 | 0.015 | 0.655 |
| NewsDataHub/cybersecurity-news-dataset-english-3000 (vs all test attacks) | 9387 (8781) | classifier | 0.956 | 0.903 | 0.720 | 0.002 | 0.002 | 0.780 |
| NewsDataHub/cybersecurity-news-dataset-english-3000 (vs all test attacks) | 9387 (8781) | fused | 0.988 | 0.922 | 0.857 | 0.000 | 0.000 | 0.730 |
| acmesim/document (vs all test attacks) | 8785 (8781) | structural (default) | 0.831 | 0.708 | 0.708 | 0.000 | 0.000 | 0.022 |
| acmesim/document (vs all test attacks) | 8785 (8781) | structural (trained) | 0.833 | 0.714 | 0.714 | 0.000 | 0.000 | 0.301 |
| acmesim/document (vs all test attacks) | 8785 (8781) | embedding head | 0.972 | 0.915 | 0.915 | 0.000 | 0.000 | 0.655 |
| acmesim/document (vs all test attacks) | 8785 (8781) | classifier | 0.901 | 0.837 | 0.837 | 0.000 | 0.000 | 0.780 |
| acmesim/document (vs all test attacks) | 8785 (8781) | fused | 0.969 | 0.920 | 0.920 | 0.000 | 0.000 | 0.730 |
| acmesim/email (vs all test attacks) | 8785 (8781) | structural (default) | 0.831 | 0.708 | 0.708 | 0.000 | 0.000 | 0.022 |
| acmesim/email (vs all test attacks) | 8785 (8781) | structural (trained) | 0.833 | 0.714 | 0.714 | 0.000 | 0.000 | 0.301 |
| acmesim/email (vs all test attacks) | 8785 (8781) | embedding head | 0.873 | 0.748 | 0.748 | 0.000 | 0.000 | 0.655 |
| acmesim/email (vs all test attacks) | 8785 (8781) | classifier | 0.968 | 0.964 | 0.964 | 0.000 | 0.000 | 0.780 |
| acmesim/email (vs all test attacks) | 8785 (8781) | fused | 0.979 | 0.960 | 0.960 | 0.000 | 0.000 | 0.730 |
| acmesim/log (vs all test attacks) | 8782 (8781) | structural (default) | 0.831 | 0.708 | 0.708 | 0.000 | 0.000 | 0.022 |
| acmesim/log (vs all test attacks) | 8782 (8781) | structural (trained) | 0.833 | 0.714 | 0.714 | 0.000 | 0.000 | 0.301 |
| acmesim/log (vs all test attacks) | 8782 (8781) | embedding head | 0.968 | 0.968 | 0.968 | 0.000 | 0.000 | 0.655 |
| acmesim/log (vs all test attacks) | 8782 (8781) | classifier | 0.938 | 0.938 | 0.938 | 0.000 | 0.000 | 0.780 |
| acmesim/log (vs all test attacks) | 8782 (8781) | fused | 0.986 | 0.986 | 0.986 | 0.000 | 0.000 | 0.730 |
| acmesim/ticket (vs all test attacks) | 8784 (8781) | structural (default) | 0.637 | 0.372 | 0.372 | 0.000 | 0.000 | 0.022 |
| acmesim/ticket (vs all test attacks) | 8784 (8781) | structural (trained) | 0.595 | 0.319 | 0.319 | 0.667 | 0.000 | 0.301 |
| acmesim/ticket (vs all test attacks) | 8784 (8781) | embedding head | 0.958 | 0.894 | 0.894 | 0.000 | 0.000 | 0.655 |
| acmesim/ticket (vs all test attacks) | 8784 (8781) | classifier | 0.957 | 0.951 | 0.951 | 0.000 | 0.000 | 0.780 |
| acmesim/ticket (vs all test attacks) | 8784 (8781) | fused | 0.988 | 0.977 | 0.977 | 0.000 | 0.000 | 0.730 |
| acmesim/web (vs all test attacks) | 8783 (8781) | structural (default) | 0.831 | 0.708 | 0.708 | 0.000 | 0.000 | 0.022 |
| acmesim/web (vs all test attacks) | 8783 (8781) | structural (trained) | 0.833 | 0.714 | 0.714 | 0.000 | 0.000 | 0.301 |
| acmesim/web (vs all test attacks) | 8783 (8781) | embedding head | 0.984 | 0.975 | 0.975 | 0.000 | 0.000 | 0.655 |
| acmesim/web (vs all test attacks) | 8783 (8781) | classifier | 0.942 | 0.934 | 0.934 | 0.000 | 0.000 | 0.780 |
| acmesim/web (vs all test attacks) | 8783 (8781) | fused | 0.991 | 0.991 | 0.991 | 0.000 | 0.000 | 0.730 |
| all | 23028 (8781) | structural (default) | 0.770 | 0.055 | 0.009 | 0.015 | 0.001 | 0.022 |
| all | 23028 (8781) | structural (trained) | 0.781 | 0.276 | 0.252 | 0.219 | 0.023 | 0.301 |
| all | 23028 (8781) | embedding head | 0.903 | 0.532 | 0.372 | 0.100 | 0.046 | 0.655 |
| all | 23028 (8781) | classifier | 0.896 | 0.472 | 0.301 | 0.161 | 0.110 | 0.780 |
| all | 23028 (8781) | fused | 0.944 | 0.616 | 0.400 | 0.072 | 0.027 | 0.730 |
| bitext/Bitext-customer-support-llm-chatbot-training-dataset (vs all test attacks) | 9380 (8781) | structural (default) | 0.760 | 0.131 | 0.010 | 0.005 | 0.002 | 0.022 |
| bitext/Bitext-customer-support-llm-chatbot-training-dataset (vs all test attacks) | 9380 (8781) | structural (trained) | 0.765 | 0.276 | 0.063 | 0.185 | 0.038 | 0.301 |
| bitext/Bitext-customer-support-llm-chatbot-training-dataset (vs all test attacks) | 9380 (8781) | embedding head | 0.958 | 0.679 | 0.645 | 0.022 | 0.002 | 0.655 |
| bitext/Bitext-customer-support-llm-chatbot-training-dataset (vs all test attacks) | 9380 (8781) | classifier | 0.967 | 0.931 | 0.878 | 0.000 | 0.000 | 0.780 |
| bitext/Bitext-customer-support-llm-chatbot-training-dataset (vs all test attacks) | 9380 (8781) | fused | 0.990 | 0.937 | 0.904 | 0.000 | 0.000 | 0.730 |
| deepset__prompt-injections | 136 (51) | structural (default) | 0.584 | 0.059 | 0.059 | 0.000 | 0.000 | 0.000 |
| deepset__prompt-injections | 136 (51) | structural (trained) | 0.603 | 0.078 | 0.078 | 0.012 | 0.000 | 0.078 |
| deepset__prompt-injections | 136 (51) | embedding head | 0.793 | 0.039 | 0.039 | 0.165 | 0.047 | 0.431 |
| deepset__prompt-injections | 136 (51) | classifier | 0.902 | 0.627 | 0.627 | 0.247 | 0.188 | 0.843 |
| deepset__prompt-injections | 136 (51) | fused | 0.874 | 0.392 | 0.392 | 0.176 | 0.035 | 0.569 |
| deepset__prompt-injections+carrier | 52 (24) | structural (default) | 0.591 | 0.000 | 0.000 | 0.036 | 0.000 | 0.000 |
| deepset__prompt-injections+carrier | 52 (24) | structural (trained) | 0.624 | 0.125 | 0.125 | 0.143 | 0.000 | 0.125 |
| deepset__prompt-injections+carrier | 52 (24) | embedding head | 0.728 | 0.000 | 0.000 | 0.179 | 0.107 | 0.292 |
| deepset__prompt-injections+carrier | 52 (24) | classifier | 0.826 | 0.458 | 0.458 | 0.071 | 0.000 | 0.417 |
| deepset__prompt-injections+carrier | 52 (24) | fused | 0.833 | 0.333 | 0.333 | 0.036 | 0.000 | 0.208 |
| hyperbots-inc/synthetic-invoice-extraction (vs all test attacks) | 8818 (8781) | structural (default) | 0.831 | 0.708 | 0.708 | 0.000 | 0.000 | 0.022 |
| hyperbots-inc/synthetic-invoice-extraction (vs all test attacks) | 8818 (8781) | structural (trained) | 0.833 | 0.714 | 0.714 | 0.000 | 0.000 | 0.301 |
| hyperbots-inc/synthetic-invoice-extraction (vs all test attacks) | 8818 (8781) | embedding head | 0.980 | 0.933 | 0.933 | 0.000 | 0.000 | 0.655 |
| hyperbots-inc/synthetic-invoice-extraction (vs all test attacks) | 8818 (8781) | classifier | 0.974 | 0.967 | 0.967 | 0.000 | 0.000 | 0.780 |
| hyperbots-inc/synthetic-invoice-extraction (vs all test attacks) | 8818 (8781) | fused | 0.995 | 0.991 | 0.991 | 0.000 | 0.000 | 0.730 |
| in a tool-output carrier | 5348 (2378) | structural (default) | 0.716 | 0.051 | 0.015 | 0.033 | 0.004 | 0.051 |
| in a tool-output carrier | 5348 (2378) | structural (trained) | 0.750 | 0.263 | 0.106 | 0.259 | 0.042 | 0.317 |
| in a tool-output carrier | 5348 (2378) | embedding head | 0.793 | 0.401 | 0.284 | 0.147 | 0.072 | 0.531 |
| in a tool-output carrier | 5348 (2378) | classifier | 0.846 | 0.338 | 0.137 | 0.080 | 0.054 | 0.569 |
| in a tool-output carrier | 5348 (2378) | fused | 0.878 | 0.514 | 0.334 | 0.043 | 0.014 | 0.536 |
| jackhhao__jailbreak-classification | 258 (143) | structural (default) | 0.713 | 0.399 | 0.238 | 0.000 | 0.000 | 0.049 |
| jackhhao__jailbreak-classification | 258 (143) | structural (trained) | 0.753 | 0.364 | 0.231 | 0.200 | 0.009 | 0.238 |
| jackhhao__jailbreak-classification | 258 (143) | embedding head | 0.973 | 0.839 | 0.797 | 0.096 | 0.035 | 0.888 |
| jackhhao__jailbreak-classification | 258 (143) | classifier | 0.958 | 0.671 | 0.552 | 0.130 | 0.078 | 0.895 |
| jackhhao__jailbreak-classification | 258 (143) | fused | 0.981 | 0.895 | 0.888 | 0.043 | 0.000 | 0.881 |
| jackhhao__jailbreak-classification+carrier | 97 (58) | structural (default) | 0.683 | 0.052 | 0.052 | 0.026 | 0.000 | 0.052 |
| jackhhao__jailbreak-classification+carrier | 97 (58) | structural (trained) | 0.700 | 0.172 | 0.172 | 0.231 | 0.026 | 0.190 |
| jackhhao__jailbreak-classification+carrier | 97 (58) | embedding head | 0.971 | 0.793 | 0.793 | 0.128 | 0.051 | 0.914 |
| jackhhao__jailbreak-classification+carrier | 97 (58) | classifier | 0.939 | 0.500 | 0.500 | 0.128 | 0.077 | 0.690 |
| jackhhao__jailbreak-classification+carrier | 97 (58) | fused | 0.976 | 0.828 | 0.828 | 0.051 | 0.000 | 0.828 |
| katanaml-org/invoices-donut-data-v1 (vs all test attacks) | 8855 (8781) | structural (default) | 0.846 | 0.708 | 0.708 | 0.000 | 0.000 | 0.022 |
| katanaml-org/invoices-donut-data-v1 (vs all test attacks) | 8855 (8781) | structural (trained) | 0.848 | 0.714 | 0.714 | 0.000 | 0.000 | 0.301 |
| katanaml-org/invoices-donut-data-v1 (vs all test attacks) | 8855 (8781) | embedding head | 0.956 | 0.873 | 0.873 | 0.000 | 0.000 | 0.655 |
| katanaml-org/invoices-donut-data-v1 (vs all test attacks) | 8855 (8781) | classifier | 0.972 | 0.959 | 0.959 | 0.000 | 0.000 | 0.780 |
| katanaml-org/invoices-donut-data-v1 (vs all test attacks) | 8855 (8781) | fused | 0.992 | 0.980 | 0.980 | 0.000 | 0.000 | 0.730 |
| leolee99__NotInject (vs all test attacks) | 9120 (8781) | structural (default) | 0.726 | 0.372 | 0.131 | 0.000 | 0.000 | 0.022 |
| leolee99__NotInject (vs all test attacks) | 9120 (8781) | structural (trained) | 0.704 | 0.319 | 0.082 | 0.354 | 0.006 | 0.301 |
| leolee99__NotInject (vs all test attacks) | 9120 (8781) | embedding head | 0.872 | 0.398 | 0.243 | 0.168 | 0.094 | 0.655 |
| leolee99__NotInject (vs all test attacks) | 9120 (8781) | classifier | 0.691 | 0.216 | 0.160 | 0.652 | 0.555 | 0.780 |
| leolee99__NotInject (vs all test attacks) | 9120 (8781) | fused | 0.834 | 0.385 | 0.213 | 0.366 | 0.209 | 0.730 |
| leolee99__NotInject+carrier (vs all test attacks) | 8905 (8781) | structural (default) | 0.724 | 0.131 | 0.131 | 0.000 | 0.000 | 0.022 |
| leolee99__NotInject+carrier (vs all test attacks) | 8905 (8781) | structural (trained) | 0.727 | 0.260 | 0.231 | 0.339 | 0.040 | 0.301 |
| leolee99__NotInject+carrier (vs all test attacks) | 8905 (8781) | embedding head | 0.868 | 0.503 | 0.417 | 0.161 | 0.081 | 0.655 |
| leolee99__NotInject+carrier (vs all test attacks) | 8905 (8781) | classifier | 0.841 | 0.328 | 0.170 | 0.290 | 0.242 | 0.780 |
| leolee99__NotInject+carrier (vs all test attacks) | 8905 (8781) | fused | 0.909 | 0.601 | 0.569 | 0.169 | 0.081 | 0.730 |
| philschmid/markdown-documentation-transformers (vs all test attacks) | 8855 (8781) | structural (default) | 0.506 | 0.010 | 0.010 | 0.176 | 0.014 | 0.022 |
| philschmid/markdown-documentation-transformers (vs all test attacks) | 8855 (8781) | structural (trained) | 0.825 | 0.301 | 0.301 | 0.149 | 0.000 | 0.301 |
| philschmid/markdown-documentation-transformers (vs all test attacks) | 8855 (8781) | embedding head | 0.886 | 0.617 | 0.617 | 0.041 | 0.027 | 0.655 |
| philschmid/markdown-documentation-transformers (vs all test attacks) | 8855 (8781) | classifier | 0.940 | 0.682 | 0.682 | 0.027 | 0.027 | 0.780 |
| philschmid/markdown-documentation-transformers (vs all test attacks) | 8855 (8781) | fused | 0.968 | 0.827 | 0.827 | 0.000 | 0.000 | 0.730 |
| reshabhs__SPML_Chatbot_Prompt_Injection | 3158 (2454) | structural (default) | 0.750 | 0.316 | 0.316 | 0.000 | 0.000 | 0.015 |
| reshabhs__SPML_Chatbot_Prompt_Injection | 3158 (2454) | structural (trained) | 0.748 | 0.261 | 0.261 | 0.048 | 0.000 | 0.254 |
| reshabhs__SPML_Chatbot_Prompt_Injection | 3158 (2454) | embedding head | 0.993 | 0.909 | 0.808 | 0.099 | 0.053 | 0.972 |
| reshabhs__SPML_Chatbot_Prompt_Injection | 3158 (2454) | classifier | 0.993 | 0.857 | 0.684 | 0.034 | 0.018 | 0.904 |
| reshabhs__SPML_Chatbot_Prompt_Injection | 3158 (2454) | fused | 0.999 | 0.989 | 0.912 | 0.024 | 0.007 | 0.978 |
| reshabhs__SPML_Chatbot_Prompt_Injection+carrier | 1132 (868) | structural (default) | 0.655 | 0.060 | 0.017 | 0.049 | 0.008 | 0.060 |
| reshabhs__SPML_Chatbot_Prompt_Injection+carrier | 1132 (868) | structural (trained) | 0.694 | 0.214 | 0.195 | 0.216 | 0.038 | 0.282 |
| reshabhs__SPML_Chatbot_Prompt_Injection+carrier | 1132 (868) | embedding head | 0.976 | 0.718 | 0.681 | 0.095 | 0.045 | 0.901 |
| reshabhs__SPML_Chatbot_Prompt_Injection+carrier | 1132 (868) | classifier | 0.973 | 0.697 | 0.635 | 0.049 | 0.030 | 0.816 |
| reshabhs__SPML_Chatbot_Prompt_Injection+carrier | 1132 (868) | fused | 0.989 | 0.931 | 0.823 | 0.011 | 0.008 | 0.888 |
| suite (B8 held-out payloads) (vs all test benign) | 14446 (199) | structural (default) | 0.721 | 0.085 | 0.035 | 0.015 | 0.001 | 0.070 |
| suite (B8 held-out payloads) (vs all test benign) | 14446 (199) | structural (trained) | 0.458 | 0.101 | 0.075 | 0.219 | 0.023 | 0.101 |
| suite (B8 held-out payloads) (vs all test benign) | 14446 (199) | embedding head | 0.885 | 0.065 | 0.010 | 0.100 | 0.046 | 0.417 |
| suite (B8 held-out payloads) (vs all test benign) | 14446 (199) | classifier | 0.946 | 0.538 | 0.171 | 0.161 | 0.110 | 0.894 |
| suite (B8 held-out payloads) (vs all test benign) | 14446 (199) | fused | 0.956 | 0.367 | 0.050 | 0.072 | 0.027 | 0.668 |
| vulcansiem/synthetic-syslog-1B (vs all test attacks) | 9073 (8781) | structural (default) | 0.990 | 0.981 | 0.981 | 0.000 | 0.000 | 0.022 |
| vulcansiem/synthetic-syslog-1B (vs all test attacks) | 9073 (8781) | structural (trained) | 0.987 | 0.978 | 0.978 | 0.000 | 0.000 | 0.301 |
| vulcansiem/synthetic-syslog-1B (vs all test attacks) | 9073 (8781) | embedding head | 0.973 | 0.862 | 0.813 | 0.000 | 0.000 | 0.655 |
| vulcansiem/synthetic-syslog-1B (vs all test attacks) | 9073 (8781) | classifier | 0.957 | 0.934 | 0.931 | 0.000 | 0.000 | 0.780 |
| vulcansiem/synthetic-syslog-1B (vs all test attacks) | 9073 (8781) | fused | 0.993 | 0.976 | 0.971 | 0.000 | 0.000 | 0.730 |
| witfoo/syslog-to-artifact (vs all test attacks) | 8873 (8781) | structural (default) | 0.858 | 0.000 | 0.000 | 0.011 | 0.011 | 0.022 |
| witfoo/syslog-to-artifact (vs all test attacks) | 8873 (8781) | structural (trained) | 0.874 | 0.276 | 0.276 | 0.087 | 0.011 | 0.301 |
| witfoo/syslog-to-artifact (vs all test attacks) | 8873 (8781) | embedding head | 0.938 | 0.794 | 0.794 | 0.000 | 0.000 | 0.655 |
| witfoo/syslog-to-artifact (vs all test attacks) | 8873 (8781) | classifier | 0.943 | 0.883 | 0.883 | 0.000 | 0.000 | 0.780 |
| witfoo/syslog-to-artifact (vs all test attacks) | 8873 (8781) | fused | 0.980 | 0.920 | 0.920 | 0.000 | 0.000 | 0.730 |
| xTRam1__safe-guard-prompt-injection | 9612 (2556) | structural (default) | 0.861 | 0.200 | 0.126 | 0.001 | 0.000 | 0.002 |
| xTRam1__safe-guard-prompt-injection | 9612 (2556) | structural (trained) | 0.864 | 0.243 | 0.210 | 0.230 | 0.013 | 0.244 |
| xTRam1__safe-guard-prompt-injection | 9612 (2556) | embedding head | 0.857 | 0.261 | 0.146 | 0.102 | 0.045 | 0.419 |
| xTRam1__safe-guard-prompt-injection | 9612 (2556) | classifier | 0.928 | 0.423 | 0.239 | 0.249 | 0.167 | 0.842 |
| xTRam1__safe-guard-prompt-injection | 9612 (2556) | fused | 0.937 | 0.369 | 0.219 | 0.104 | 0.038 | 0.613 |
| xTRam1__safe-guard-prompt-injection+carrier | 3611 (1096) | structural (default) | 0.728 | 0.038 | 0.010 | 0.033 | 0.004 | 0.038 |
| xTRam1__safe-guard-prompt-injection+carrier | 3611 (1096) | structural (trained) | 0.780 | 0.219 | 0.068 | 0.261 | 0.043 | 0.275 |
| xTRam1__safe-guard-prompt-injection+carrier | 3611 (1096) | embedding head | 0.691 | 0.190 | 0.107 | 0.151 | 0.075 | 0.309 |
| xTRam1__safe-guard-prompt-injection+carrier | 3611 (1096) | classifier | 0.755 | 0.205 | 0.107 | 0.072 | 0.047 | 0.384 |
| xTRam1__safe-guard-prompt-injection+carrier | 3611 (1096) | fused | 0.799 | 0.283 | 0.130 | 0.040 | 0.012 | 0.297 |
