# Third-party licences

The broker's own code is MIT ([LICENSE](LICENSE)). The broker image also contains the following third-party
artefacts, downloaded and checksum-verified at build time from [deploy/models.lock](deploy/models.lock).

## Injection classifier (fine-tuned bge-small-en-v1.5)

- Base model: `BAAI/bge-small-en-v1.5` (revision `5c38ec7`), MIT licence. Fine-tuned by us (top 4 encoder layers
  and a 2-class head) with `train/colab_bakeoff.py` and shipped as an FP32 ONNX export (`models/classifier/`,
  checksums in `deploy/classifier.sha256`); our weights are MIT like the rest of the repository.
- Training data (only sets whose licences allow redistributing derived weights; see `train/prepare.py` and
  `train/fetch_benign.py`): `deepset/prompt-injections` (Apache-2.0), `jackhhao/jailbreak-classification`
  (Apache-2.0), `reshabhs/SPML_Chatbot_Prompt_Injection` (MIT), our own suites and AcmeSim data, and benign tool
  outputs from `LLM-PBE/enron-email` (Apache-2.0 packaging of the public Enron corpus), `HuggingFaceFW/fineweb-edu`
  (ODC-By 1.0, subject to the Common Crawl terms of use), `bitext/Bitext-customer-support-llm-chatbot-training-dataset`
  (CDLA-Sharing-1.0; §3.5 leaves trained results unrestricted), `witfoo/syslog-to-artifact` (Apache-2.0),
  `vulcansiem/synthetic-syslog-1B` (MIT), `katanaml-org/invoices-donut-data-v1` (MIT),
  `hyperbots-inc/synthetic-invoice-extraction` (CC-BY-4.0), `NewsDataHub/cybersecurity-news-dataset-english-3000`
  (CC-BY-4.0) and `philschmid/markdown-documentation-transformers` (Apache-2.0). No dataset text ships in the image.

## potion-base-8M static embeddings

- Model: `minishlab/potion-base-8M` (model2vec, revision `bf8b056`), MIT licence. Used for semantic taint; run by
  the broker's own pure-Go code (`internal/detect/embed`). The weights are not committed to this repository.

## ONNX Runtime 1.32.0 (CPU)

- `libonnxruntime.so.1.32.0` from the archive Hugot tests against (`knights-analytics/hugot` release v0.8.6,
  `onnxruntime-mirror.zip`). ONNX Runtime is © Microsoft Corporation, MIT licence.

## Go modules

Go dependencies and their licences are listed in `go.mod` / `go.sum`; all are permissive (MIT, BSD, Apache-2.0).
Notable: `knights-analytics/hugot` (Apache-2.0), `golang-jwt/jwt` (MIT), `gowebpki/jcs` (Apache-2.0),
`santhosh-tekuri/jsonschema` (Apache-2.0), `sony/gobreaker` (MIT), `gopkg.in/yaml.v3` (MIT/Apache-2.0),
`modelcontextprotocol/go-sdk` (MIT/Apache-2.0; tests and simulator only).

## Fonts

- Mona Sans (GitHub) and JetBrains Mono (JetBrains), both SIL Open Font License 1.1. Embedded in the SOC console
  (`soc/web/assets/`) and served by the landing page (`site/fonts/`).
- Instrument Serif (Instrument), SIL Open Font License 1.1. Loaded by the landing page from Google Fonts only; never
  part of the broker or console.
