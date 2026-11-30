# Third-party licences

The broker's own code is MIT ([LICENSE](LICENSE)). The broker image also contains the following third-party
artefacts, downloaded and checksum-verified at build time from [deploy/models.lock](deploy/models.lock).

## Llama Prompt Guard 2 (22M), INT8 ONNX export

- Model: Meta `meta-llama/Llama-Prompt-Guard-2-22M`, ONNX INT8 export published at
  `gravitee-io/Llama-Prompt-Guard-2-22M-onnx` (revision `da68d0f`).
- Licence: **Llama 4 Community License Agreement** (Effective Date: April 5, 2025). The full text ships in the
  image at `/licenses/LLAMA4_LICENSE`; its required notice ships at `/licenses/LLAMA4_NOTICE`:

  > Llama 4 is licensed under the Llama 4 Community License, Copyright © Meta Platforms, Inc. All Rights Reserved.

- **Built with Llama.** This project uses the model only as an inline prompt-injection classifier, in line with
  the Llama Acceptable Use Policy. The model weights are not committed to this repository and are not covered by
  this repository's MIT licence.
- Fallback if the mirror becomes unavailable: `protectai/deberta-v3-base-prompt-injection-v2` (Apache-2.0).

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
