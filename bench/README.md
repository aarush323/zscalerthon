# Benchmarks and evaluation

The design (AcmeSim, suites, runner, metrics, CI gates) lives in [techspec/EVAL.md](../techspec/EVAL.md). This folder holds the implementation:

| Path | What |
|---|---|
| `datasets/manifest.yaml`, `datasets/fetch.py` | public datasets and their downloader (`uv run --with pyyaml bench/datasets/fetch.py --hf-only`) |
| `suites/` | scenario cases (EVAL §3) |
| `gen/` | suite generators |
| `runner/` | `zt-bench` replay/live runners and metrics |
| `results/` | committed summaries per commit; raw output gitignored |
