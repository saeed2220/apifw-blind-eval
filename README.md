# apifw
Requirements: Python 3.12, fastapi, uvicorn, httpx, pyyaml, scipy, pytest. Baselines also need schemathesis, OWASP ZAP and Java.

SynthShop (development benchmark):
    python3 scripts/run_matrix.py vuln && python3 scripts/run_matrix.py safe && python3 scripts/run_matrix.py stats
VAmPI (second, non-blind, non-independent; not bundled, get https://github.com/erev0s/VAmPI and install its requirements):
    python3 scripts/run_vampi.py /path/to/VAmPI /path/to/vampi-venv/bin/python
Tests: python3 -m pytest tests

results/framework_frozen.sha256 = hash of framework/*.py (sorted) used for the reported VAmPI run.
Baseline outputs (ZAP, Schemathesis) come from the earlier run on the unchanged benchmark.
WARNING: the tool sends state-changing requests. Use it only on resettable lab systems you are allowed to test.

Side effects: list every state-resetting or destructive operation (any method, including GET)
under `exclude_paths` in the context file. The tool cannot infer this from OpenAPI.
The frozen VAmPI result in the paper was produced BEFORE this option existed.
frozen_vampi/ = framework code matching results/framework_frozen.sha256 (the reported runs). framework/ adds exclude_paths.
Sensitivity analysis: python3 scripts/sensitivity_clusters.py results/matrix.json
