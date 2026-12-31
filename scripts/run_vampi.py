"""usage: run_vampi.py /path/to/VAmPI /path/to/python_with_vampi_deps"""
import json, os, subprocess, sys, time
from pathlib import Path
import httpx
ROOT = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT))
from framework.engine import FrameworkEngine
app, py = sys.argv[1], sys.argv[2]
for vuln in ("1", "0"):
    for i in range(3):
        port = 5101 if vuln == "1" else 5100
        srv = subprocess.Popen([py, "-c", "from config import vuln_app; import app; "
                                f"vuln_app.run(host='127.0.0.1', port={port}, debug=False)"], cwd=app,
                               env={**os.environ, "vulnerable": vuln, "tokentimetolive": "3600"},
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            base = f"http://127.0.0.1:{port}"
            for _ in range(100):
                try: httpx.get(base + "/createdb").raise_for_status(); break
                except Exception: time.sleep(0.2)
            r = FrameworkEngine(base, ROOT / "independent/vampi_context.yaml",
                                ROOT / f"results/vampi/{'vuln' if vuln == '1' else 'safe'}/run{i}").run()
            print(vuln, i, len(r["findings"]), len(r["rejected"]), r["module_errors"], r["budget_exhausted"])
            if i == 0:
                for f in r["findings"]:
                    p = f["probe"]; print("   ", f["owasp"], f["title"], p.get("path"), p.get("role"))
        finally:
            srv.terminate(); srv.wait()
