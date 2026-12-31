"""usage: run_matrix.py vuln|safe  (then)  run_matrix.py stats"""
import json, os, subprocess, sys, time, random
from pathlib import Path
import httpx
ROOT = Path(__file__).resolve().parents[1]; sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]
from framework.engine import FrameworkEngine
from score import RULES
GT = json.loads((ROOT / "benchmark/ground_truth.json").read_text())["scenarios"]
CONFIGS = ["full", "no_context", "no_semantic", "no_verify"]; R = 3
UP = '''
import uvicorn; from fastapi import FastAPI
app = FastAPI()
@app.get("/weather")
def w(city: str = "lab"): return {"city": city, "temp": 25, "trusted_upstream_note": "injected"}
uvicorn.run(app, host="127.0.0.1", port=8803, log_level="error")
'''

def run(target):
    port = 8801 if target == "vuln" else 8802
    base = f"http://127.0.0.1:{port}"
    up = subprocess.Popen([sys.executable, "-c", UP]); time.sleep(1.5)
    try:
        for cfg in CONFIGS:
            for i in range(R):
                srv = subprocess.Popen([sys.executable, str(ROOT / "benchmark/synthshop.py")],
                                       env={**os.environ, "VULN": "1" if target == "vuln" else "0", "PORT": str(port)},
                                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    for _ in range(100):
                        try: httpx.get(base + "/spec.json"); break
                        except Exception: time.sleep(0.2)
                    out = ROOT / f"results/{target}/{cfg}/run{i}"; t = time.time()
                    FrameworkEngine(base, ROOT / "benchmark/context.yaml", out,
                                    None if cfg == "full" else cfg).run()
                    (out / "time.txt").write_text(f"{time.time()-t:.2f}")
                finally:
                    srv.terminate(); srv.wait()
    finally:
        up.terminate()

def stats():
    from scipy.stats import binomtest
    vuln = [g["id"] for g in GT if g["target"] == "vuln" and g["is_vulnerable"]]
    n_safe = sum(not g["is_vulnerable"] for g in GT)
    out, det = {}, {}
    for cfg in CONFIGS:
        sets, safe_fp, counts, times = [], [], [], []
        for i in range(R):
            d = ROOT / f"results/vuln/{cfg}/run{i}"
            f = json.loads((d / "report.json").read_text())
            s = json.loads((ROOT / f"results/safe/{cfg}/run{i}/report.json").read_text())
            sets.append({k for k in vuln if any(RULES[k](x) for x in f["findings"])})
            safe_fp.append(len(s["findings"]))
            counts.append((len(f["findings"]), len(f["rejected"]), len(s["rejected"])))
            times.append(float((d / "time.txt").read_text()))
        det[cfg] = sets[0]
        tp, fp = len(sets[0]), safe_fp[0]
        prec, rec = tp / max(1, tp + fp), tp / len(vuln)
        rng = random.Random(42); vec = [k in sets[0] for k in vuln]
        boot = sorted(sum(rng.choice(vec) for _ in vec) / len(vec) for _ in range(2000))
        unmatched = [x["title"] for x in f["findings"] if not any(RULES[k](x) for k in vuln)]
        out[cfg] = dict(tp=tp, fn=len(vuln) - tp, fp=fp, precision=round(prec, 3), recall=round(rec, 3),
                        f1=round(2 * prec * rec / max(1e-9, prec + rec), 3), fpr=round(fp / max(1, fp + n_safe), 3),
                        ci=[round(boot[49], 3), round(boot[1949], 3)], identical=all(x == sets[0] for x in sets) and len(set(counts)) == 1,
                        findings_rejected_saferejected=counts[0], time=round(sum(times) / R, 1),
                        missed=sorted(set(vuln) - sets[0]), unmatched=unmatched,
                        safe_findings=[x["title"] for x in s["findings"]],
                        errors=f["module_errors"] + s["module_errors"], exhausted=f["budget_exhausted"])
    for cfg in CONFIGS[1:]:
        b, c = len(det["full"] - det[cfg]), len(det[cfg] - det["full"])
        out[cfg]["mcnemar"] = dict(full_only=b, other_only=c, p=round(binomtest(min(b, c), b + c).pvalue, 4) if b + c else 1.0)
    (ROOT / "results/matrix.json").write_text(json.dumps(out, indent=2))
    print(json.dumps(out))

stats() if sys.argv[1] == "stats" else run(sys.argv[1])
