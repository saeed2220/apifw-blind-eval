"""Score baseline tools (ZAP, Schemathesis unauth+auth) against GT with the
documented DIFFERENTIAL rule: a signal counts as security detection only if it
appears on the vulnerable target AND is absent on the hardened target for the
same check/plugin+endpoint. The rule was fixed BEFORE scoring (review item)."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GT = json.loads((ROOT / "benchmark" / "ground_truth.json").read_text(encoding="utf-8"))

VULN_IDS = [g["id"] for g in GT["scenarios"] if g["target"] == "vuln" and g["is_vulnerable"]]
SAFE_IDS = [g["id"] for g in GT["scenarios"] if g["target"] == "safe" and not g["is_vulnerable"]]

# mapping from a tool's differential signal to GT scenario ids (defined pre-scoring)
ZAP_SIGNAL_MAP = {
    ("10021", "/users/me"): ["S27"],  # X-Content-Type-Options missing -> API8 headers
}
ST_SIGNAL_MAP = {}  # no Schemathesis check maps to a GT security scenario


def load_st(path):
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    return {"unique_failures": d["test_cases"]["unique_failures"],
            "generated": d["test_cases"]["generated"],
            "running_time_s": round(d.get("running_time", 0), 1)}


def metrics(tp, fp):
    fn = [v for v in VULN_IDS if v not in tp]
    p = len(tp) / max(1, len(tp) + len(fp))
    r = len(tp) / max(1, len(VULN_IDS))
    return {"tp": tp, "fp": fp, "fn_count": len(fn),
            "precision": round(p, 3) if (len(tp) + len(fp)) else None,
            "recall": round(r, 3),
            "f1": round(2 * p * r / max(1e-9, p + r), 3),
            "fpr": len(fp) / max(1, len(fp) + len(SAFE_IDS)),
            "fnr": round(len(fn) / max(1, len(fn) + len(tp)), 3)}


def main():
    zap = json.loads((ROOT / "results" / "zap_baseline.json").read_text(encoding="utf-8"))
    vuln_alerts = {(a["pluginId"], a["url"].split("8801")[1]) for a in zap["vuln"]["alerts"]}
    safe_alerts = {(a["pluginId"], a["url"].split("8802")[1]) for a in zap["safe"]["alerts"]}
    differential = [s for s in vuln_alerts if s not in safe_alerts]
    zap_tp = []
    for sig, covers in ZAP_SIGNAL_MAP.items():
        if any(d[0] == sig[0] and sig[1] in d[1] for d in differential):
            zap_tp.extend(covers)
    out = {
        "rule": "differential (vuln-only signals only); fixed before scoring",
        "zap": {"version": zap["vuln"]["zap_version"],
                "alerts_vuln": zap["vuln"]["n_alerts"], "alerts_safe": zap["safe"]["n_alerts"],
                "differential_signals": [f"{p}{u}" for p, u in differential],
                "elapsed_s_vuln": zap["vuln"]["elapsed_s"], "elapsed_s_safe": zap["safe"]["elapsed_s"],
                "metrics": metrics(zap_tp, [])},
        "schemathesis_unauth": {"vuln": load_st(ROOT / "results" / "st_vuln.json"),
                                "safe": load_st(ROOT / "results" / "st_safe.json"),
                                "metrics": metrics([], [])},
        "schemathesis_auth": {"vuln": load_st(ROOT / "results" / "st_auth_vuln.json"),
                              "safe": load_st(ROOT / "results" / "st_auth_safe.json"),
                              "metrics": metrics([], [])},
    }
    (ROOT / "results" / "baselines.json").write_text(
        json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: (v.get("metrics") if isinstance(v, dict) and "metrics" in v else "n/a")
                      for k, v in out.items() if k != "rule"},
                     indent=2, ensure_ascii=False)[:1500])


if __name__ == "__main__":
    main()
