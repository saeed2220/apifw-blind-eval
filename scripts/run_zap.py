"""Run OWASP ZAP 2.17.1 (headless daemon) against both SynthShop targets.
Baseline config (documented): default active-scan policy, OpenAPI import for
endpoint discovery, NO authentication context (matching Schemathesis default run).
Saves alerts to results/zap_{target}.json.
"""
import json
import os
import subprocess
import sys
import time
import tarfile
import httpx
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ZAP_DIR = Path("/tmp/zap-bin")
TARGETS = {"vuln": ("1", 8801), "safe": ("0", 8802)}
ZAP_HOST, ZAP_PORT = "127.0.0.1", "8998"


def extract():
    if (ZAP_DIR / "zap.sh").exists():
        return
    ZAP_DIR.mkdir(parents=True, exist_ok=True)
    with tarfile.open("/tmp/zap.tar.gz") as t:
        t.extractall(ZAP_DIR)
    inner = list(ZAP_DIR.iterdir())[0]
    inner.rename(ZAP_DIR / "_i")
    for f in (ZAP_DIR / "_i").iterdir():
        f.rename(ZAP_DIR / f.name)
    (ZAP_DIR / "_i").rmdir()


def start_target(name, vuln, port):
    env = {**dict(os.environ), "VULN": vuln, "PORT": str(port)}
    return subprocess.Popen([sys.executable, str(ROOT / "benchmark" / "synthshop.py")],
                            env=env, stdout=open(f"/tmp/{name}_zap.log", "w"),
                            stderr=subprocess.STDOUT, cwd=str(ROOT / "benchmark"))


def start_upstream():
    code = '''
import uvicorn
from fastapi import FastAPI
app = FastAPI()
@app.get("/weather")
def weather(city: str = "lab"):
    return {"city": city, "temp": 25, "trusted_upstream_note": "injected",
            "script": "<script>alert(1)</script>"}
uvicorn.run(app, host="127.0.0.1", port=8803, log_level="warning")
'''
    return subprocess.Popen([sys.executable, "-c", code],
                            stdout=open("/tmp/upstream_zap.log", "w"), stderr=subprocess.STDOUT)


def api(client, path, **params):
    r = client.get(f"http://{ZAP_HOST}:{ZAP_PORT}{path}", params=params, timeout=30)
    return r.json()


def wait_zap(client, timeout=180):
    end = time.time() + timeout
    while time.time() < end:
        try:
            if api(client, "/JSON/core/view/version/").get("version"):
                return True
        except Exception:
            pass
        time.sleep(2)
    return False


def wait_scan(client, scan_id, timeout=900):
    end = time.time() + timeout
    while time.time() < end:
        st = api(client, "/JSON/ascan/view/status/", scanId=scan_id).get("status", "0")
        if int(st) >= 100:
            return True
        time.sleep(5)
    return False


def main():
    extract()
    zap = subprocess.Popen([str(ZAP_DIR / "zap.sh"), "-daemon", "-host", ZAP_HOST,
                            "-port", ZAP_PORT, "-config", "api.disablekey=true",
                            "-Xmx512m", "-nostdout"],
                           stdout=open("/tmp/zap_daemon.log", "w"), stderr=subprocess.STDOUT)
    upstream = start_upstream()
    time.sleep(1)
    procs = []
    out = {}
    try:
        with httpx.Client() as c:
            assert wait_zap(c), "ZAP daemon not ready"
            ver = api(c, "/JSON/core/view/version/")["version"]
            print("ZAP version:", ver)
            # try to install openapi add-on (best effort); fall back to proxy crawl
            try:
                api(c, "/JSON/addons/action/install/", id="openapi", timeout=30)
                for _ in range(24):
                    addons = api(c, "/JSON/addons/view/listAddOns/")
                    oa = [a for a in addons.get("addOns", []) if a.get("id") == "openapi"]
                    if oa and oa[0].get("status") in ("installed", "enabled"):
                        print("openapi add-on:", oa[0].get("status"))
                        break
                    time.sleep(5)
                else:
                    print("openapi add-on not available; using proxy-crawl fallback")
            except Exception as e:
                print("openapi install error:", e)

            def proxy_crawl(base, port):
                """Seed ZAP sites tree via authenticated requests through the proxy."""
                pc = httpx.Client(proxy=f"http://{ZAP_HOST}:{ZAP_PORT}", timeout=10)
                acc = {1: ("admin", "Adm1n!2024"), 2: ("alice", "Al1ce!pass"), 3: ("bob", "B0b!secure")}
                token = ""
                for _ in range(2):
                    r = pc.post(f"{base}/auth/login", json={"username": acc[2][0], "password": acc[2][1]})
                    if r.status_code == 200:
                        token = r.json().get("access_token", "")
                        break
                hdr = {"Authorization": f"Bearer {token}"}
                for path in ["/", "/spec.json", "/products?size=10", "/users/me",
                             "/users/2/orders", "/users/2/orders/101",
                             "/admin/users", "/auth/reset-password?username=alice",
                             "/integrations/weather?city=lab"]:
                    try:
                        pc.get(f"{base}{path}", headers=hdr)
                    except Exception:
                        pass
                try:
                    pc.get(f"{base}/fetch/avatar?url=http://127.0.0.1:8803/weather")
                except Exception:
                    pass
                pc.close()
                time.sleep(2)
            for name, (vuln, port) in TARGETS.items():
                base = f"http://127.0.0.1:{port}"
                procs.append(start_target(name, vuln, port))
                for _ in range(30):
                    try:
                        if httpx.get(base + "/spec.json", timeout=2).status_code == 200:
                            break
                    except Exception:
                        time.sleep(0.5)
                api(c, "/JSON/core/action/newSession/")
                imp = None
                if oa and oa[0].get("status") in ("installed", "enabled"):
                    imp = api(c, "/JSON/openapi/action/import/", url=f"{base}/spec.json")
                    time.sleep(3)
                sites = api(c, "/JSON/core/view/sites/").get("sites", [])
                if not sites:
                    proxy_crawl(base, port)
                    sites = api(c, "/JSON/core/view/sites/").get("sites", [])
                print("sites:", sites)
                sid = api(c, "/JSON/ascan/action/scan/", url=base).get("scan")
                assert sid is not None, "active scan did not start"
                t0 = time.time()
                done = wait_scan(c, sid)
                elapsed = round(time.time() - t0, 1)
                alerts = api(c, "/JSON/core/view/alerts/", baseurl=base,
                             start=0, count=500).get("alerts", [])
                out[name] = {"zap_version": ver, "scan_completed": done,
                             "elapsed_s": elapsed, "n_alerts": len(alerts),
                             "alerts": [{"pluginId": a.get("pluginId"), "name": a.get("name"),
                                         "risk": a.get("risk"), "url": a.get("url")}
                                        for a in alerts]}
                print(name, "alerts:", len(alerts), "elapsed:", elapsed, "completed:", done)
        (ROOT / "results" / "zap_baseline.json").write_text(
            json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    finally:
        zap.terminate()
        upstream.terminate()
        for p in procs:
            p.terminate()


if __name__ == "__main__":
    main()
