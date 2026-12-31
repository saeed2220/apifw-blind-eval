"""Schemathesis WITH authentication context (review fix #2):
mints a lab JWT for alice using the same SECRET as the benchmark and passes it
as a static Authorization header. Same bounded settings as the unauth run.
"""
import subprocess, sys, os, time, base64, json, hmac, httpx

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SECRET = b"lab-secret-key"

def b64u(d):
    return base64.urlsafe_b64encode(d).rstrip(b"=").decode()

def mint(uid, role):
    h = b64u(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    p = b64u(json.dumps({"uid": uid, "role": role, "iat": int(time.time()),
                         "exp": int(time.time()) + 3600}, separators=(",", ":")).encode())
    s = b64u(hmac.new(SECRET, f"{h}.{p}".encode(), "sha256").digest())
    return f"{h}.{p}.{s}"

def start(name, vuln, port):
    env = {**dict(os.environ), 'VULN': vuln, 'PORT': str(port)}
    return subprocess.Popen([sys.executable, f'{ROOT}/benchmark/synthshop.py'],
                            env=env, stdout=open(f'/tmp/{name}_stauth.log', 'w'),
                            stderr=subprocess.STDOUT, cwd=f'{ROOT}/benchmark')

def start_up():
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
    return subprocess.Popen([sys.executable, '-c', code],
                            stdout=open('/tmp/upstream_stauth.log', 'w'), stderr=subprocess.STDOUT)

def wait_up(url, timeout=25):
    end = time.time() + timeout
    while time.time() < end:
        try:
            if httpx.get(url, timeout=2.0).status_code == 200:
                return True
        except Exception:
            time.sleep(0.3)
    return False

TOKEN = mint(2, "customer")  # alice
procs = [start_up()]
time.sleep(1)
procs.append(start('vuln', '1', 8801))
procs.append(start('safe', '0', 8802))
try:
    for name, port in [('vuln', 8801), ('safe', 8802)]:
        assert wait_up(f'http://127.0.0.1:{port}/spec.json'), name
        cmd = ['st', 'run', f'http://127.0.0.1:{port}/spec.json',
               '--max-examples=30', '--checks=all',
               f'--header=Authorization: Bearer {TOKEN}',
               f'--report-json-path=/tmp/st_auth_{name}.json']
        t0 = time.time()
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=600, cwd=ROOT)
            rc = p.returncode
        except subprocess.TimeoutExpired:
            rc = 'TIMEOUT'
        print(name, 'exit', rc, 'elapsed', round(time.time() - t0, 1), 's')
finally:
    for x in procs:
        x.terminate()
