"""Run Schemathesis baseline against both SynthShop targets (bounded, local-only)."""
import subprocess, sys, os, time, httpx

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def start(name, vuln, port):
    env = {**dict(os.environ), 'VULN': vuln, 'PORT': str(port)}
    f = open(f'/tmp/{name}.log', 'w')
    return subprocess.Popen([sys.executable, f'{ROOT}/benchmark/synthshop.py'],
                            env=env, stdout=f, stderr=f, cwd=f'{ROOT}/benchmark')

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
    f = open('/tmp/upstream.log', 'w')
    return subprocess.Popen([sys.executable, '-c', code], stdout=f, stderr=f)

def wait_up(url, timeout=20):
    end = time.time() + timeout
    while time.time() < end:
        try:
            if httpx.get(url, timeout=2.0).status_code == 200:
                return True
        except Exception:
            time.sleep(0.3)
    return False

procs = [start_up()]
time.sleep(1)
procs.append(start('vuln', '1', 8801))
procs.append(start('safe', '0', 8802))
try:
    for name, port in [('vuln', 8801), ('safe', 8802)]:
        assert wait_up(f'http://127.0.0.1:{port}/spec.json'), name
        cmd = ['st', 'run', f'http://127.0.0.1:{port}/spec.json',
               '--max-examples=30', '--checks=all',
               f'--report-json-path=/tmp/st_{name}.json']
        t0 = time.time()
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=600, cwd=ROOT)
            rc, tail = p.returncode, (p.stdout[-6000:] + '\n===STDERR===\n' + p.stderr[-3000:])
        except subprocess.TimeoutExpired:
            rc, tail = 'TIMEOUT', 'killed after 600s'
        open(f'/tmp/st_{name}.log', 'w').write(tail)
        print(name, 'exit', rc, 'elapsed', round(time.time() - t0, 1), 's')
finally:
    for x in procs:
        x.terminate()
