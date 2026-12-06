#!/usr/bin/env python3
"""Peak memory and login latency of a release build.

usage: python3 tools/measure.py PATH_TO_TEBEKEY_RELEASE_BINARY WORKDIR
Peak RSS comes from getrusage(RUSAGE_CHILDREN) after the server has exited,
so it is the real maximum, not a sample. Needs only the standard library.
"""
import base64, hashlib, os, re, resource, shutil, subprocess, sys, threading, time, urllib.parse, urllib.request, urllib.error, html, statistics

binary, work = sys.argv[1], sys.argv[2]
PORT = 18282
BASE = f"http://127.0.0.1:{PORT}"
CB = "http://127.0.0.1:9/cb"

class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
op = urllib.request.build_opener(NoRedir)

def call(url, data=None, headers=None):
    r = urllib.request.Request(url, data=data.encode() if data else None, headers=headers or {})
    try: x = op.open(r)
    except urllib.error.HTTPError as ex: x = ex
    return x.status, dict(x.headers), x.read().decode()

def run(args, stdin=None):
    r = subprocess.run([binary, *args, "--data", work], input=stdin, text=True, capture_output=True)
    assert r.returncode == 0, r.stderr
    return r.stdout

def prepare():
    shutil.rmtree(work, ignore_errors=True); os.makedirs(work)
    run(["user", "add", "alice"], "correct horse\n")
    run(["client", "add", "spa", "--redirect", CB, "--public"])

def login_flow():
    v = base64.urlsafe_b64encode(os.urandom(40)).decode().rstrip("=")
    c = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).decode().rstrip("=")
    q = urllib.parse.urlencode(dict(client_id="spa", redirect_uri=CB, response_type="code", scope="openid", code_challenge=c, code_challenge_method="S256"))
    t0 = time.perf_counter()
    st, h, b = call(f"{BASE}/authorize?{q}")
    csrf = re.search(r'name="csrf" value="([^"]+)"', b).group(1)
    st, h, b = call(f"{BASE}/authorize?{q}", urllib.parse.urlencode(dict(csrf=csrf, username="alice", password="correct horse")),
                    {"Cookie": "wk_csrf=" + csrf, "Content-Type": "application/x-www-form-urlencoded"})
    assert st == 303, (st, b)
    code = urllib.parse.parse_qs(urllib.parse.urlparse(h["location"]).query)["code"][0]
    st, h, b = call(f"{BASE}/token", urllib.parse.urlencode(dict(grant_type="authorization_code", client_id="spa", code=code, redirect_uri=CB, code_verifier=v)),
                    {"Content-Type": "application/x-www-form-urlencoded"})
    assert st == 200, b
    return time.perf_counter() - t0

def server_session(label, work_fn):
    prepare()
    before = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    p = subprocess.Popen([binary, "serve", "--data", work, "--issuer", BASE, "--listen", f"127.0.0.1:{PORT}"], stderr=subprocess.DEVNULL)
    for _ in range(100):
        try: urllib.request.urlopen(BASE + "/jwks.json", timeout=1); break
        except Exception: time.sleep(0.05)
    result = work_fn()
    p.terminate(); p.wait()
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    return peak, result

def mib(x): return x / (1024 * 1024) if sys.platform == "darwin" else x / 1024

# children ru_maxrss is the max over all children so far, so run the smallest scenario first.
peak_idle, _ = server_session("idle", lambda: time.sleep(3))
print(f"idle for 3 s, after one JWKS request: peak RSS {mib(peak_idle):.1f} MiB")

def sequential():
    return [login_flow() for _ in range(40)]
peak_seq, lat = server_session("sequential", sequential)
print(f"40 sequential logins: median {statistics.median(lat)*1000:.0f} ms, p95 {sorted(lat)[int(len(lat)*0.95)]*1000:.0f} ms, peak RSS {mib(peak_seq):.1f} MiB")

def concurrent():
    out = []; lock = threading.Lock()
    def worker():
        for _ in range(5):
            d = login_flow()
            with lock: out.append(d)
    ts = [threading.Thread(target=worker) for _ in range(16)]
    t0 = time.perf_counter()
    [t.start() for t in ts]; [t.join() for t in ts]
    return out, time.perf_counter() - t0
peak_con, (lat, total) = server_session("concurrent", concurrent)
print(f"16 clients x 5 logins at once: {len(lat)} logins in {total:.1f} s ({len(lat)/total:.0f}/s), median {statistics.median(lat)*1000:.0f} ms, peak RSS {mib(peak_con):.1f} MiB")
print(f"binary size: {os.path.getsize(binary)/1024/1024:.1f} MiB")
