#!/usr/bin/env python3
"""Memory and latency with a large user table (default 10000 users).

usage: python3 tools/measure-large.py PATH_TO_TEBEKEY_RELEASE_BINARY WORKDIR [USERS]
Needs ldap3 for the LDAP part. Users are imported with one shared argon2 hash so the
setup is quick; every login still pays for a real argon2 verification. Memory is the
peak RSS from getrusage(RUSAGE_CHILDREN) after the server exits (the real maximum).
"""
import resource, base64, hashlib, json, os, re, shutil, subprocess, sys, threading, time, urllib.parse, urllib.request, urllib.error, statistics

binary, work = sys.argv[1], sys.argv[2]
N = int(sys.argv[3]) if len(sys.argv) > 3 else 10000
PORT, LPORT = 18283, 13899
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
    run(["user", "add", "seed"], "correct horse\n")
    h = json.loads(run(["user", "export"]))["users"][0]["password_hash"]
    path = os.path.join(work, "users.json")
    json.dump({"users": [dict(username=f"user{i:05d}", password_hash=h, email=f"user{i:05d}@example.test",
                              name=f"User {i}", groups=["staff"] + (["ldap-readers"] if i == 0 else []),
                              attributes={"department": [f"dept{i % 50}"]}) for i in range(N)]}, open(path, "w"))
    t0 = time.perf_counter(); out = run(["user", "import", path]).strip()
    print(f"import of {N} users: {time.perf_counter()-t0:.1f} s ({out})")
    run(["client", "add", "spa", "--redirect", CB, "--public"])
    run(["ldap", "attrs", "department"])
    print(f"database size: {os.path.getsize(os.path.join(work, 'tebekey.db'))/1024/1024:.1f} MiB" if os.path.exists(os.path.join(work, 'tebekey.db')) else os.listdir(work))

def login_flow(user):
    v = base64.urlsafe_b64encode(os.urandom(40)).decode().rstrip("=")
    c = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).decode().rstrip("=")
    q = urllib.parse.urlencode(dict(client_id="spa", redirect_uri=CB, response_type="code", scope="openid", code_challenge=c, code_challenge_method="S256"))
    t0 = time.perf_counter()
    st, h, b = call(f"{BASE}/authorize?{q}")
    csrf = re.search(r'name="csrf" value="([^"]+)"', b).group(1)
    st, h, b = call(f"{BASE}/authorize?{q}", urllib.parse.urlencode(dict(csrf=csrf, username=user, password="correct horse")),
                    {"Cookie": "wk_csrf=" + csrf, "Content-Type": "application/x-www-form-urlencoded"})
    assert st == 303, (st, b)
    code = urllib.parse.parse_qs(urllib.parse.urlparse(h["location"]).query)["code"][0]
    st, h, b = call(f"{BASE}/token", urllib.parse.urlencode(dict(grant_type="authorization_code", client_id="spa", code=code, redirect_uri=CB, code_verifier=v)),
                    {"Content-Type": "application/x-www-form-urlencoded"})
    assert st == 200, b
    return time.perf_counter() - t0

def mib(x): return x / (1024 * 1024) if sys.platform == "darwin" else x / 1024
def peak(): return mib(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
SERVE = [binary, "serve", "--data", work, "--issuer", BASE, "--listen", f"127.0.0.1:{PORT}",
         "--ldap-listen", f"127.0.0.1:{LPORT}", "--ldap-base", "dc=example,dc=com"]
def start():
    t0 = time.perf_counter()
    p = subprocess.Popen(SERVE, stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
    for _ in range(500):
        try: urllib.request.urlopen(BASE + "/jwks.json", timeout=1); break
        except Exception: time.sleep(0.02)
    return p, time.perf_counter() - t0

prepare()
p, t = start(); time.sleep(3); p.terminate(); p.wait()
print(f"ready after {t:.2f} s; idle 3 s: peak RSS {peak():.1f} MiB (the import ran in separate processes, after which children max is the idle server's or the import's, whichever is larger)")
p, t = start()
lat = [login_flow(f"user{(i*251)%N:05d}") for i in range(40)]
print(f"40 sequential logins: median {statistics.median(lat)*1000:.0f} ms, p95 {sorted(lat)[int(len(lat)*0.95)]*1000:.0f} ms, peak RSS so far {peak():.1f} MiB")

out = []; lock = threading.Lock()
def worker(k):
    for j in range(5):
        d = login_flow(f"user{(k*997+j*31)%N:05d}")
        with lock: out.append(d)
ts = [threading.Thread(target=worker, args=(k,)) for k in range(16)]
t0 = time.perf_counter(); [t.start() for t in ts]; [t.join() for t in ts]; tot = time.perf_counter() - t0
print(f"16 clients x 5 logins: {len(out)/tot:.0f}/s, median {statistics.median(out)*1000:.0f} ms, peak RSS so far {peak():.1f} MiB")

try:
    from ldap3 import Server, Connection, SUBTREE
    s = Server("127.0.0.1", port=LPORT)
    c = Connection(s, "uid=user00000,ou=users,dc=example,dc=com", "correct horse", auto_bind=True)
    t0 = time.perf_counter()
    c.search("dc=example,dc=com", "(objectClass=*)", SUBTREE, attributes=["uid", "mail", "memberOf", "department"])
    t_all = time.perf_counter() - t0
    t0 = time.perf_counter()
    c.search("dc=example,dc=com", "(department=dept7)", SUBTREE, attributes=["uid"])
    t_f = time.perf_counter() - t0
    print(f"LDAP (reader): full subtree {len(c.entries) and 'ok'} in {t_all*1000:.0f} ms; (department=dept7) in {t_f*1000:.0f} ms, {len(c.entries)} entries; peak RSS so far {peak():.1f} MiB")
    t0 = time.perf_counter()
    for i in range(20):
        c2 = Connection(s, f"uid=user{(i*313)%N:05d},ou=users,dc=example,dc=com", "correct horse", auto_bind=True)
        c2.search(f"uid=user{(i*313)%N:05d},ou=users,dc=example,dc=com", "(objectClass=*)", attributes=["uid"]); c2.unbind()
    print(f"LDAP bind+read of own entry, 20 times: {(time.perf_counter()-t0)/20*1000:.0f} ms each; peak RSS so far {peak():.1f} MiB")
except ImportError:
    print("ldap3 not installed: LDAP skipped")
p.terminate(); p.wait()
print(f"peak RSS overall {peak():.1f} MiB")
