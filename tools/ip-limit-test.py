#!/usr/bin/env python3
"""Per-address login limit against a real server behind a "proxy".

The test client plays the reverse proxy on 127.0.0.1, which the server is told
to trust, and sets X-Forwarded-For to impersonate different clients.

usage: ip-limit-test.py PATH-TO-TEBEKEY WORKDIR
"""
import os, re, shutil, subprocess, sys, time, urllib.request

import requests

binary, work = sys.argv[1], sys.argv[2]
PORT = 18483
ISS = f"http://127.0.0.1:{PORT}"
shutil.rmtree(work, ignore_errors=True)
os.makedirs(work)


def run(args, stdin=None):
    r = subprocess.run([binary, *args, "--data", work], input=stdin, text=True, capture_output=True)
    assert r.returncode == 0, (args, r.stderr)
    return r.stdout


run(["user", "add", "alice"], "correct horse\n")
run(["client", "add", "spa", "--redirect", "http://127.0.0.1:9/cb", "--public"])
results = []


def check(name, cond, detail=""):
    results.append(bool(cond))
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else f"  [{detail}]"))


def start(extra):
    p = subprocess.Popen([binary, "serve", "--data", work, "--issuer", ISS, "--listen", f"127.0.0.1:{PORT}", *extra],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            urllib.request.urlopen(ISS + "/jwks.json", timeout=1).read()
            return p
        except Exception:
            time.sleep(0.1)
    raise SystemExit("server did not start")


QUERY = "client_id=spa&redirect_uri=http%3A%2F%2F127.0.0.1%3A9%2Fcb&response_type=code&scope=openid&state=s&code_challenge=" + "A" * 43 + "&code_challenge_method=S256"


def try_login(user, password, xff=None):
    s = requests.Session()
    page = s.get(f"{ISS}/authorize?{QUERY}")
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    action = re.search(r'action="([^"]+)"', page.text).group(1).replace("&amp;", "&")
    h = {"X-Forwarded-For": xff} if xff else {}
    r = s.post(ISS + action, data={"csrf": csrf, "username": user, "password": password}, headers=h, allow_redirects=False)
    return r


def spray(xff, n=55):
    for i in range(n):
        try_login(f"nobody{i}", "Summer2026!", xff)


server = start(["--trusted-proxies", "127.0.0.1"])
try:
    spray("198.51.100.7")
    r = try_login("alice", "correct horse", "198.51.100.7")
    check("sprayed address is refused even with the right password", r.status_code == 200 and "Too many" in r.text, r.status_code)
    r = try_login("alice", "correct horse", "203.0.113.5")
    check("another client behind the same proxy signs in", r.status_code == 303, r.status_code)
    # a client cannot hide behind a forged chain: the proxy appends the real address on the right
    r = try_login("alice", "correct horse", "203.0.113.99, 198.51.100.7")
    check("forged left-hand entries do not help", r.status_code == 200 and "Too many" in r.text, r.status_code)
finally:
    server.terminate(); server.wait()

# restart without trusting the peer: the header must be ignored, all requests are 127.0.0.1
server = start([])
try:
    spray("198.51.100.7")
    r = try_login("alice", "correct horse", "203.0.113.5")
    check("without trusted proxies the header is ignored (all clients are the peer)",
          r.status_code == 200 and "Too many" in r.text, r.status_code)
finally:
    server.terminate(); server.wait()

print(f"{sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)
