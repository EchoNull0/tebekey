#!/usr/bin/env python3
"""oauth2-proxy (a widely deployed OpenID Connect relying party, written in Go,
nothing to do with our code) protects an upstream page with a real tebekey
server as its identity provider: discovery, PKCE, code exchange, ID token
verification, claims, cookies.

usage: oidc-product-test.py PATH-TO-TEBEKEY WORKDIR PATH-TO-OAUTH2-PROXY
"""
import base64, html, json, os, re, shutil, subprocess, sys, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import requests

binary, work, proxy_bin = sys.argv[1], sys.argv[2], os.path.abspath(sys.argv[3])
IDP_PORT, PROXY_PORT, UP_PORT = 18783, 4180, 4181
ISS = f"http://127.0.0.1:{IDP_PORT}"
PROXY = f"http://127.0.0.1:{PROXY_PORT}"
shutil.rmtree(work, ignore_errors=True)
os.makedirs(work)


def run(args, stdin=None):
    r = subprocess.run([binary, *args, "--data", work], input=stdin, text=True, capture_output=True)
    assert r.returncode == 0, (args, r.stderr)
    return r.stdout


results = []


def check(name, cond, detail=""):
    results.append(bool(cond))
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else f"  [{detail}]"))


def wait_for(url, tries=100):
    for _ in range(tries):
        try:
            urllib.request.urlopen(url, timeout=1).read()
            return
        except urllib.error.HTTPError:
            return  # it answered
        except Exception:
            time.sleep(0.2)
    raise SystemExit(f"{url} did not come up")


class Upstream(BaseHTTPRequestHandler):
    """The protected application: shows who the proxy says is calling."""

    def do_GET(self):
        body = json.dumps({k.lower(): v for k, v in self.headers.items()}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


run(["user", "add", "alice", "--email", "alice@example.test", "--name", "Alice A"], "correct horse\n")
run(["group", "add", "staff"]); run(["group", "member", "add", "staff", "alice"])
out = run(["client", "add", "proxy", "--redirect", f"{PROXY}/oauth2/callback", "--name", "oauth2-proxy"])
secret = re.search(r"client_secret: (\S+)", out).group(1)

up = ThreadingHTTPServer(("127.0.0.1", UP_PORT), Upstream)
threading.Thread(target=up.serve_forever, daemon=True).start()
idp = subprocess.Popen([binary, "serve", "--data", work, "--issuer", ISS, "--listen", f"127.0.0.1:{IDP_PORT}"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
proxy = None
try:
    wait_for(ISS + "/jwks.json")
    log = open(os.path.join(work, "proxy.log"), "w")
    cookie_secret = base64.urlsafe_b64encode(os.urandom(32)).decode()
    proxy = subprocess.Popen([
        proxy_bin, "--provider=oidc", f"--oidc-issuer-url={ISS}", "--client-id=proxy", f"--client-secret={secret}",
        f"--redirect-url={PROXY}/oauth2/callback", f"--upstream=http://127.0.0.1:{UP_PORT}",
        f"--http-address=127.0.0.1:{PROXY_PORT}", f"--cookie-secret={cookie_secret}", "--cookie-secure=false",
        "--email-domain=*", "--code-challenge-method=S256", "--skip-provider-button=true",
        "--insecure-oidc-allow-unverified-email=true", "--scope=openid profile email groups",
        "--oidc-groups-claim=groups", "--pass-user-headers=true", "--pass-access-token=true",
    ], stdout=log, stderr=subprocess.STDOUT)
    wait_for(PROXY + "/ping")

    s = requests.Session()
    page = s.get(PROXY + "/")  # no cookie: the proxy sends the browser to the IdP
    ok = page.status_code == 200 and page.url.startswith(ISS) and 'name="password"' in page.text
    check("the proxy discovers the IdP and sends the browser to its login", ok, f"{page.status_code} {page.url}")
    if ok:
        check("the authorization request carries a PKCE S256 challenge",
              "code_challenge_method=S256" in page.url and "code_challenge=" in page.url, page.url)
        csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
        action = html.unescape(re.search(r'action="([^"]+)"', page.text).group(1))
        wrong = s.post(ISS + action, data={"csrf": csrf, "username": "alice", "password": "wrong"})
        check("a wrong password stays on the IdP login", wrong.url.startswith(ISS) and "Wrong username or password" in wrong.text)
        csrf = re.search(r'name="csrf" value="([^"]+)"', wrong.text).group(1)
        done = s.post(ISS + action, data={"csrf": csrf, "username": "alice", "password": "correct horse"})
        try:
            seen = done.json()
        except Exception:
            seen = {}
            print("final page:", done.status_code, done.url, done.text[:500])
            print("--- proxy log ---")
            print(open(os.path.join(work, "proxy.log")).read()[-3000:])
        check("the code exchange and ID token verification succeed: the upstream is reached", "x-forwarded-user" in seen or "x-forwarded-email" in seen, seen)
        check("upstream sees the e-mail of the user", seen.get("x-forwarded-email") == "alice@example.test", seen.get("x-forwarded-email"))
        check("upstream sees an access token", bool(seen.get("x-forwarded-access-token")))
        info = s.get(PROXY + "/oauth2/userinfo")
        who = info.json() if info.status_code == 200 else {}
        check("the proxy's session knows the e-mail", who.get("email") == "alice@example.test", who)
        check("the groups claim reaches the proxy", who.get("groups") == ["staff"], who)
        # the access token the proxy holds works at our userinfo endpoint
        tok = seen.get("x-forwarded-access-token", "")
        ui = requests.get(ISS + "/userinfo", headers={"Authorization": "Bearer " + tok})
        check("that access token is accepted at /userinfo", ui.status_code == 200 and ui.json().get("email") == "alice@example.test", ui.text[:200])
        # a second visit needs no new login
        again = s.get(PROXY + "/")
        check("a later request uses the cookie, not a new login", again.status_code == 200 and again.url == PROXY + "/", again.url)
    # someone without the cookie is sent away again
    anon = requests.get(PROXY + "/")
    check("a visitor without a session is sent to the IdP", anon.url.startswith(ISS))
    # a user who is disabled cannot start a new session
    run(["user", "disable", "alice"])
    s3 = requests.Session()
    p3 = s3.get(PROXY + "/")
    csrf = re.search(r'name="csrf" value="([^"]+)"', p3.text).group(1)
    action = html.unescape(re.search(r'action="([^"]+)"', p3.text).group(1))
    r3 = s3.post(ISS + action, data={"csrf": csrf, "username": "alice", "password": "correct horse"})
    check("a disabled user cannot sign in", r3.url.startswith(ISS) and "x-forwarded" not in r3.text.lower())
finally:
    for p in (proxy, idp):
        if p:
            p.terminate()
            p.wait()
    up.shutdown()

print(f"{sum(results)}/{len(results)} checks passed")
sys.exit(0 if results and all(results) else 1)
