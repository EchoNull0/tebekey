#!/usr/bin/env python3
"""Grafana (a widely deployed OpenID Connect relying party, run from its
official Docker image, nothing to do with our code) signs users in through a
real tebekey server with its "generic OAuth" login: PKCE, code exchange,
claims mapping, role mapping from the groups claim.

usage: grafana-test.py PATH-TO-TEBEKEY WORKDIR
"""
import base64, html, os, re, shutil, subprocess, sys, time, urllib.request

import requests

binary, work = sys.argv[1], sys.argv[2]
IDP_PORT, GF_PORT = 18784, 3000
ISS = f"http://127.0.0.1:{IDP_PORT}"
GF = f"http://127.0.0.1:{GF_PORT}"
NAME = "tebekey-grafana-test"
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


def wait_for(url, tries=150):
    for _ in range(tries):
        try:
            urllib.request.urlopen(url, timeout=1).read()
            return
        except urllib.error.HTTPError:
            return
        except Exception:
            time.sleep(0.4)
    raise SystemExit(f"{url} did not come up")


def login_as(user, password):
    s = requests.Session()
    page = s.get(GF + "/login/generic_oauth")  # follows the redirect to the IdP
    if "password" not in page.text or not page.url.startswith(ISS):
        return s, page
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    action = html.unescape(re.search(r'action="([^"]+)"', page.text).group(1))
    return s, s.post(ISS + action, data={"csrf": csrf, "username": user, "password": password})


run(["user", "add", "alice", "--email", "alice@example.test", "--name", "Alice A"], "correct horse\n")
run(["user", "add", "bob", "--email", "bob@example.test", "--name", "Bob B"], "correct horse\n")
run(["group", "add", "staff"]); run(["group", "member", "add", "staff", "alice"])
out = run(["client", "add", "grafana", "--redirect", f"{GF}/login/generic_oauth", "--name", "Grafana"])
secret = re.search(r"client_secret: (\S+)", out).group(1)

idp = subprocess.Popen([binary, "serve", "--data", work, "--issuer", ISS, "--listen", f"127.0.0.1:{IDP_PORT}"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
env = {
    "GF_SERVER_HTTP_ADDR": "127.0.0.1", "GF_SERVER_HTTP_PORT": str(GF_PORT), "GF_SERVER_ROOT_URL": GF,
    "GF_AUTH_GENERIC_OAUTH_ENABLED": "true", "GF_AUTH_GENERIC_OAUTH_NAME": "Tebekey",
    "GF_AUTH_GENERIC_OAUTH_CLIENT_ID": "grafana", "GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET": secret,
    "GF_AUTH_GENERIC_OAUTH_SCOPES": "openid profile email groups",
    "GF_AUTH_GENERIC_OAUTH_AUTH_URL": ISS + "/authorize", "GF_AUTH_GENERIC_OAUTH_TOKEN_URL": ISS + "/token",
    "GF_AUTH_GENERIC_OAUTH_API_URL": ISS + "/userinfo", "GF_AUTH_GENERIC_OAUTH_USE_PKCE": "true",
    "GF_AUTH_GENERIC_OAUTH_EMAIL_ATTRIBUTE_PATH": "email",
    "GF_AUTH_GENERIC_OAUTH_LOGIN_ATTRIBUTE_PATH": "preferred_username",
    "GF_AUTH_GENERIC_OAUTH_NAME_ATTRIBUTE_PATH": "name",
    "GF_AUTH_GENERIC_OAUTH_ROLE_ATTRIBUTE_PATH": "contains(groups[*], 'staff') && 'Editor' || 'Viewer'",
    "GF_AUTH_GENERIC_OAUTH_ALLOW_SIGN_UP": "true",
}
cmd = ["docker", "run", "-d", "--name", NAME, "--network", "host"]
for k, v in env.items():
    cmd += ["-e", f"{k}={v}"]
cmd.append("grafana/grafana-oss:latest")
try:
    subprocess.run(cmd, check=True, capture_output=True)
    wait_for(ISS + "/jwks.json")
    wait_for(GF + "/api/health")

    s, done = login_as("alice", "wrong")
    check("Grafana sends the browser to the IdP; a wrong password stays on its login",
          done.url.startswith(ISS) and "Wrong username or password" in done.text, done.url)
    s, done = login_as("alice", "correct horse")
    me = s.get(GF + "/api/user")
    who = me.json() if me.status_code == 200 else {}
    check("alice is signed in to Grafana after the code exchange", me.status_code == 200, f"{me.status_code} {done.url} {done.text[:300]}")
    check("e-mail mapped", who.get("email") == "alice@example.test", who)
    check("login mapped from preferred_username", who.get("login") == "alice", who)
    check("name mapped", who.get("name") == "Alice A", who)
    orgs = s.get(GF + "/api/user/orgs")
    check("a member of group staff becomes Editor",
          orgs.status_code == 200 and orgs.json() and orgs.json()[0].get("role") == "Editor", orgs.text[:200])

    s2, done2 = login_as("bob", "correct horse")
    me2 = s2.get(GF + "/api/user/orgs")
    check("bob (no group) becomes Viewer",
          me2.status_code == 200 and me2.json() and me2.json()[0].get("role") == "Viewer", me2.text[:200])

    run(["user", "disable", "bob"])
    s3, done3 = login_as("bob", "correct horse")
    check("a disabled user cannot sign in", s3.get(GF + "/api/user").status_code != 200)
finally:
    logs = subprocess.run(["docker", "logs", "--tail", "40", NAME], capture_output=True, text=True)
    if not all(results) or not results:
        print("--- grafana log ---")
        print(logs.stdout[-3000:], logs.stderr[-3000:])
    subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
    idp.terminate()
    idp.wait()

print(f"{sum(results)}/{len(results)} checks passed")
sys.exit(0 if results and all(results) else 1)
