#!/usr/bin/env python3
"""Passkey registration and sign-in in a real browser (Chromium with a CDP
virtual authenticator) against a real tebekey server.

usage: browser-test.py PATH-TO-TEBEKEY WORKDIR

Needs playwright with chromium installed. The issuer is http://localhost:PORT
because WebAuthn does not accept an IP address as the relying party id.
"""
import base64, hashlib, http.server, os, threading, re, shutil, subprocess, sys, time, urllib.parse, urllib.request

from playwright.sync_api import sync_playwright

binary, work = sys.argv[1], sys.argv[2]
PORT = 18283
ISS = f"http://localhost:{PORT}"
CB = "http://localhost:18999/cb"
shutil.rmtree(work, ignore_errors=True)
os.makedirs(work)


def run(args, stdin=None):
    r = subprocess.run([binary, *args, "--data", work], input=stdin, text=True, capture_output=True)
    assert r.returncode == 0, (args, r.stderr)
    return r.stdout


run(["user", "add", "alice", "--name", "Alice A"], "correct horse\n")
run(["group", "add", "admins"]); run(["group", "member", "add", "admins", "alice"])
run(["client", "add", "spa", "--redirect", CB, "--public"])
server = subprocess.Popen([binary, "serve", "--data", work, "--issuer", ISS, "--listen", f"127.0.0.1:{PORT}"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
results = []
landed = []


class Callback(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        landed.append(self.path)
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def log_message(self, *a):
        pass


cb_server = http.server.ThreadingHTTPServer(("127.0.0.1", 18999), Callback)
threading.Thread(target=cb_server.serve_forever, daemon=True).start()


def check(name, cond):
    results.append(bool(cond))
    print(("ok   " if cond else "FAIL ") + name)


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


try:
    for _ in range(50):
        try:
            urllib.request.urlopen(ISS + "/jwks.json", timeout=1).read()
            break
        except Exception:
            time.sleep(0.1)

    with sync_playwright() as p:
        browser = p.chromium.launch()
        ctx = browser.new_context()
        page = ctx.new_page()
        cdp = ctx.new_cdp_session(page)
        cdp.send("WebAuthn.enable")
        cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
            "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}})

        # 1. password sign-in to the account page, then add a passkey
        page.goto(ISS + "/account")
        page.fill("input[name=username]", "alice")
        page.fill("input[name=password]", "correct horse")
        page.click("button[type=submit]")
        page.wait_for_selector("#passkey-register")
        check("account page loads after password sign-in", "/account" in page.url)
        page.fill("#passkey-name", "virtual")
        page.fill("#passkey-password", "correct horse")
        page.click("#passkey-register")
        page.wait_for_selector("li:has-text('virtual')", timeout=15000)  # no string eval: the page's CSP forbids it
        check("passkey registered and listed", True)

        # 2. drop the session cookies: only the passkey can sign in now
        ctx.clear_cookies()
        verifier = b64(os.urandom(32))
        challenge = b64(hashlib.sha256(verifier.encode()).digest())
        q = urllib.parse.urlencode({"client_id": "spa", "redirect_uri": CB, "response_type": "code",
                                    "scope": "openid", "state": "s1", "nonce": "n1",
                                    "code_challenge": challenge, "code_challenge_method": "S256"})
        page.goto(ISS + "/authorize?" + q)
        page.click("#passkey-login")
        page.wait_for_url(re.compile(r"localhost:18999/cb"), timeout=15000)
        check("passkey sign-in redirects to the client with a code", landed and "code=" in landed[0] and "state=s1" in landed[0])

        # 3. signed out again
        ctx.clear_cookies()
        page.goto(ISS + "/account")
        check("signed-out account page asks for sign-in", page.query_selector("input[name=password]") is not None)

        # 4. the administration, used like a person would: sign in, create a user, find them, delete them
        ctx.clear_cookies()
        page.goto(ISS + "/admin")
        page.fill("input[name=username]", "alice")
        page.fill("input[name=password]", "correct horse")
        page.click("button[type=submit]")
        page.wait_for_selector("nav")
        check("admin overview shows after sign-in", page.inner_text("h1") == "Overview")
        page.click("nav >> text=Users")
        page.fill("form[action='/admin/users/create'] input[name=username]", "newuser")
        page.fill("form[action='/admin/users/create'] input[name=password]", "a long enough password")
        page.click("form[action='/admin/users/create'] button")
        page.wait_for_selector("h1:has-text('User newuser')")
        check("created user opens on their page", True)
        page.click("nav >> text=Users")
        page.fill("input[name=q]", "newu")
        page.click("form.row button")
        check("search finds the new user", page.query_selector("table >> text=newuser") is not None)
        page.click("table >> text=newuser")
        page.fill("input[name=confirm]", "newuser")
        page.click("button:has-text('Delete the account for good')")
        page.wait_for_selector("p.ok")
        check("user deleted with a confirmation", "deleted" in page.inner_text("p.ok"))
        page.click("nav >> text=Audit log")
        check("audit log lists the admin actions", "admin.user.create" in page.inner_text("table"))

        # 5. an RS256-only authenticator: the registration options are narrowed to alg -257 in the
        # browser, so the credential the (second, fresh) virtual authenticator makes is an RSA key
        ctx2 = browser.new_context()
        page2 = ctx2.new_page()
        cdp2 = ctx2.new_cdp_session(page2)
        cdp2.send("WebAuthn.enable")
        cdp2.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "internal", "hasResidentKey": True,
            "hasUserVerification": True, "isUserVerified": True, "automaticPresenceSimulation": True}})
        seen = []

        def narrow(route):
            resp = route.fetch()
            data = resp.json()
            data["publicKey"]["pubKeyCredParams"] = [c for c in data["publicKey"]["pubKeyCredParams"] if c["alg"] == -257]
            seen.append(data["publicKey"]["pubKeyCredParams"])
            route.fulfill(response=resp, json=data)

        page2.route("**/account/passkey/begin", narrow)
        page2.goto(ISS + "/account")
        page2.fill("input[name=username]", "alice")
        page2.fill("input[name=password]", "correct horse")
        page2.click("button[type=submit]")
        page2.wait_for_selector("#passkey-register")
        page2.fill("#passkey-name", "rsa-virtual")
        page2.fill("#passkey-password", "correct horse")
        page2.click("#passkey-register")
        try:
            page2.wait_for_selector("li:has-text('rsa-virtual')", timeout=15000)
            registered = True
        except Exception:
            registered = False
            print("account page after the RS256 attempt:", page2.inner_text("body")[:500])
        check("an RS256 passkey registers (only -257 offered)", registered and seen == [[{"type": "public-key", "alg": -257}]])
        landed.clear()
        ctx2.clear_cookies()
        verifier2 = b64(os.urandom(32))
        challenge2 = b64(hashlib.sha256(verifier2.encode()).digest())
        q2 = urllib.parse.urlencode({"client_id": "spa", "redirect_uri": CB, "response_type": "code",
                                     "scope": "openid", "state": "s2", "nonce": "n2",
                                     "code_challenge": challenge2, "code_challenge_method": "S256"})
        page2.goto(ISS + "/authorize?" + q2)
        page2.click("#passkey-login")
        try:
            page2.wait_for_url(re.compile(r"localhost:18999/cb"), timeout=15000)
        except Exception:
            print("page after the RS256 sign-in attempt:", page2.inner_text("body")[:500])
        check("RS256 passkey sign-in redirects to the client with a code", landed and "code=" in landed[0] and "state=s2" in landed[0])
        browser.close()
finally:
    cb_server.shutdown()
    server.terminate()
    server.wait()

print(f"{sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)
