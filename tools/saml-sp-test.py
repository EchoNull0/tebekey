#!/usr/bin/env python3
"""A real SAML service provider library (python3-saml, which verifies with
libxmlsec1) signs in against a real tebekey server, for each signature mode.
Our own code does not decide what counts as a valid response.

usage: saml-sp-test.py PATH-TO-TEBEKEY WORKDIR

Needs python3-saml (pip) and libxmlsec1 with its development files.
"""
import base64, html, os, re, shutil, subprocess, sys, time, urllib.parse, urllib.request

import requests
from lxml import etree
from onelogin.saml2.auth import OneLogin_Saml2_Auth

binary, work = sys.argv[1], sys.argv[2]
PORT = 18383
ISS = f"http://localhost:{PORT}"
ACS = "http://localhost:18999/acs"
shutil.rmtree(work, ignore_errors=True)
os.makedirs(work)


def run(args, stdin=None):
    r = subprocess.run([binary, *args, "--data", work], input=stdin, text=True, capture_output=True)
    assert r.returncode == 0, (args, r.stderr)
    return r.stdout


run(["user", "add", "alice", "--email", "alice@example.test", "--name", "Alice A"], "correct horse\n")
run(["group", "add", "staff"]); run(["group", "member", "add", "staff", "alice"])
MODES = ["assertion", "response", "both"]
for mode in MODES:
    run(["saml", "sp", "add", f"https://sp-{mode}.example.test/metadata", "--acs", ACS, "--sign", mode,
         "--name", mode, "--name-id", "email"])
server = subprocess.Popen([binary, "serve", "--data", work, "--issuer", ISS, "--listen", f"127.0.0.1:{PORT}"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
results = []


def check(name, cond, detail=""):
    results.append(bool(cond))
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else f"  [{detail}]"))


try:
    for _ in range(50):
        try:
            urllib.request.urlopen(ISS + "/jwks.json", timeout=1).read()
            break
        except Exception:
            time.sleep(0.1)

    md = etree.fromstring(requests.get(ISS + "/saml/metadata").content)
    ns = {"md": "urn:oasis:names:tc:SAML:2.0:metadata", "ds": "http://www.w3.org/2000/09/xmldsig#"}
    idp_entity = md.get("entityID")
    cert = md.find(".//ds:X509Certificate", ns).text.strip()

    def settings(mode):
        sec = {"wantAssertionsSigned": mode in ("assertion", "both"),
               "wantMessagesSigned": mode in ("response", "both"),
               "rejectDeprecatedAlgorithm": True}
        return {
            "strict": True, "debug": False,
            "sp": {"entityId": f"https://sp-{mode}.example.test/metadata",
                   "assertionConsumerService": {"url": ACS, "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"},
                   "NameIDFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"},
            "idp": {"entityId": idp_entity,
                    "singleSignOnService": {"url": ISS + "/saml/sso", "binding": "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"},
                    "x509cert": cert},
            "security": sec,
        }

    def req_data(post=None):
        return {"https": "off", "http_host": "localhost:18999", "script_name": "/acs", "server_port": "18999",
                "get_data": {}, "post_data": post or {}}

    def sign_in(mode, tamper=False):
        auth = OneLogin_Saml2_Auth(req_data(), settings(mode))
        url = auth.login(return_to="/after")
        request_id = auth.get_last_request_id()
        web = requests.Session()
        page = web.get(url, allow_redirects=False)
        assert page.status_code == 200 and 'name="password"' in page.text, page.text[:300]
        fields = {k: html.unescape(v) for k, v in re.findall(r'name="([^"]+)" value="([^"]*)"', page.text)}
        fields.update({"username": "alice", "password": "correct horse"})
        r = web.post(ISS + "/saml/sso", data=fields, allow_redirects=False)
        assert r.status_code == 200, r.text[:300]
        saml_response = html.unescape(re.search(r'name="SAMLResponse" value="([^"]+)"', r.text).group(1))
        relay = html.unescape(re.search(r'name="RelayState" value="([^"]*)"', r.text).group(1))
        if tamper:
            xml = base64.b64decode(saml_response).decode()
            assert "alice@example.test" in xml
            saml_response = base64.b64encode(xml.replace("alice@example.test", "admin@example.test").encode()).decode()
        auth2 = OneLogin_Saml2_Auth(req_data({"SAMLResponse": saml_response, "RelayState": relay}), settings(mode))
        auth2.process_response(request_id=request_id)
        return auth2, relay

    for mode in MODES:
        a, relay = sign_in(mode)
        check(f"{mode}: library accepts the response", not a.get_errors() and a.is_authenticated(),
              f"{a.get_errors()} {a.get_last_error_reason()}")
        check(f"{mode}: NameID is the email", a.get_nameid() == "alice@example.test", a.get_nameid())
        check(f"{mode}: RelayState comes back", relay == "/after", relay)
        attrs = a.get_attributes()
        flat = {k: v for k, v in attrs.items()}
        check(f"{mode}: attributes present", bool(flat) and any("alice" in str(v).lower() or "Alice" in str(v) for v in flat.values()), flat)
        t, _ = sign_in(mode, tamper=True)
        check(f"{mode}: a tampered response is refused", bool(t.get_errors()) and not t.is_authenticated(), "accepted")
finally:
    server.terminate()
    server.wait()

print(f"{sum(results)}/{len(results)} checks passed")
sys.exit(0 if all(results) else 1)
