#!/usr/bin/env python3
"""Interoperability check: drive a real wicket server with independent OIDC
client libraries (authlib, PyJWT). Not our own code deciding what is right.

usage: OIDC_VENV_PYTHON tools/interop.py PATH_TO_WICKET_BINARY WORKDIR
"""
import os, re, subprocess, sys, time, shutil, urllib.parse
import requests
import jwt as pyjwt
from authlib.integrations.requests_client import OAuth2Session
from authlib.jose import JsonWebKey, jwt as ajwt
from authlib.oidc.core import CodeIDToken

binary, work = sys.argv[1], sys.argv[2]
PORT = 18181
ISS = f"http://127.0.0.1:{PORT}"
CB = "http://127.0.0.1:9/cb"
shutil.rmtree(work, ignore_errors=True)
os.makedirs(work)

def run(args, stdin=None):
    r = subprocess.run([binary, *args, "--data", work], input=stdin, text=True, capture_output=True)
    assert r.returncode == 0, (args, r.stderr)
    return r.stdout

run(["user", "add", "alice", "--email", "alice@example.test", "--name", "Alice A"], "correct horse\n")
run(["group", "add", "staff"]); run(["group", "member", "add", "staff", "alice"])
out = run(["client", "add", "web", "--redirect", CB, "--post-logout", "http://127.0.0.1:9/bye"])
secret = re.search(r"client_secret: (\S+)", out).group(1)
run(["client", "add", "spa", "--redirect", CB, "--public"])

LPORT = 13899
run(["user", "add", "svc", "--name", "Directory Reader"], "service pass 1\n")
run(["group", "add", "ldap-readers"]); run(["group", "member", "add", "ldap-readers", "svc"])
server = subprocess.Popen([binary, "serve", "--data", work, "--issuer", ISS, "--listen", f"127.0.0.1:{PORT}",
                           "--ldap-listen", f"127.0.0.1:{LPORT}", "--ldap-base", "dc=example,dc=com"],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
checks = []
def check(name, cond):
    checks.append((name, bool(cond)))
    print(("ok   " if cond else "FAIL ") + name)

try:
    for _ in range(50):
        try:
            requests.get(ISS + "/jwks.json", timeout=1); break
        except Exception:
            time.sleep(0.1)

    meta = requests.get(ISS + "/.well-known/openid-configuration").json()
    for k in ["issuer", "authorization_endpoint", "token_endpoint", "jwks_uri", "response_types_supported",
              "subject_types_supported", "id_token_signing_alg_values_supported"]:
        check(f"discovery has {k}", k in meta)
    check("issuer matches", meta["issuer"] == ISS)
    check("RS256 advertised", "RS256" in meta["id_token_signing_alg_values_supported"])

    def login_and_get_code(client, scope, extra=None, verifier=None):
        s = client
        url, state = s.create_authorization_url(meta["authorization_endpoint"], nonce="nonce-123", code_verifier=verifier, **(extra or {}))
        web = requests.Session()
        page = web.get(url, allow_redirects=False)
        assert page.status_code == 200, page.text
        csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
        action = re.search(r'action="([^"]+)"', page.text).group(1).replace("&amp;", "&")
        r = web.post(ISS + action, data={"csrf": csrf, "username": "alice", "password": "correct horse"}, allow_redirects=False)
        assert r.status_code == 303, r.text
        return r.headers["location"], state, web

    # --- confidential client, code + PKCE, offline_access ---
    verifier = "v" * 64
    c = OAuth2Session("web", secret, scope="openid profile email groups offline_access", redirect_uri=CB,
                      code_challenge_method="S256", token_endpoint_auth_method="client_secret_basic")
    loc, state, web = login_and_get_code(c, "", verifier=verifier)
    q = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
    check("state round-trips", q["state"][0] == state)
    check("iss in authorization response (RFC 9207)", q["iss"][0] == ISS)
    tok = c.fetch_token(meta["token_endpoint"], authorization_response=loc, code_verifier=verifier)
    check("token_type Bearer", tok["token_type"].lower() == "bearer")
    check("refresh token issued", "refresh_token" in tok)

    jwks = JsonWebKey.import_key_set(requests.get(meta["jwks_uri"]).json())
    claims = ajwt.decode(tok["id_token"], jwks, claims_cls=CodeIDToken,
                         claims_options={"iss": {"value": ISS}, "aud": {"value": "web"}})
    claims.validate(leeway=5)
    check("authlib validates id_token (iss, aud, exp, iat)", True)
    check("nonce echoed", claims["nonce"] == "nonce-123")
    import hashlib, base64
    want = base64.urlsafe_b64encode(hashlib.sha256(tok["access_token"].encode()).digest()[:16]).decode().rstrip("=")
    check("at_hash matches access token (RFC: left half of SHA-256)", claims["at_hash"] == want)
    key = jwks.keys[0]
    p = pyjwt.decode(tok["id_token"], key=pyjwt.algorithms.RSAAlgorithm.from_jwk(key.as_dict()), algorithms=["RS256"],
                     audience="web", issuer=ISS, options={"require": ["exp", "iat", "iss", "aud", "sub"]})
    check("PyJWT verifies signature independently", p["sub"])
    check("groups claim", p["groups"] == ["staff"])
    ui = requests.get(meta["userinfo_endpoint"], headers={"Authorization": "Bearer " + tok["access_token"]}).json()
    check("userinfo sub equals id_token sub", ui["sub"] == p["sub"])
    check("userinfo profile+email", ui["name"] == "Alice A" and ui["email"] == "alice@example.test")

    # --- refresh rotation and reuse ---
    t2 = c.refresh_token(meta["token_endpoint"], refresh_token=tok["refresh_token"])
    check("refresh returns new refresh token", t2["refresh_token"] != tok["refresh_token"])
    r = requests.post(meta["token_endpoint"], data={"grant_type": "refresh_token", "refresh_token": tok["refresh_token"]},
                      auth=("web", secret))
    check("old refresh token rejected", r.status_code == 400 and r.json()["error"] == "invalid_grant")
    r = requests.post(meta["token_endpoint"], data={"grant_type": "refresh_token", "refresh_token": t2["refresh_token"]},
                      auth=("web", secret))
    check("reuse revoked the whole family", r.status_code == 400)

    # --- public client, PKCE only ---
    pc = OAuth2Session("spa", scope="openid", redirect_uri=CB, code_challenge_method="S256", token_endpoint_auth_method="none")
    loc, state, _ = login_and_get_code(pc, "", verifier="p" * 64)
    pt = pc.fetch_token(meta["token_endpoint"], authorization_response=loc, code_verifier="p" * 64)
    check("public client gets tokens with PKCE", "id_token" in pt)
    r = requests.post(meta["token_endpoint"], data={"grant_type": "authorization_code", "client_id": "spa",
                      "code": "x", "redirect_uri": CB, "code_verifier": "p" * 64})
    check("bad code rejected with invalid_grant", r.json()["error"] == "invalid_grant")

    # --- logout ---
    lo = web.get(f"{ISS}/logout?client_id=web&post_logout_redirect_uri={urllib.parse.quote('http://127.0.0.1:9/bye')}&state=x", allow_redirects=False)
    check("logout asks for confirmation", lo.status_code == 200 and "Sign out" in lo.text)

    # --- LDAP with an independent client (ldap3) ---
    from ldap3 import Server, Connection, ALL, SUBTREE, BASE, LEVEL
    from ldap3.core.exceptions import LDAPBindError
    srv = Server("127.0.0.1", port=LPORT, get_info=ALL)
    anon = Connection(srv, auto_bind=True)
    check("ldap3 reads root DSE (naming context)", "dc=example,dc=com" in [str(x) for x in srv.info.naming_contexts])
    check("ldap3: LDAP v3 advertised", "3" in [str(x) for x in srv.info.supported_ldap_versions])
    check("anonymous search refused", not anon.search("dc=example,dc=com", "(objectClass=*)") and anon.result["result"] == 50)
    anon.unbind()
    user = Connection(srv, "uid=alice,ou=users,dc=example,dc=com", "correct horse", auto_bind=True)
    check("user bind OK", user.bound)
    user.search("dc=example,dc=com", "(objectClass=inetOrgPerson)", search_scope=SUBTREE, attributes=["uid", "mail", "memberOf", "cn"])
    check("user sees exactly their own entry", [e.entry_dn for e in user.entries] == ["uid=alice,ou=users,dc=example,dc=com"])
    e = user.entries[0]
    check("attributes mapped (mail, cn, memberOf)", e.mail.value == "alice@example.test" and e.cn.value == "Alice A" and "cn=staff,ou=groups,dc=example,dc=com" in e.memberOf.values)
    check("who am I", user.extend.standard.who_am_i() == "dn:uid=alice,ou=users,dc=example,dc=com")
    check("write refused", not user.add("uid=x,ou=users,dc=example,dc=com", "inetOrgPerson", {"cn": "x", "sn": "x"}) and user.result["result"] == 53)
    user.unbind()
    try:
        Connection(srv, "uid=alice,ou=users,dc=example,dc=com", "wrong", auto_bind=True)
        check("wrong password rejected", False)
    except LDAPBindError:
        check("wrong password rejected", True)
    rd = Connection(srv, "uid=svc,ou=users,dc=example,dc=com", "service pass 1", auto_bind=True)
    rd.search("ou=users,dc=example,dc=com", "(|(uid=alice)(mail=*@example.test))", search_scope=LEVEL, attributes=["uid"])
    check("reader finds users with OR filter", sorted(str(x.uid) for x in rd.entries) == ["alice"])
    rd.search("dc=example,dc=com", "(&(objectClass=groupOfNames)(member=uid=alice,ou=users,dc=example,dc=com))", attributes=["cn"])
    check("reader finds groups by member", [str(x.cn) for x in rd.entries] == ["staff"])
    rd.search("ou=users,dc=example,dc=com", "(cn=Dir*)", attributes=["uid"], size_limit=1)
    check("substring filter works", [str(x.uid) for x in rd.entries] == ["svc"])
    rd.unbind()
    import socket
    def raw(data):
        c = socket.create_connection(("127.0.0.1", LPORT), timeout=5); c.sendall(data)
        try:
            got = c.recv(4096); more = c.recv(4096)
        except socket.timeout:
            got, more = b"timeout", b"timeout"
        c.close(); return got, more
    got, more = raw(b"\xff\xff\xff garbage")
    check("garbage gets a notice of disconnection and a close", b"1.3.6.1.4.1.1466.20036" in got and more == b"")
    got, more = raw(bytes([0x30, 0x84, 0x7f, 0xff, 0xff, 0xff]))
    check("a 2 GiB length claim is refused, not buffered", b"1.3.6.1.4.1.1466.20036" in got and more == b"")
    check("server still answers after abuse", Connection(srv, auto_bind=True).bound)
finally:
    server.terminate()
    try:
        server.wait(5)
    except Exception:
        server.kill()

bad = [n for n, ok in checks if not ok]
print(f"\n{len(checks) - len(bad)}/{len(checks)} checks passed")
sys.exit(1 if bad else 0)
