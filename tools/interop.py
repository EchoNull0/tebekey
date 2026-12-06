#!/usr/bin/env python3
"""Interoperability check: drive a real tebekey server with independent OIDC
client libraries (authlib, PyJWT). Not our own code deciding what is right.

usage: OIDC_VENV_PYTHON tools/interop.py PATH_TO_TEBEKEY_BINARY WORKDIR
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
run(["user", "add", "carol"], "carol password 1\n")
run(["user", "add", "dave"], "dave password 1\n")
totp_out = run(["user", "totp", "enable", "carol"])
totp_secret = re.search(r"secret: (\S+)", totp_out).group(1)
totp_uri = re.search(r"uri:\s+(\S+)", totp_out).group(1)

LPORT = 13899
ACS = "http://127.0.0.1:9/acs"
for name, sign in [("sp-assertion", "assertion"), ("sp-response", "response"), ("sp-both", "both")]:
    run(["saml", "sp", "add", f"https://{name}.example.test/metadata", "--acs", ACS, "--sign", sign, "--name", name])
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

    # --- introspection and revocation, by authlib's client implementation ---
    check("discovery advertises revocation and introspection", meta.get("revocation_endpoint") == ISS + "/revoke"
          and meta.get("introspection_endpoint") == ISS + "/introspect")
    rs = OAuth2Session("web", secret, token_endpoint_auth_method="client_secret_basic")
    i = rs.introspect_token(meta["introspection_endpoint"], token=tok["access_token"], token_type_hint="access_token").json()
    check("introspection: active access token", i["active"] is True and i["client_id"] == "web" and i["username"] == "alice")
    i = rs.introspect_token(meta["introspection_endpoint"], token="not-a-token").json()
    check("introspection: unknown token is inactive", i == {"active": False})
    rv = OAuth2Session("web", secret, token_endpoint_auth_method="client_secret_basic")
    rr = rv.revoke_token(meta["revocation_endpoint"], token=tok["access_token"], token_type_hint="access_token")
    check("revocation answers 200", rr.status_code == 200)
    ui2 = requests.get(meta["userinfo_endpoint"], headers={"Authorization": "Bearer " + tok["access_token"]})
    check("revoked access token no longer works", ui2.status_code == 401)
    i = rs.introspect_token(meta["introspection_endpoint"], token=tok["access_token"]).json()
    check("introspection: revoked token is inactive", i == {"active": False})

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

    # --- SAML with independent verifiers (lxml c14n + cryptography, and signxml) ---
    import base64, hashlib, zlib
    from lxml import etree
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.serialization import Encoding
    DS = "{http://www.w3.org/2000/09/xmldsig#}"
    SAML = "{urn:oasis:names:tc:SAML:2.0:assertion}"
    SAMLP = "{urn:oasis:names:tc:SAML:2.0:protocol}"
    md = etree.fromstring(requests.get(ISS + "/saml/metadata").content)
    cert_der = base64.b64decode(md.find(".//" + DS + "X509Certificate").text)
    cert = x509.load_der_x509_certificate(cert_der)
    check("hand-built certificate parses (cryptography)", cert.subject.rfc4514_string().startswith("CN=Tebekey SAML signing"))
    cert.public_key().verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), cert.signature_hash_algorithm)
    check("certificate is validly self-signed with SHA-256", cert.signature_hash_algorithm.name == "sha256")
    check("certificate key is RSA and currently valid", cert.public_key().key_size >= 2048 and cert.not_valid_before_utc.year == 2026)
    check("IdP metadata: SSO locations", len(md.findall(".//{urn:oasis:names:tc:SAML:2.0:metadata}SingleSignOnService")) == 2)

    def c14n(el):
        return etree.tostring(el, method="c14n", exclusive=True, with_comments=False)

    def verify_sig(sig):
        signed_info = sig.find(DS + "SignedInfo")
        ref = signed_info.find(DS + "Reference")
        target = sig.getparent()
        assert ref.get("URI") == "#" + target.get("ID"), "reference must point at the parent"
        assert signed_info.find(DS + "CanonicalizationMethod").get("Algorithm") == "http://www.w3.org/2001/10/xml-exc-c14n#"
        parent = target; idx = parent.index(sig); tail = sig.tail
        parent.remove(sig)
        digest = base64.b64encode(hashlib.sha256(c14n(target)).digest()).decode()
        parent.insert(idx, sig); sig.tail = tail
        if digest != ref.find(DS + "DigestValue").text:
            return False
        sv = base64.b64decode(sig.find(DS + "SignatureValue").text)
        try:
            cert.public_key().verify(sv, c14n(signed_info), padding.PKCS1v15(), hashes.SHA256())
        except Exception:
            return False
        return True

    def saml_login(sp_name, request_id, relay="rs-42", force=False):
        entity = f"https://{sp_name}.example.test/metadata"
        req = (f'<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" '
               f'ID="{request_id}" Version="2.0" IssueInstant="2026-12-06T00:00:00Z" AssertionConsumerServiceURL="{ACS}"><saml:Issuer>{entity}</saml:Issuer></samlp:AuthnRequest>')
        co = zlib.compressobj(wbits=-15)
        deflated = co.compress(req.encode()) + co.flush()
        q = urllib.parse.urlencode({"SAMLRequest": base64.b64encode(deflated).decode(), "RelayState": relay})
        web = requests.Session()
        page = web.get(f"{ISS}/saml/sso?{q}", allow_redirects=False)
        assert page.status_code == 200 and 'name="password"' in page.text, page.text[:300]
        fields = dict(re.findall(r'name="([^"]+)" value="([^"]*)"', page.text))
        import html as htmlmod
        fields = {k: htmlmod.unescape(v) for k, v in fields.items()}
        fields.update({"username": "alice", "password": "correct horse"})
        r = web.post(ISS + "/saml/sso", data=fields, allow_redirects=False)
        assert r.status_code == 200, r.text[:300]
        action = re.search(r'<form method="post" action="([^"]+)"', r.text).group(1)
        resp_b64 = htmlmod.unescape(re.search(r'name="SAMLResponse" value="([^"]+)"', r.text).group(1))
        relay_back = htmlmod.unescape(re.search(r'name="RelayState" value="([^"]*)"', r.text).group(1))
        return etree.fromstring(base64.b64decode(resp_b64)), action, relay_back, entity

    for sp_name, expect in [("sp-assertion", ["Assertion"]), ("sp-response", ["Response"]), ("sp-both", ["Assertion", "Response"])]:
        root, action, relay_back, entity = saml_login(sp_name, "_ireq_" + sp_name)
        sigs = root.findall(".//" + DS + "Signature")
        owners = sorted(etree.QName(sg.getparent()).localname for sg in sigs)
        check(f"{sp_name}: signed {'+'.join(expect)}", owners == sorted(expect))
        check(f"{sp_name}: every signature verifies (lxml exclusive c14n + RSA-SHA256)", all(verify_sig(sg) for sg in sigs))
        check(f"{sp_name}: RelayState and ACS preserved", relay_back == "rs-42" and action == ACS)
        a = root.find(SAML + "Assertion")
        check(f"{sp_name}: InResponseTo, audience, recipient", root.get("InResponseTo") == "_ireq_" + sp_name
              and a.find(f".//{SAML}Audience").text == entity
              and a.find(f".//{SAML}SubjectConfirmationData").get("Recipient") == ACS)
        if sp_name == "sp-both":
            # tampering after signing must be detected by both signatures
            for el in root.iter(SAML + "AttributeValue"):
                if el.text == "alice":
                    el.text = "admin"
            check("tampered assertion fails verification", not any(verify_sig(sg) for sg in root.findall(".//" + DS + "Signature")))

    # one standards-library verification as well: signxml on the detached assertion
    root, _, _, _ = saml_login("sp-assertion", "_ireq_signxml")
    from signxml import XMLVerifier
    assertion = root.find(SAML + "Assertion")
    verified = XMLVerifier().verify(etree.tostring(assertion), x509_cert=cert.public_bytes(Encoding.PEM).decode(), expect_references=1)
    check("signxml verifies the assertion", verified.signed_xml.get("ID") == assertion.get("ID"))

    # --- TOTP with an independent implementation (pyotp) ---
    import pyotp
    totp = pyotp.TOTP(totp_secret)
    check("otpauth URI is well formed (pyotp parses it)", pyotp.parse_uri(totp_uri).secret == totp_secret)
    v = "t" * 64
    cc = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).decode().rstrip("=")
    q = urllib.parse.urlencode(dict(client_id="spa", redirect_uri=CB, response_type="code", scope="openid", code_challenge=cc, code_challenge_method="S256"))
    import html as htmlmod
    web = requests.Session()
    page = web.get(f"{ISS}/authorize?{q}", allow_redirects=False)
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    r1 = web.post(f"{ISS}/authorize?{q}", data={"csrf": csrf, "username": "carol", "password": "carol password 1"}, allow_redirects=False)
    check("password alone leads to the code page, no redirect", r1.status_code == 200 and 'name="code"' in r1.text and "location" not in r1.headers)
    csrf2 = re.search(r'name="csrf" value="([^"]+)"', r1.text).group(1)
    token = htmlmod.unescape(re.search(r'name="mfa_token" value="([^"]+)"', r1.text).group(1))
    r2 = web.post(f"{ISS}/authorize?{q}", data={"csrf": csrf2, "mfa_token": token, "code": totp.now()}, allow_redirects=False)
    check("code from pyotp completes the login", r2.status_code == 303 and "code=" in r2.headers["location"])
    # LDAP: password followed by the current code (carol is not in ldap-readers, so only the bind is checked)
    now_code = totp.at(time.time() + 30)  # next step: the one used above must not work again
    c = Connection(srv, "uid=carol,ou=users,dc=example,dc=com", "carol password 1" + now_code)
    check("LDAP bind with password+code", c.bind())
    c.unbind()
    c = Connection(srv, "uid=carol,ou=users,dc=example,dc=com", "carol password 1")
    check("LDAP bind with password only is refused", not c.bind())

    # --- passkeys with an independent virtual authenticator (cbor2 + cryptography) ---
    import cbor2, json, os as _os
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes as H
    ORIGIN = ISS
    RPID = "127.0.0.1"
    def b64u(b): return base64.urlsafe_b64encode(b).decode().rstrip("=")
    def unb64u(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    class VirtualAuthenticator:
        def __init__(self):
            self.key = ec.generate_private_key(ec.SECP256R1())
            self.cred_id = _os.urandom(32); self.counter = 0
        def cose(self):
            n = self.key.public_key().public_numbers()
            return cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
        def create(self, challenge):
            cd = json.dumps({"type": "webauthn.create", "challenge": challenge, "origin": ORIGIN, "crossOrigin": False}).encode()
            ad = hashlib.sha256(RPID.encode()).digest() + bytes([0x45]) + (0).to_bytes(4, "big") + b"\0" * 16 + len(self.cred_id).to_bytes(2, "big") + self.cred_id + self.cose()
            return cd, cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": ad})
        def get(self, challenge, user_handle):
            self.counter += 1
            cd = json.dumps({"type": "webauthn.get", "challenge": challenge, "origin": ORIGIN, "crossOrigin": False}).encode()
            ad = hashlib.sha256(RPID.encode()).digest() + bytes([0x05]) + self.counter.to_bytes(4, "big")
            sig = self.key.sign(ad + hashlib.sha256(cd).digest(), ec.ECDSA(H.SHA256()))
            return {"id": b64u(self.cred_id), "type": "public-key", "response": {
                "clientDataJSON": b64u(cd), "authenticatorData": b64u(ad), "signature": b64u(sig), "userHandle": b64u(user_handle)}}
    va = VirtualAuthenticator()
    web = requests.Session()
    page = web.get(f"{ISS}/account", allow_redirects=False)
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    r = web.post(f"{ISS}/account", data={"csrf": csrf, "username": "dave", "password": "dave password 1"}, allow_redirects=False)
    check("account login with password", r.status_code == 303 and "wk_session" in web.cookies)
    acct = web.get(f"{ISS}/account")
    acsrf = re.search(r'data-csrf="([^"]+)"', acct.text).group(1)
    check("account page served with a strict CSP (script-src 'self')", [d.strip() for d in acct.headers["content-security-policy"].split(";") if d.strip().startswith("script-src")] == ["script-src 'self'"])
    check("webauthn.js is served", "navigator.credentials" in web.get(f"{ISS}/static/webauthn.js").text)
    jh = {"content-type": "application/json"}
    wrong = web.post(f"{ISS}/account/passkey/begin", json={"csrf": acsrf, "password": "nope"}, headers=jh)
    check("adding a passkey needs the current password", wrong.status_code == 403)
    opts = web.post(f"{ISS}/account/passkey/begin", json={"csrf": acsrf, "password": "dave password 1"}, headers=jh).json()["publicKey"]
    check("creation options: ES256, attestation none, UV required", opts["pubKeyCredParams"][0]["alg"] == -7 and opts["attestation"] == "none" and opts["authenticatorSelection"]["userVerification"] == "required" and opts["rp"]["id"] == RPID)
    cd, att = va.create(opts["challenge"])
    fin = web.post(f"{ISS}/account/passkey/finish", json={"csrf": acsrf, "name": "virtual", "credential": {"id": b64u(va.cred_id), "type": "public-key", "response": {"clientDataJSON": b64u(cd), "attestationObject": b64u(att)}}}, headers=jh)
    check("passkey registration accepted", fin.status_code == 200 and fin.json().get("ok"))
    user_handle = unb64u(opts["user"]["id"])
    anon = requests.Session()
    page = anon.get(f"{ISS}/account", allow_redirects=False)
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    ch = anon.post(f"{ISS}/webauthn/login/begin").json()["publicKey"]["challenge"]
    assertion = va.get(ch, user_handle)
    r = anon.post(f"{ISS}/account", data={"csrf": csrf, "passkey": json.dumps(assertion)}, allow_redirects=False)
    check("passkey sign-in (usernameless) gives a session", r.status_code == 303 and "wk_session" in anon.cookies)
    page = requests.Session().get(f"{ISS}/account")
    csrf = re.search(r'name="csrf" value="([^"]+)"', page.text).group(1)
    r = requests.post(f"{ISS}/account", data={"csrf": csrf, "passkey": json.dumps(assertion)}, cookies={"wk_csrf": csrf}, allow_redirects=False)
    check("replaying the same assertion is refused", r.status_code == 200 and "not accepted" in r.text)
finally:
    server.terminate()
    try:
        server.wait(5)
    except Exception:
        server.kill()

bad = [n for n, ok in checks if not ok]
print(f"\n{len(checks) - len(bad)}/{len(checks)} checks passed")
sys.exit(1 if bad else 0)
