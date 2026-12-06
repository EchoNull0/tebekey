#!/usr/bin/env python3
"""SimpleSAMLphp, a widely used SAML service provider, signs in against a
real tebekey server in each signature mode. The service providers are
registered from SimpleSAMLphp's own metadata, so metadata import is covered too.

usage: saml-product-test.py PATH-TO-TEBEKEY WORKDIR SSP_DIR

SSP_DIR is a composer install of simplesamlphp/simplesamlphp (PHP 8.1+ on PATH).
"""
import base64, html, json, os, re, shutil, subprocess, sys, time, urllib.request

import requests
from lxml import etree

binary, work, ssp = sys.argv[1], sys.argv[2], os.path.abspath(sys.argv[3])
IDP_PORT, SP_PORT = 18683, 8099
ISS = f"http://127.0.0.1:{IDP_PORT}"
SP = f"http://127.0.0.1:{SP_PORT}"
MODES = ["assertion", "response", "both"]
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


def wait_for(url):
    for _ in range(100):
        try:
            urllib.request.urlopen(url, timeout=1).read()
            return
        except Exception:
            time.sleep(0.2)
    raise SystemExit(f"{url} did not come up")


run(["user", "add", "alice", "--email", "alice@example.test", "--name", "Alice A"], "correct horse\n")
run(["group", "add", "staff"]); run(["group", "member", "add", "staff", "alice"])
run(["saml", "key", "list", "--issuer", ISS])  # creates the signing certificate
idp = subprocess.Popen([binary, "serve", "--data", work, "--issuer", ISS, "--listen", f"127.0.0.1:{IDP_PORT}"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
php = None
try:
    wait_for(ISS + "/jwks.json")
    md = etree.fromstring(requests.get(ISS + "/saml/metadata").content)
    cert = md.find(".//{http://www.w3.org/2000/09/xmldsig#}X509Certificate").text.strip()
    entity = md.get("entityID")

    # --- configure SimpleSAMLphp as a service provider of this IdP ---
    cfg = os.path.join(ssp, "config")
    os.makedirs(cfg, exist_ok=True)
    def template(name):
        for p in (os.path.join(ssp, "config-templates", name), os.path.join(cfg, name),
                  os.path.join(cfg, name + ".dist"), os.path.join(ssp, "config", name + ".dist")):
            if os.path.exists(p):
                return p
        raise SystemExit(f"no template for {name}; the install has: {sorted(os.listdir(ssp))} / {sorted(os.listdir(cfg))}")
    for name in ("config.php", "authsources.php"):
        src = template(name)
        if os.path.abspath(src) != os.path.abspath(os.path.join(cfg, name)):
            shutil.copy(src, os.path.join(cfg, name))
    for d in ("ssp-tmp", "ssp-cache", "ssp-data", "ssp-sessions"):
        os.makedirs(os.path.join(work, d), exist_ok=True)
    work_abs = os.path.abspath(work)
    with open(os.path.join(cfg, "config.php"), "a") as f:
        f.write(f"""
$config['baseurlpath'] = '{SP}/';
$config['secretsalt'] = 'tebekey-interop-test-salt-0123456789';
$config['auth.adminpassword'] = 'admin';
$config['technicalcontact_email'] = 'na@example.test';
$config['timezone'] = 'UTC';
$config['logging.handler'] = 'errorlog';
$config['store.type'] = 'phpsession';
$config['tempdir'] = '{work_abs}/ssp-tmp';
$config['cachedir'] = '{work_abs}/ssp-cache';
$config['datadir'] = '{work_abs}/ssp-data';
$config['session.phpsession.savepath'] = '{work_abs}/ssp-sessions';
$config['session.cookie.secure'] = false;  // the test talks plain http on loopback
$config['session.cookie.samesite'] = 'Lax';
""")
    with open(os.path.join(cfg, "authsources.php"), "a") as f:
        for m in MODES:
            f.write(f"""
$config['sp-{m}'] = [
    'saml:SP',
    'entityID' => '{SP}/sp-{m}',
    'idp' => '{entity}',
];
""")
    os.makedirs(os.path.join(ssp, "metadata"), exist_ok=True)
    with open(os.path.join(ssp, "metadata", "saml20-idp-remote.php"), "w") as f:
        f.write(f"""<?php
$metadata['{entity}'] = [
    'entityid' => '{entity}',
    'SingleSignOnService' => [['Binding' => 'urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect', 'Location' => '{ISS}/saml/sso']],
    'certData' => '{cert}',
];
""")
    with open(os.path.join(ssp, "public", "whoami.php"), "w") as f:
        f.write("""<?php
require_once __DIR__ . '/../vendor/autoload.php';
$src = $_GET['as'];
$as = new \\SimpleSAML\\Auth\\Simple($src);
$as->requireAuth(['ReturnTo' => 'http://127.0.0.1:8099/whoami.php?as=' . $src]);
$n = $as->getAuthData('saml:sp:NameID');
$nameid = is_object($n) ? (method_exists($n, 'getContent') ? $n->getContent() : (method_exists($n, 'getValue') ? $n->getValue() : (string)$n)) : $n;
header('Content-Type: application/json');
echo json_encode(['attributes' => $as->getAttributes(), 'nameid' => $nameid]);
""")
    php = subprocess.Popen(["php", "-S", f"127.0.0.1:{SP_PORT}", "-t", os.path.join(ssp, "public")],
                           stdout=subprocess.DEVNULL, stderr=open(os.path.join(work, "php.log"), "w"),
                           env={**os.environ, "SIMPLESAMLPHP_CONFIG_DIR": cfg})
    wait_for(SP + "/whoami.php?as=none") if False else time.sleep(2)

    # --- register each SSP source from its own metadata ---
    for m in MODES:
        r = requests.get(f"{SP}/module.php/saml/sp/metadata.php/sp-{m}")
        if not (r.status_code == 200 and b"EntityDescriptor" in r.content):
            text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", re.sub(r"(?s)<(style|script).*?</\1>", "", r.text)))
            log = open(os.path.join(work, "php.log")).read()[-3000:]
            raise SystemExit(f"metadata for sp-{m}: HTTP {r.status_code}\n{text[:1500]}\n--- php log ---\n{log}")
        path = os.path.join(work, f"sp-{m}.xml")
        open(path, "w").write(r.text)
        run(["saml", "sp", "add", "--metadata", path, "--name", f"ssp-{m}", "--name-id", "email", "--sign", m])
    check("SimpleSAMLphp metadata imports for all three modes", len(run(["saml", "sp", "list"]).split()) >= 3)

    for m in MODES:
        s = requests.Session()
        page = s.get(f"{SP}/whoami.php", params={"as": f"sp-{m}"})  # follows the redirect to the IdP
        ok_form = page.status_code == 200 and 'name="password"' in page.text and page.url.startswith(ISS)
        check(f"{m}: the service provider sends the browser to the IdP login", ok_form, f"{page.status_code} {page.url} {page.text[:200]}")
        if not ok_form:
            continue
        fields = {k: html.unescape(v) for k, v in re.findall(r'name="([^"]+)" value="([^"]*)"', page.text)}
        fields.update({"username": "alice", "password": "correct horse"})
        r = s.post(ISS + "/saml/sso", data=fields)
        action = html.unescape(re.search(r'<form method="post" action="([^"]+)"', r.text).group(1))
        resp = {k: html.unescape(v) for k, v in re.findall(r'name="([^"]+)" value="([^"]*)"', r.text)}
        check(f"{m}: the IdP answers with a form for the service provider's ACS", "SAMLResponse" in resp and action.startswith(SP), action)
        print("cookies before ACS:", [(c.name, c.domain, c.path, c.secure) for c in s.cookies])
        print("RelayState seen at the ACS:", resp.get("RelayState"))
        final = s.post(action, data=resp)
        try:
            who = final.json()
        except Exception:
            who = {}
            text = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", re.sub(r"(?s)<(style|script).*?</\1>", "", final.text)))
            print(f"ACS answered HTTP {final.status_code}: {text[:600]}")
            print("--- php log (tail) ---")
            print(open(os.path.join(work, "php.log")).read()[-5000:])
        check(f"{m}: SimpleSAMLphp accepts the response and starts a session", "attributes" in who, final.text[:300])
        attrs = who.get("attributes", {})
        check(f"{m}: NameID is the e-mail address", who.get("nameid") == "alice@example.test", who.get("nameid"))
        check(f"{m}: attributes arrive", attrs.get("uid") == ["alice"] and attrs.get("mail") == ["alice@example.test"]
              and attrs.get("groups") == ["staff"] and attrs.get("displayName") == ["Alice A"], attrs)
        # a forged response must not be accepted
        forged = dict(resp)
        xml = base64.b64decode(resp["SAMLResponse"]).decode().replace("alice@example.test", "root@example.test")
        forged["SAMLResponse"] = base64.b64encode(xml.encode()).decode()
        s2 = requests.Session()
        p2 = s2.get(f"{SP}/whoami.php", params={"as": f"sp-{m}"})
        bad = s2.post(action, data=forged)
        check(f"{m}: a modified response is refused", "attributes" not in bad.text, bad.text[:200])
finally:
    for p in (php, idp):
        if p:
            p.terminate()
            p.wait()

print(f"{sum(results)}/{len(results)} checks passed")
sys.exit(0 if results and all(results) else 1)
