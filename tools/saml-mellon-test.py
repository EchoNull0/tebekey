#!/usr/bin/env python3
"""mod_auth_mellon (Apache, lasso) as a SAML service provider of a real tebekey
server, in each signature mode. Registered from the metadata mellon generated.

usage: saml-mellon-test.py PATH-TO-TEBEKEY WORKDIR
Needs apache2 and libapache2-mod-auth-mellon installed (Debian/Ubuntu layout), openssl.
"""
import base64, glob, html, os, re, shutil, subprocess, sys, time, urllib.request

import requests

binary, work = sys.argv[1], os.path.abspath(sys.argv[2])
IDP_PORT, SP_PORT = 18684, 8098
ISS = f"http://127.0.0.1:{IDP_PORT}"
SP = f"http://127.0.0.1:{SP_PORT}"
MODES = ["assertion", "response", "both"]
shutil.rmtree(work, ignore_errors=True)
os.makedirs(work)
results = []


def run(args, stdin=None):
    r = subprocess.run([binary, *args, "--data", os.path.join(work, "idp")], input=stdin, text=True, capture_output=True)
    assert r.returncode == 0, (args, r.stderr)
    return r.stdout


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


def find(*patterns):
    for p in patterns:
        hits = glob.glob(p)
        if hits:
            return hits[0]
    raise SystemExit(f"not found: {patterns}")


mod = find("/usr/lib/apache2/modules/mod_auth_mellon.so")
files = subprocess.run(["dpkg", "-L", "libapache2-mod-auth-mellon"], capture_output=True, text=True).stdout.split()
print("package files:", [f for f in files if "metadata" in f or "bin" in f])
script = next((f for f in files if "create_metadata" in f and os.path.isfile(f)), None) or find("/usr/sbin/mellon_create_metadata*")
mods = "/usr/lib/apache2/modules"
sp_dir = os.path.join(work, "sp")
os.makedirs(os.path.join(sp_dir, "cgi"))
os.makedirs(os.path.join(sp_dir, "run"))

run(["user", "add", "alice", "--email", "alice@example.test", "--name", "Alice A"], "correct horse\n")
run(["group", "add", "staff"]); run(["group", "member", "add", "staff", "alice"])
run(["saml", "key", "list", "--issuer", ISS])
idp = subprocess.Popen([binary, "serve", "--data", os.path.join(work, "idp"), "--issuer", ISS, "--listen", f"127.0.0.1:{IDP_PORT}"],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
apache = None
try:
    wait_for(ISS + "/jwks.json")
    open(os.path.join(sp_dir, "idp.xml"), "wb").write(requests.get(ISS + "/saml/metadata").content)
    gens = {}
    conf = f"""ServerRoot "{sp_dir}"
PidFile {sp_dir}/run/httpd.pid
Listen 127.0.0.1:{SP_PORT}
ServerName 127.0.0.1
ErrorLog {sp_dir}/error.log
LogLevel info
DefaultRuntimeDir {sp_dir}/run
LoadModule mpm_prefork_module {mods}/mod_mpm_prefork.so
LoadModule authz_core_module {mods}/mod_authz_core.so
LoadModule authn_core_module {mods}/mod_authn_core.so
LoadModule authz_user_module {mods}/mod_authz_user.so
LoadModule authz_host_module {mods}/mod_authz_host.so
LoadModule env_module {mods}/mod_env.so
LoadModule alias_module {mods}/mod_alias.so
LoadModule cgi_module {mods}/mod_cgi.so
LoadModule auth_mellon_module {mod}
MellonLockFile {sp_dir}/run/mellon-lock
"""
    cgi = os.path.join(sp_dir, "cgi", "whoami")
    open(cgi, "w").write("#!/bin/bash\necho 'Content-Type: text/plain'\necho\nenv | grep '^MELLON_' | sort\necho \"REMOTE_USER=$REMOTE_USER\"\n")
    os.chmod(cgi, 0o755)
    for m in MODES:
        d = os.path.join(sp_dir, m)
        os.makedirs(d)
        r = subprocess.run(["bash", script, f"{SP}/{m}/mellon/metadata", f"{SP}/{m}/mellon"], cwd=d, capture_output=True, text=True)
        print(r.stdout[-300:], r.stderr[-300:])
        gens[m] = {ext: find(os.path.join(d, f"*.{ext}")) for ext in ("key", "cert", "xml")}
        conf += f"""
ScriptAlias /{m}/whoami {cgi}
<Location /{m}>
  MellonEnable "info"
  MellonEndpointPath /{m}/mellon
  MellonSPPrivateKeyFile {gens[m]['key']}
  MellonSPCertFile {gens[m]['cert']}
  MellonSPMetadataFile {gens[m]['xml']}
  MellonIdPMetadataFile {sp_dir}/idp.xml
  MellonSubjectConfirmationDataAddressCheck Off
</Location>
<Location /{m}/whoami>
  MellonEnable "auth"
  AuthType "Mellon"
  Require valid-user
</Location>
"""
        run(["saml", "sp", "add", "--metadata", gens[m]["xml"], "--name", f"mellon-{m}", "--name-id", "email", "--sign", m])
    print("mellon SP metadata:", open(gens[MODES[0]]["xml"]).read()[:500])
    open(os.path.join(sp_dir, "httpd.conf"), "w").write(conf)
    for exe in ("apache2", "/usr/sbin/apache2"):
        try:
            apache = subprocess.Popen([exe, "-X", "-f", os.path.join(sp_dir, "httpd.conf")],
                                      stdout=open(os.path.join(work, "apache.out"), "w"), stderr=subprocess.STDOUT)
            break
        except FileNotFoundError:
            continue
    time.sleep(2)
    if apache.poll() is not None:
        t = subprocess.run(["apache2", "-t", "-f", os.path.join(sp_dir, "httpd.conf")], capture_output=True, text=True)
        log = os.path.join(sp_dir, "error.log")
        raise SystemExit("apache exited (code %s): " % apache.returncode + open(os.path.join(work, "apache.out")).read()[-2000:]
                         + "\n-t: " + t.stdout[-800:] + t.stderr[-800:]
                         + "\nerror.log: " + (open(log).read()[-2000:] if os.path.exists(log) else "(none)"))

    check("mod_auth_mellon metadata imports for all three modes", len(run(["saml", "sp", "list"]).split()) >= 3)

    for m in MODES:
        s = requests.Session()
        page = s.get(f"{SP}/{m}/whoami")
        ok_form = page.status_code == 200 and 'name="password"' in page.text and page.url.startswith(ISS)
        check(f"{m}: the service provider sends the browser to the IdP login", ok_form, f"{page.status_code} {page.url} {page.text[:200]}")
        if not ok_form:
            print(open(os.path.join(sp_dir, "error.log")).read()[-3000:])
            continue
        fields = {k: html.unescape(v) for k, v in re.findall(r'name="([^"]+)" value="([^"]*)"', page.text)}
        fields.update({"username": "alice", "password": "correct horse"})
        r = s.post(ISS + "/saml/sso", data=fields)
        mt = re.search(r'<form method="post" action="([^"]+)"', r.text)
        action = html.unescape(mt.group(1)) if mt else ""
        resp = {k: html.unescape(v) for k, v in re.findall(r'name="([^"]+)" value="([^"]*)"', r.text)}
        check(f"{m}: the IdP answers with a form for the ACS", "SAMLResponse" in resp and action.startswith(SP), action)
        final = s.post(action, data=resp)
        body = final.text
        if "MELLON_NAME_ID" not in body:
            print(f"{m}: HTTP {final.status_code} {body[:400]}\n--- apache error.log ---\n" + open(os.path.join(sp_dir, "error.log")).read()[-4000:])
        check(f"{m}: mellon accepts the response and starts a session", "MELLON_NAME_ID" in body, body[:300])
        check(f"{m}: NameID is the e-mail address", "MELLON_NAME_ID=alice@example.test" in body, body[:300])
        check(f"{m}: attributes arrive", "alice@example.test" in body and "staff" in body and "Alice A" in body and "alice" in body, body[:600])
        # single logout: mellon sends a signed LogoutRequest, the IdP ends its session and answers signed
        lo = s.get(f"{SP}/{m}/mellon/logout", params={"ReturnTo": f"{SP}/{m}/whoami"})
        asked_again = lo.status_code == 200 and 'name="password"' in lo.text and lo.url.startswith(ISS)
        if not asked_again:
            print(f"{m}: after logout HTTP {lo.status_code} {lo.url} {lo.text[:300]}\n" + open(os.path.join(sp_dir, "error.log")).read()[-3000:])
        check(f"{m}: single logout ends the IdP session (the next visit asks for a password)", asked_again, f"{lo.status_code} {lo.url}")
        forged = dict(resp)
        x = base64.b64decode(resp["SAMLResponse"]).decode().replace("alice@example.test", "root@example.test")
        forged["SAMLResponse"] = base64.b64encode(x.encode()).decode()
        s2 = requests.Session()
        s2.get(f"{SP}/{m}/whoami")
        bad = s2.post(action, data=forged)
        check(f"{m}: a modified response is refused", "MELLON_NAME_ID" not in bad.text, bad.text[:200])
finally:
    for p in (apache, idp):
        if p:
            p.terminate()
            p.wait()

print(f"{sum(results)}/{len(results)} checks passed")
sys.exit(0 if results and all(results) else 1)
