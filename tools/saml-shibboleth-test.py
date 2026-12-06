#!/usr/bin/env python3
"""Shibboleth SP (shibd + mod_shib on Apache) as a SAML service provider of a real
tebekey server, in each signature mode. The SP is registered from the metadata the
Shibboleth SP generates itself.

usage: saml-shibboleth-test.py PATH-TO-TEBEKEY WORKDIR
Needs apache2, libapache2-mod-shib (Debian/Ubuntu layout) and shibd.
"""
import base64, glob, html, os, re, shutil, subprocess, sys, time, urllib.request

import requests

binary, work = sys.argv[1], os.path.abspath(sys.argv[2])
IDP_PORT, SP_PORT = 18686, 8097
ISS = f"http://127.0.0.1:{IDP_PORT}"
SP = f"http://127.0.0.1:{SP_PORT}"
MODES = ["assertion", "response", "both"]
shutil.rmtree(work, ignore_errors=True)
os.makedirs(work)
results = []


def check(name, cond, detail=""):
    results.append(bool(cond))
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else f"  [{detail}]"))


def wait_for(url, tries=100):
    for _ in range(tries):
        try:
            urllib.request.urlopen(url, timeout=1).read()
            return True
        except Exception:
            time.sleep(0.2)
    return False


def first(*patterns):
    for p in patterns:
        hits = sorted(glob.glob(p))
        if hits:
            return hits[0]
    raise SystemExit(f"not found: {patterns}")


def tail(path, n=3000):
    return open(path).read()[-n:] if os.path.exists(path) else f"({path} missing)"


shibd_bin = first("/usr/sbin/shibd", "/usr/lib/x86_64-linux-gnu/shibboleth/shibd")
mod = first("/usr/lib/apache2/modules/mod_shib.so", "/usr/lib/apache2/modules/mod_shib*.so")
etc = "/etc/shibboleth"
mods = "/usr/lib/apache2/modules"
print("shibboleth etc:", sorted(os.listdir(etc)) if os.path.isdir(etc) else "missing")


def one_mode(m):
    base = os.path.join(work, m)
    idp_dir, sp = os.path.join(base, "idp"), os.path.join(base, "sp")
    os.makedirs(idp_dir)
    os.makedirs(os.path.join(sp, "run"))
    os.makedirs(os.path.join(sp, "cgi"))

    def tk(args, stdin=None):
        r = subprocess.run([binary, *args, "--data", idp_dir], input=stdin, text=True, capture_output=True)
        assert r.returncode == 0, (args, r.stderr)
        return r.stdout

    tk(["user", "add", "alice", "--email", "alice@example.test", "--name", "Alice A"], "correct horse\n")
    tk(["group", "add", "staff"]); tk(["group", "member", "add", "staff", "alice"])
    tk(["saml", "key", "list", "--issuer", ISS])
    idp = subprocess.Popen([binary, "serve", "--data", idp_dir, "--issuer", ISS, "--listen", f"127.0.0.1:{IDP_PORT}"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    shibd = apache = None
    try:
        assert wait_for(ISS + "/jwks.json"), "IdP did not start"
        open(os.path.join(sp, "idp.xml"), "wb").write(requests.get(ISS + "/saml/metadata").content)
        idp_entity = re.search(rb'entityID="([^"]+)"', open(os.path.join(sp, "idp.xml"), "rb").read()).group(1).decode()
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", os.path.join(sp, "sp-key.pem"),
                        "-out", os.path.join(sp, "sp-cert.pem"), "-days", "2", "-subj", "/CN=sp.example.test"],
                       check=True, capture_output=True)
        for f in ("protocols.xml", "security-policy.xml"):
            shutil.copy(os.path.join(etc, f), sp)
        for logger in ("shibd.logger", "native.logger"):
            txt = open(os.path.join(etc, logger)).read()
            txt = re.sub(r"/var/log/[\w/]*?/(?=[\w.-]+\.log)", sp + "/", txt)
            txt = txt.replace("INFO", "DEBUG") if logger == "shibd.logger" else txt
            open(os.path.join(sp, logger), "w").write(txt)
        open(os.path.join(sp, "attribute-map.xml"), "w").write(
            '<Attributes xmlns="urn:mace:shibboleth:2.0:attribute-map" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">\n'
            + "".join(f'  <Attribute name="{n}" id="{n}" nameFormat="urn:oasis:names:tc:SAML:2.0:attrname-format:basic"/>\n'
                      for n in ("uid", "mail", "groups", "displayName"))
            + "</Attributes>\n")
        open(os.path.join(sp, "attribute-policy.xml"), "w").write(
            '<afp:AttributeFilterPolicyGroup id="policy" xmlns:afp="urn:mace:shibboleth:2.0:afp" '
            'xmlns:basic="urn:mace:shibboleth:2.0:afp:mf:basic" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">\n'
            '  <afp:AttributeFilterPolicy id="all"><afp:PolicyRequirementRule xsi:type="basic:ANY"/>\n'
            + "".join(f'    <afp:AttributeRule attributeID="{n}"><afp:PermitValueRule xsi:type="basic:ANY"/></afp:AttributeRule>\n'
                      for n in ("uid", "mail", "groups", "displayName"))
            + '  </afp:AttributeFilterPolicy>\n</afp:AttributeFilterPolicyGroup>\n')
        entity = f"{SP}/shibboleth"
        open(os.path.join(sp, "shibboleth2.xml"), "w").write(f'''<SPConfig xmlns="urn:mace:shibboleth:3.0:native:sp:config"
    xmlns:conf="urn:mace:shibboleth:3.0:native:sp:config" clockSkew="180">
  <OutOfProcess logger="shibd.logger"/>
  <InProcess logger="native.logger"/>
  <UnixListener address="{sp}/run/shibd.sock"/>
  <ApplicationDefaults entityID="{entity}" REMOTE_USER="mail uid" cipherSuites="DEFAULT:!EXP:!LOW:!aNULL:!eNULL:!DES:!IDEA:!SEED:!RC4:!3DES:!kRSA:!SSLv2:!SSLv3:!TLSv1:!TLSv1.1">
    <Sessions lifetime="28800" timeout="3600" relayState="ss:mem" checkAddress="false" handlerSSL="false" cookieProps="http">
      <SSO entityID="{idp_entity}">SAML2</SSO>
      <Handler type="MetadataGenerator" Location="/Metadata" signing="false"/>
      <Handler type="Session" Location="/Session" showAttributeValues="true"/>
    </Sessions>
    <Errors supportContact="root@localhost" logoLocation="/shibboleth-sp/logo.jpg" styleSheet="/shibboleth-sp/main.css"/>
    <MetadataProvider type="XML" validate="false" path="{sp}/idp.xml"/>
    <AttributeFilter type="XML" validate="false" path="{sp}/attribute-policy.xml"/>
    <AttributeExtractor type="XML" validate="false" reloadChanges="false" path="{sp}/attribute-map.xml"/>
    <CredentialResolver type="File" use="signing" key="{sp}/sp-key.pem" certificate="{sp}/sp-cert.pem"/>
  </ApplicationDefaults>
  <SecurityPolicyProvider type="XML" validate="true" path="{sp}/security-policy.xml"/>
  <ProtocolProvider type="XML" validate="true" reloadChanges="false" path="{sp}/protocols.xml"/>
</SPConfig>
''')
        cfg = os.path.join(sp, "shibboleth2.xml")
        env = {**os.environ, "SHIBSP_CONFIG": cfg}
        shibd = subprocess.Popen([shibd_bin, "-f", "-F", "-c", cfg, "-p", f"{sp}/run/shibd.pid", "-w", "30"],
                                 stdout=open(os.path.join(sp, "shibd.out"), "w"), stderr=subprocess.STDOUT, env=env)
        for _ in range(100):
            if os.path.exists(f"{sp}/run/shibd.sock") or shibd.poll() is not None:
                break
            time.sleep(0.2)
        if shibd.poll() is not None or not os.path.exists(f"{sp}/run/shibd.sock"):
            raise SystemExit("shibd did not start:\n" + tail(os.path.join(sp, "shibd.out")) + tail(f"{sp}/shibd.logger.log"))
        cgi = os.path.join(sp, "cgi", "whoami")
        open(cgi, "w").write("#!/bin/bash\necho 'Content-Type: text/plain'\necho\nenv | grep -E '^(uid|mail|groups|displayName|REMOTE_USER|Shib-)' | sort\n")
        os.chmod(cgi, 0o755)
        open(os.path.join(sp, "httpd.conf"), "w").write(f"""ServerRoot "{sp}"
PidFile {sp}/run/httpd.pid
DefaultRuntimeDir {sp}/run
Listen 127.0.0.1:{SP_PORT}
ServerName 127.0.0.1:{SP_PORT}
UseCanonicalName On
ErrorLog {sp}/error.log
LogLevel info
LoadModule mpm_prefork_module {mods}/mod_mpm_prefork.so
LoadModule authz_core_module {mods}/mod_authz_core.so
LoadModule authn_core_module {mods}/mod_authn_core.so
LoadModule authz_user_module {mods}/mod_authz_user.so
LoadModule authz_host_module {mods}/mod_authz_host.so
LoadModule alias_module {mods}/mod_alias.so
LoadModule env_module {mods}/mod_env.so
LoadModule cgi_module {mods}/mod_cgi.so
LoadModule mod_shib {mod}
<Location /Shibboleth.sso>
  SetHandler shib
</Location>
ScriptAlias /secure/whoami {cgi}
<Location /secure>
  AuthType shibboleth
  ShibRequestSetting requireSession 1
  Require valid-user
</Location>
""")
        apache = subprocess.Popen(["apache2", "-X", "-f", os.path.join(sp, "httpd.conf")], env=env,
                                  stdout=open(os.path.join(sp, "apache.out"), "w"), stderr=subprocess.STDOUT)
        time.sleep(2)
        if apache.poll() is not None:
            t = subprocess.run(["apache2", "-t", "-f", os.path.join(sp, "httpd.conf")], capture_output=True, text=True, env=env)
            raise SystemExit("apache exited: " + tail(os.path.join(sp, "apache.out")) + t.stdout + t.stderr + tail(f"{sp}/error.log"))
        wait_for(SP + "/Shibboleth.sso/Metadata", 50)
        md = requests.get(SP + "/Shibboleth.sso/Metadata")
        if md.status_code != 200 or b"EntityDescriptor" not in md.content:
            raise SystemExit(f"SP metadata: HTTP {md.status_code} {md.text[:300]}\n" + tail(f"{sp}/error.log") + tail(f"{sp}/native.logger.log"))
        path = os.path.join(sp, "sp-metadata.xml")
        open(path, "wb").write(md.content)
        tk(["saml", "sp", "add", "--metadata", path, "--name", f"shib-{m}", "--name-id", "email", "--sign", m])
        check(f"{m}: Shibboleth's own metadata imports", True)

        s = requests.Session()
        page = s.get(SP + "/secure/whoami")
        ok_form = page.status_code == 200 and 'name="password"' in page.text and page.url.startswith(ISS)
        check(f"{m}: the service provider sends the browser to the IdP login", ok_form, f"{page.status_code} {page.url} {page.text[:200]}")
        if not ok_form:
            print(tail(f"{sp}/error.log"), tail(f"{sp}/native.logger.log"), tail(f"{sp}/shibd.logger.log"))
            return
        fields = {k: html.unescape(v) for k, v in re.findall(r'name="([^"]+)" value="([^"]*)"', page.text)}
        fields.update({"username": "alice", "password": "correct horse"})
        r = s.post(ISS + "/saml/sso", data=fields)
        mt = re.search(r'<form method="post" action="([^"]+)"', r.text)
        action = html.unescape(mt.group(1)) if mt else ""
        resp = {k: html.unescape(v) for k, v in re.findall(r'name="([^"]+)" value="([^"]*)"', r.text)}
        check(f"{m}: the IdP answers with a form for the ACS", "SAMLResponse" in resp and action.startswith(SP), action)
        final = s.post(action, data=resp)
        body = final.text
        if "alice@example.test" not in body:
            print(f"{m}: HTTP {final.status_code} {body[:400]}\n--- Session handler ---\n" + s.get(SP + "/Shibboleth.sso/Session").text[:1500]
                  + "\n--- logs ---\n" + tail(f"{sp}/error.log", 1500) + tail(f"{sp}/native.log", 2500) + tail(f"{sp}/shibd.log", 4000) + tail(os.path.join(sp, "shibd.out"), 1500))
            print("log files:", sorted(os.listdir(sp)), "\nshibd.logger:", open(os.path.join(sp, "shibd.logger")).read()[:600])
        check(f"{m}: Shibboleth accepts the response and starts a session", "alice@example.test" in body, body[:300])
        check(f"{m}: REMOTE_USER is the e-mail address", "REMOTE_USER=alice@example.test" in body, body[:300])
        check(f"{m}: attributes arrive", "uid=alice" in body and "groups=staff" in body and "displayName=Alice A" in body, body[:600])
        forged = dict(resp)
        x = base64.b64decode(resp["SAMLResponse"]).decode().replace("alice@example.test", "root@example.test")
        forged["SAMLResponse"] = base64.b64encode(x.encode()).decode()
        s2 = requests.Session()
        s2.get(SP + "/secure/whoami")
        bad = s2.post(action, data=forged)
        check(f"{m}: a modified response is refused", "root@example.test" not in bad.text and "REMOTE_USER" not in bad.text, bad.text[:200])
    finally:
        for p in (apache, shibd, idp):
            if p:
                p.terminate()
                try:
                    p.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    p.kill()


for m in MODES:
    one_mode(m)

print(f"{sum(results)}/{len(results)} checks passed")
sys.exit(0 if results and all(results) else 1)
