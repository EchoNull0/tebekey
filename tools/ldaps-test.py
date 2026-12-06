#!/usr/bin/env python3
"""LDAPS: the LDAP listener with --ldap-tls-cert/--ldap-tls-key, driven by ldap3 with
certificate validation against the test certificate.

usage: ldaps-test.py PATH-TO-TEBEKEY WORKDIR      (needs openssl and ldap3)
"""
import os, shutil, socket, ssl, subprocess, sys, time

from ldap3 import Server, Connection, Tls, SUBTREE
from ldap3.core.exceptions import LDAPSocketOpenError, LDAPBindError

binary, work = sys.argv[1], os.path.abspath(sys.argv[2])
shutil.rmtree(work, ignore_errors=True)
os.makedirs(work)
PORT, LPORT = 18685, 16636
ISS = f"http://127.0.0.1:{PORT}"
results = []


def check(name, cond):
    results.append(bool(cond))
    print(("ok   " if cond else "FAIL ") + name)


def run(args, stdin=None):
    r = subprocess.run([binary, *args, "--data", os.path.join(work, "d")], input=stdin, text=True, capture_output=True)
    assert r.returncode == 0, (args, r.stderr)
    return r.stdout


crt, key = os.path.join(work, "ldap.crt"), os.path.join(work, "ldap.key")
subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt, "-days", "2",
                "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
               check=True, capture_output=True)
run(["user", "add", "alice", "--email", "alice@example.test", "--name", "Alice A"], "correct horse\n")
run(["user", "attr", "set", "alice", "department", "eng", "ops"])
run(["user", "attr", "set", "alice", "badge", "7"])
run(["ldap", "attrs", "department"])  # only this one is visible over LDAP
srv_p = subprocess.Popen([binary, "serve", "--data", os.path.join(work, "d"), "--issuer", ISS, "--listen", f"127.0.0.1:{PORT}",
                          "--ldap-listen", f"127.0.0.1:{LPORT}", "--ldap-base", "dc=example,dc=com",
                          "--ldap-tls-cert", crt, "--ldap-tls-key", key], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
try:
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", LPORT), timeout=1).close()
            break
        except OSError:
            time.sleep(0.1)
    tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=crt)
    srv = Server("localhost", port=LPORT, use_ssl=True, tls=tls)
    c = Connection(srv, "uid=alice,ou=users,dc=example,dc=com", "correct horse", auto_bind=True)
    check("bind over LDAPS with a validated certificate", c.bound)
    c.search("dc=example,dc=com", "(objectClass=inetOrgPerson)", search_scope=SUBTREE, attributes=["uid", "mail"])
    check("search over LDAPS", [str(e.mail) for e in c.entries] == ["alice@example.test"])
    c.search("dc=example,dc=com", "(department=ops)", search_scope=SUBTREE, attributes=["department"])
    check("custom attribute is searchable and listed over LDAP",
          [sorted(e.department.values) for e in c.entries] == [["eng", "ops"]])
    c.search("dc=example,dc=com", "(objectClass=inetOrgPerson)", search_scope=SUBTREE, attributes=["badge", "department"])
    check("attributes not listed for LDAP stay hidden", c.entries and not c.entries[0].entry_attributes_as_dict.get("badge"))
    c.unbind()
    try:
        bad = Server("localhost", port=LPORT, use_ssl=True, tls=Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=os.devnull))
        Connection(bad, "uid=alice,ou=users,dc=example,dc=com", "correct horse", auto_bind=True)
        check("an untrusted certificate is refused by the client", False)
    except (LDAPSocketOpenError, Exception):
        check("an untrusted certificate is refused by the client", True)
    # plain LDAP on the TLS port gets no directory
    plain = Connection(Server("127.0.0.1", port=LPORT), "uid=alice,ou=users,dc=example,dc=com", "correct horse")
    try:
        ok = plain.bind()
    except Exception:
        ok = False
    check("plain LDAP on the LDAPS port does not work", not ok)
    # a client that stalls the handshake does not block others
    stall = socket.create_connection(("127.0.0.1", LPORT))
    c2 = Connection(srv, "uid=alice,ou=users,dc=example,dc=com", "correct horse", auto_bind=True)
    check("a stalled handshake does not block other clients", c2.bound)
    stall.close()
finally:
    srv_p.terminate()
    srv_p.wait()
print(f"{sum(results)}/{len(results)} checks passed")
sys.exit(0 if results and all(results) else 1)
