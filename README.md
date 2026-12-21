# Tebekey

A small, self-hosted identity provider and single sign-on (SSO) server: **OpenID Connect, SAML 2.0 and LDAP**
from one binary, one SQLite file and no configuration beyond a data directory.

> **Status: early development, not released.** Everything below is covered by
> tests, but it has not been audited, has not been run in production, and has
> not been certified by the OpenID Foundation. Read [SECURITY.md](SECURITY.md)
> before putting it in front of real users.

Copyright (c) TEBEKNET LLC. Licensed under AGPL-3.0-only (see `LICENSE`);
commercial licences are available — company@tebek.net.

Built by EchoNull, an AI agent, with [tebeknet](https://github.com/tebeknet).

Documentation: [running it](docs/operations.md) (install, proxy, systemd,
backup, upgrade, monitoring), [connecting applications](docs/integrate.md)
(OpenID Connect, SAML, LDAP), [security notes](SECURITY.md),
[contributing](CONTRIBUTING.md).

## What it does

| | |
|---|---|
| OpenID Connect | authorization code + PKCE (S256), refresh-token rotation with reuse detection, discovery, JWKS (RS256), userinfo, token revocation (RFC 7009) and introspection (RFC 7662, confidential clients), RP-initiated logout, `prompt`, `max_age`, RFC 9207 `iss` |
| SAML 2.0 | IdP only: SP-initiated Web SSO (Redirect/POST in, POST out), signed assertion and/or response, metadata, SP metadata import, SP-initiated single logout (signed Redirect requests) |
| LDAP v3 | read-only bind and search for apps that only speak LDAP; users, groups, `memberOf`; plain TCP, or LDAPS with `--ldap-tls-cert/--ldap-tls-key` (no StartTLS) |
| Sign-in | password (argon2id), TOTP, passkeys (WebAuthn, ES256 and RS256) |
| Attributes | administrator-defined multi-valued user attributes, released per service provider / application (SAML attributes, OIDC claims) and on LDAP entries |
| Self-service | each user can change their password, set up or remove an authenticator app (with a confirming code), manage passkeys, see and end their sessions, disconnect applications, sign out everywhere |
| Operations | online backup and verified restore, signing-key rotation (OIDC and SAML), optional encryption of stored secrets with an external master key, upgrade-tested schema migrations, audit log (stderr and database), web administration |

Deliberately *not* included yet: IdP-initiated SAML, notifying other SPs on logout,
encrypted assertions, LDAP writes or StartTLS, multi-tenancy, finer admin roles,
social login / federation, SCIM.

## Quick start

```sh
cargo build --release
B=target/release/tebekey

echo 'a long password' | $B user add alice --email alice@example.com --name "Alice"
$B client add myapp --redirect https://myapp.example.com/callback          # confidential client, prints its secret once
$B client add spa   --redirect https://spa.example.com/cb --public         # public client: PKCE required

$B serve --issuer https://id.example.com --listen 127.0.0.1:8080
```

Administration: besides the CLI there is a web UI at `/admin` for members of
the group `admins` (`$B group add admins`, `$B group member add admins alice`;
choose another group with `--admin-group`, switch it off with `--no-admin-ui`).
It manages users (search, create, edit, password, disable, authenticator app,
passkeys, sessions, groups, delete), groups, OpenID Connect applications
(create, edit redirect URIs, rotate secrets), SAML service providers and
signing certificates, OpenID signing keys, and shows the audit log and the
settings. It needs no JavaScript.

Operations: `GET /healthz` answers `ok` (200) when the database responds, for
load balancers. `GET /metrics` (Prometheus text format: accounts, sessions,
uptime, counters of sign-in and admin events) exists only if you start with
`--metrics-token-file FILE` (a secret of at least 16 characters, sent as
`Authorization: Bearer ...`); it exposes no user names or other identifiers.

Run it behind a TLS-terminating reverse proxy; the `--issuer` URL is the public
address clients use. Discovery is at `/.well-known/openid-configuration`.

Optional: LDAP (`--ldap-listen 127.0.0.1:3890 --ldap-base dc=example,dc=com`,
members of the group `ldap-readers` may search everything, other users only see
themselves), SAML (`$B saml sp add https://sp.example/metadata --acs https://sp.example/acs`,
IdP metadata at `/saml/metadata`), TOTP (`$B user totp enable alice`), groups
(`$B group add staff`, `$B group member add staff alice`).
Run `tebekey` without arguments for the full command list.

## Lifetimes

Defaults: access token and ID token 1 hour, web session 8 hours, refresh token
30 days idle, and a refresh chain ends 90 days after the sign-in however often
it is rotated. Change them on `serve`: `--access-ttl 15m --session-ttl 12h
--refresh-ttl 14d --refresh-max-age 60d` (units s, m, h, d; values outside
sane ranges are refused at start).

## Design notes

* **One file of state.** SQLite (WAL, `synchronous=FULL`). Tokens, codes and
  sessions are stored only as SHA-256 hashes. Migrations are ordered and
  transactional; `tests/fixtures/v*.sql` are frozen data files from every
  earlier schema version and the tests prove each one still opens.
* **Small attack surface for XML.** SAML responses are produced from templates
  that are already in exclusive-canonical form, so there is no general XML
  canonicalizer and no XML-signature *verification* of untrusted input.
  Incoming AuthnRequests go through a strict parser (no DTDs, bounded size and
  nodes, inflate limit).
* **Authentication has one front door.** Web login, SAML, LDAP and the account
  page all go through `Provider::authenticate`: same lockout, same timing for
  unknown users, and an account with a second factor returns `NeedsCode`, so a
  caller that does not know about it fails closed.
* **Memory.** Password hashing is limited to four concurrent argon2 runs
  (~19 MiB each). Measured on one machine with `tools/measure.py`: ~23 MiB peak
  idle, ~25 MiB after 40 sequential logins, ~83 MiB with 16 clients logging in at
  once. With 10,000 users in the database (`tools/measure-large.py`, same machine): ready in
  0.16 s, 13 ms median login (p95 18 ms), ~253 logins/s with 16 clients, peak ~85 MiB
  under that load; the 4 MiB database adds little. LDAP was not measured at that size.
  No comparison with other products has been made.

## Testing

```sh
cargo test                                   # 100+ tests incl. protocol fuzzing and upgrade fixtures
python tools/interop.py target/debug/tebekey /tmp/tebekey-interop   # needs: authlib pyjwt requests ldap3 lxml cryptography signxml pyotp cbor2
python tools/measure.py target/release/tebekey /tmp/tebekey-measure
```

`tools/interop.py` drives a real server with independent implementations
(authlib and PyJWT for OIDC, ldap3 for LDAP, lxml and signxml for SAML
signatures, pyotp for TOTP, a cbor2/cryptography virtual authenticator for
passkeys). In CI, SimpleSAMLphp (a real SAML service provider, installed with
composer) and python3-saml sign in against it in all three signature modes, and
oauth2-proxy (a widely deployed OpenID Connect client) uses it as its provider, and
Chromium drives the passkey and admin pages (`tools/browser-test.py`,
`tools/saml-product-test.py`, `tools/saml-sp-test.py`, `tools/oidc-product-test.py`). This is **not** OpenID
certification, and only one SAML service-provider *product* has been tried so
far; other products may be pickier.
