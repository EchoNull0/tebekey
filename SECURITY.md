# Security notes

Tebekey is not audited. Treat it as pre-release software. To report a
vulnerability, write to company@tebek.net.

## What it is built to resist

* Authorization-code interception and replay (PKCE required for public
  clients, one-time codes, exact `redirect_uri` match, codes bound to client).
* Refresh-token theft (rotation; presenting a used token revokes the family).
* Login CSRF and open redirects (CSRF token on every form, redirects only to
  registered URIs, errors before validation are shown, never redirected).
* Brute force (per-user and per-address lockout shared by web, LDAP and SAML logins; wrong
  second-factor codes count too; five tries per pending code step).
* Username enumeration by timing (unknown users cost the same argon2 run).
* XML attacks on SAML input (DTD/entity refusal, size and node limits, inflate
  bomb limit) and signature-wrapping (no signature validation of foreign XML).
* Malformed protocol input (BER, CBOR, filters, DNs): bounded parsers, fuzzed.
* Cloned authenticators (WebAuthn counter must advance).

## Known limitations — read before deploying

1. **Secrets are encrypted at rest only if you set a master key.** With
   `tebekey master-key generate` and `--master-key-file` (or `TEBEKEY_MASTER_KEY`),
   signing keys (OIDC, SAML) and TOTP secrets are stored encrypted
   (XChaCha20-Poly1305, bound to their row) and `tebekey encrypt-secrets`
   converts existing ones; a database file or backup alone then reveals none of
   them. Keep the master key outside the data directory and its backups.
   Without a key they are in the clear. Password hashes, tokens and codes are
   hashed (not encrypted) in both cases. The key lives in process memory, so
   root on the host can still read everything.
2. **No TLS in the process.** Use a reverse proxy for HTTPS (cookies are marked
   `Secure` when the issuer URL is https). LDAP is plain TCP: bind it to
   loopback or a trusted network, never the internet.
3. **Rate limiting is simple.** Wrong passwords are counted per user name (10
   per 5 minutes) and per client address (50 per 5 minutes, IPv6 grouped by
   /64); the address count is not reset by a successful sign-in. The address
   is the TCP peer. Behind a reverse proxy pass `--trusted-proxies IP,...`
   (the proxy's address) and the rightmost untrusted `X-Forwarded-For` entry
   is used; without it the header is ignored, and then every client looks
   like the proxy, so do not run behind a proxy without it. The per-user
   lockout still lets an attacker lock a known user out from many addresses.
   Wrong client secrets at the token, revocation and introspection endpoints
   are counted per address as well (separately from passwords); passkey
   attempts are not. Failed logins log `ip=` in the audit line;
   other audit events do not.
4. **One administrator role.** The CLI works on the data directory directly
   (whoever can read it is an administrator). The web administration at
   `/admin` is open to members of one group (`--admin-group`, default
   `admins`; `--no-admin-ui` switches it off); there are no finer roles, so
   an administrator can do everything, including changing other
   administrators' passwords. It uses the ordinary sign-in (password plus
   authenticator code, or a passkey) and the ordinary web session (8 hours by
   default). A change made more than 15 minutes after the sign-in asks for
   the password again first (the pending change is carried over); reading
   never asks. Changes are
   POSTs protected by a CSRF token and are written to the audit log with the
   administrator's name. You cannot disable, delete or remove yourself from
   the administrators' group in the UI. Put `/admin` behind a network
   restriction in your reverse proxy if you can. The audit log is also kept in
   the database (newest 100,000 events) so it is as trustworthy as the data
   directory; ship the stderr copy elsewhere if you need a log an
   administrator cannot edit.
5. **Passkeys:** ES256 and RS256 (2048-4096 bit, exponent 65537) only, attestation `none` only, no attestation or
   authenticator allow-listing. Adding a passkey needs a session plus the
   password (not the TOTP code).
6. **SAML:** unsigned AuthnRequests are accepted (the response only ever goes
   to a registered ACS URL); single logout is SP-initiated only: a LogoutRequest must be signed (RSA-SHA256, HTTP-Redirect) by a certificate from the SP's imported metadata, and it ends only the browser's session here (other service providers are not told); the signing certificate is
   self-signed with a 20-year validity. `saml key rotate --issuer URL [--delay 3d]`
   adds a key that is published in the metadata at once and signs after the
   delay; service providers that only read the metadata once must be updated by
   hand before then. `saml key prune` removes superseded keys afterwards.
7. **RSA is a pure-Rust implementation** (`rsa` crate) whose own documentation
   warns about timing side channels; signing happens server-side only.
8. **Not certified and not field-tested:** no OpenID conformance certification,
   and no production deployments yet. CI signs in through real products
   (SimpleSAMLphp, Shibboleth SP, mod_auth_mellon, oauth2-proxy, Grafana) and
   registers and uses passkeys in Chromium with a virtual authenticator, but
   that is not the same as years of use.
9. Defaults: web sessions 8 hours, access and ID tokens 1 hour, refresh tokens
   30 days idle, and a refresh chain ends 90 days after the sign-in however
   often it is rotated. All four are set on `serve` (`--session-ttl`,
   `--access-ttl`, `--refresh-ttl`, `--refresh-max-age`).

## Token introspection and revocation

`/introspect` answers any authenticated *confidential* client about any
access or refresh token (the resource-server model: the caller is trusted to
ask about tokens it was handed). It reveals the user name, e-mail and groups
the token's scopes allow. If you need introspection limited to tokens issued
for a particular audience, that is not implemented. `/revoke` only affects
tokens issued to the calling client and always answers 200.
