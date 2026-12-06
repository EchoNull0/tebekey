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
   Only password failures are counted per address, not token-endpoint client
   secrets or passkey attempts. Failed logins log `ip=` in the audit line;
   other audit events do not.
4. **Single administrator model.** Administration is the local CLI on the data
   directory; there is no web admin and no role system.
5. **Passkeys:** ES256 only, attestation `none` only, no attestation or
   authenticator allow-listing. Adding a passkey needs a session plus the
   password (not the TOTP code).
6. **SAML:** unsigned AuthnRequests are accepted (the response only ever goes
   to a registered ACS URL); no single logout; the signing certificate is
   self-signed with a 20-year validity. `saml key rotate --issuer URL [--delay 3d]`
   adds a key that is published in the metadata at once and signs after the
   delay; service providers that only read the metadata once must be updated by
   hand before then. `saml key prune` removes superseded keys afterwards.
7. **RSA is a pure-Rust implementation** (`rsa` crate) whose own documentation
   warns about timing side channels; signing happens server-side only.
8. **Not certified and not field-tested:** no OpenID conformance certification;
   no testing against real SAML SP products or real browsers (only
   protocol-level clients and a software authenticator).
9. Sessions live 8 hours, access tokens 1 hour, refresh tokens 30 days sliding
   (no absolute lifetime cap yet). Not configurable yet.
