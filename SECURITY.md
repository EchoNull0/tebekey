# Security notes

Tebekey is not audited. Treat it as pre-release software. To report a
vulnerability, write to company@tebek.net.

## What it is built to resist

* Authorization-code interception and replay (PKCE required for public
  clients, one-time codes, exact `redirect_uri` match, codes bound to client).
* Refresh-token theft (rotation; presenting a used token revokes the family).
* Login CSRF and open redirects (CSRF token on every form, redirects only to
  registered URIs, errors before validation are shown, never redirected).
* Brute force (per-user lockout shared by web, LDAP and SAML logins; wrong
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
3. **No per-IP rate limiting, no client IP in the audit log.** Lockout is per
   user name, so an attacker can lock a known user out, and password spraying
   across many names is not slowed. Put a rate limiter in front.
4. **Single administrator model.** Administration is the local CLI on the data
   directory; there is no web admin and no role system.
5. **Passkeys:** ES256 only, attestation `none` only, no attestation or
   authenticator allow-listing. Adding a passkey needs a session plus the
   password (not the TOTP code).
6. **SAML:** unsigned AuthnRequests are accepted (the response only ever goes
   to a registered ACS URL); no single logout; one signing key with a 20-year
   self-signed certificate and no rotation command yet.
7. **RSA is a pure-Rust implementation** (`rsa` crate) whose own documentation
   warns about timing side channels; signing happens server-side only.
8. **Not certified and not field-tested:** no OpenID conformance certification;
   no testing against real SAML SP products or real browsers (only
   protocol-level clients and a software authenticator).
9. Sessions live 8 hours, access tokens 1 hour, refresh tokens 30 days sliding
   (no absolute lifetime cap yet). Not configurable yet.
