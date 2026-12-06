# Connecting applications

Replace `https://id.example.com` with your `--issuer`.

## OpenID Connect

Create the application in the admin UI (*Applications*) or with the CLI:

```sh
tebekey client add wiki --redirect https://wiki.example.com/oauth/callback --name "Team wiki"
#  prints the client_secret once
tebekey client add spa --redirect https://spa.example.com/cb --public      # no secret, PKCE required
```

Most applications only need the **issuer URL**; they read
`https://id.example.com/.well-known/openid-configuration` themselves. If an
application wants the endpoints one by one:

| | URL |
|---|---|
| Authorization | `/authorize` |
| Token | `/token` |
| UserInfo | `/userinfo` |
| JWKS | `/jwks.json` |
| Logout (RP-initiated) | `/logout` |
| Revocation / introspection | `/revoke`, `/introspect` |

What to know:

* Response type `code` only, **PKCE with S256** (required for public
  clients, accepted for confidential ones). No implicit flow, no password grant.
* Scopes: `openid`, `profile`, `email`, `groups` (adds a `groups` claim),
  `offline_access` (issues a refresh token; refresh tokens rotate, and using an
  old one revokes the whole chain).
* Client authentication at the token endpoint: `client_secret_basic` or
  `client_secret_post`.
* Redirect URIs must match exactly. They must be https, except loopback
  addresses for local development.
* ID tokens are signed with RS256. Verify `iss`, `aud`, `exp`; the `sub` is a
  stable opaque id, not the user name (use `preferred_username` for that).
* Claims in `/userinfo`: `sub`, `preferred_username` and `name` (scope `profile`), `email` and `email_verified` (scope `email`), `groups`. `email_verified` is always `true`: Tebekey does not send verification mails, it vouches for the address the administrator entered. Clients that require verified e-mail addresses (oauth2-proxy's default) work without special flags.
* Resource servers can validate opaque access tokens at `/introspect` with
  their own confidential client credentials.

## SAML 2.0 (service providers)

Tebekey is an identity provider only. Give the service provider the IdP
metadata URL `https://id.example.com/saml/metadata` (or the certificate and
the single sign-on URL `https://id.example.com/saml/sso`), then register the
service provider:

```sh
tebekey saml sp add --metadata sp-metadata.xml --name "Wiki" --name-id email --sign both
# or without metadata:
tebekey saml sp add https://wiki.example.com/saml/metadata --acs https://wiki.example.com/saml/acs
```

* Name ID: `persistent` (the opaque `sub`), `email` or `username`. Pick what
  the application expects; `email` fails for accounts without an address.
* Signing: `assertion` (default), `response` or `both`. Most service providers
  accept one; if yours rejects the response, try another setting.
* Supported: SP-initiated SSO, HTTP-Redirect or HTTP-POST for the request,
  HTTP-POST for the response. Single logout: SP-initiated, HTTP-Redirect binding, the
  LogoutRequest must be signed with RSA-SHA256 by a certificate in the SP's
  metadata (import it with `--metadata`); the IdP session ends and a signed
  LogoutResponse goes to the SP's registered logout URL. Other service providers
  are not notified. Not supported: IdP-initiated SSO, IdP-initiated logout,
  encrypted assertions, artifact binding. Requests do not need to be signed;
  the response only goes to a registered ACS URL.
* Tried in CI: SimpleSAMLphp 2, Shibboleth SP (shibd + mod_shib), mod_auth_mellon
  (also single logout) and the python3-saml library, each registered from the
  service provider's own metadata. Other products have not been tried. In
  Shibboleth, map the attributes by name with `nameFormat` `...attrname-format:basic`
  and permit them in an attribute filter, or they are dropped.
* Attributes sent (names as is, basic name format): `uid` (user name), `displayName`, `mail` (if the account has an address) and `groups` (if it has any), plus the custom attributes listed for this provider (`tebekey saml sp attrs`).

## LDAP (read-only)

For applications that only know LDAP. Start with
`--ldap-listen 127.0.0.1:3890 --ldap-base dc=example,dc=com` (plain TCP; keep it
on loopback or a trusted network). To expose it, add
`--ldap-tls-cert cert.pem --ldap-tls-key key.pem` and point clients at `ldaps://host:PORT` (TLS from
the first byte; StartTLS is not supported).

| Setting | Value |
|---|---|
| Base DN | `dc=example,dc=com` |
| User search base | `ou=users,dc=example,dc=com` |
| User DN | `uid=alice,ou=users,dc=example,dc=com` |
| Group search base | `ou=groups,dc=example,dc=com` |
| Group DN | `cn=staff,ou=groups,dc=example,dc=com` |
| User filter | `(uid=%s)` or `(&(objectClass=inetOrgPerson)(uid=%s))` |

Directory entries are generated from users and groups: `inetOrgPerson` with
`uid`, `cn`, `mail`, `memberOf`, `entryUUID`; groups are `groupOfNames`.
Anonymous clients see only the root DSE, a signed-in user sees only their own
entry, and members of `ldap-readers` (a group you create) see everything. For
an application that searches the directory, create a service account and add it
to that group, and use it as the bind DN. Accounts with a second factor sign in
over LDAP with `password` followed directly by the 6-digit code. LDAP does not
change anything: no writes, no password change.

Quick check:

```sh
ldapsearch -x -H ldap://127.0.0.1:3890 -D "uid=svc,ou=users,dc=example,dc=com" -W \
  -b "ou=users,dc=example,dc=com" "(uid=alice)"
```

## What applications must not expect

No social login or federation to other identity providers, no SCIM, no user
self-registration, no dynamic client registration, no per-application consent
screens. Users and applications are created by an administrator.
