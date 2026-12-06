# Running Tebekey

Everything here describes what the program does today; nothing has been
benchmarked against other products. Read [SECURITY.md](../SECURITY.md) first.

## Build and install

```sh
cargo build --release          # target/release/tebekey, one binary
```

Features `ldap` and `saml` are on by default (`--no-default-features` builds
OpenID Connect only). The binary needs nothing else at run time: no database
server, no config file. State is one SQLite file in the data directory.

## First start

```sh
# (bash or sh; in zsh spell the options out instead of using $O)
mkdir -p /etc/tebekey && umask 077
tebekey master-key generate > /etc/tebekey/master.key      # the key on stdout, advice on stderr
O="--data /var/lib/tebekey --master-key-file /etc/tebekey/master.key"
echo 'a long first password' | tebekey user add admin $O
tebekey group add admins $O
tebekey group member add admins admin $O
tebekey serve --issuer https://id.example.com --listen 127.0.0.1:8080 $O
```

Then open `https://id.example.com/admin`, sign in as `admin` and add users,
groups and applications there. Every command takes `--data DIR` (default
`./tebekey-data`) and the master key option (`$O` above); the examples below
leave them out.

* **`--issuer`** is the public URL clients use, exactly as they will see it
  (scheme, host, port, no trailing slash needed). Tokens carry it as `iss`;
  changing it later invalidates what clients cached. Cookies are marked
  `Secure` when it starts with `https://`. Use https anywhere but a test box.
* **Master key** (recommended): keeps signing keys, SAML keys and TOTP secrets
  encrypted in the database file. Keep the key **outside** the data directory
  and outside its backups, or the encryption protects nothing. If you enable
  it on an existing installation run `tebekey encrypt-secrets` once. Losing
  the key means losing those secrets (users would have to re-enrol TOTP, and
  keys would have to be recreated): store it where you store other root
  secrets.

## Options of `serve`

| Option | Default | Meaning |
|---|---|---|
| `--issuer URL` | required | public URL of this server |
| `--listen ADDR` | `127.0.0.1:8080` | where to listen (put TLS in front) |
| `--data DIR` | `./tebekey-data` | data directory (`tebekey.db` inside) |
| `--trusted-proxies IP,IP` | none | reverse proxies whose `X-Forwarded-For` is believed (rate limiting uses the client address) |
| `--admin-group NAME` | `admins` | members may use `/admin` |
| `--no-admin-ui` | off | switch `/admin` off entirely |
| `--metrics-token-file FILE` | off | enables `/metrics` behind this bearer token (16+ characters) |
| `--access-ttl` / `--session-ttl` | `1h` / `8h` | access and ID token, web session |
| `--refresh-ttl` / `--refresh-max-age` | `30d` / `90d` | refresh token idle time, and the longest a chain lives from the sign-in |
| `--ldap-listen ADDR --ldap-base DN` | off | read-only LDAP (plain TCP) |
| `--ldap-tls-cert PEM --ldap-tls-key PEM` | off | LDAPS: TLS from the first byte on the same listener (rustls; no StartTLS). Use a certificate the clients trust; restart to reload |
| `--ldap-readers GROUP` | `ldap-readers` | group whose members may search everything |
| `--master-key-file PATH` | none | key file, mode 600 (or env `TEBEKEY_MASTER_KEY`) |

Durations use `s`, `m`, `h`, `d`. Settings are not stored in the database; to
change one, restart with the new option.

## Behind a reverse proxy

Tebekey speaks plain HTTP and expects TLS to end in front of it. Without
`--trusted-proxies` the proxy's address is what rate limiting sees, so every
user shares one budget. With it, the **rightmost entry of `X-Forwarded-For`
that is not a trusted proxy** is the client.

nginx:

```nginx
server {
    listen 443 ssl;
    server_name id.example.com;
    # ssl_certificate ...;
    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
    # optional: only your office network may reach the administration
    location /admin { allow 192.0.2.0/24; deny all; proxy_pass http://127.0.0.1:8080; proxy_set_header Host $host; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for; }
}
```

Start Tebekey with `--trusted-proxies 127.0.0.1`.

Caddy:

```
id.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

(Caddy appends to `X-Forwarded-For`; use `--trusted-proxies 127.0.0.1`.)

## systemd

```ini
[Unit]
Description=Tebekey identity provider
After=network.target

[Service]
User=tebekey
ExecStart=/usr/local/bin/tebekey serve --issuer https://id.example.com \
    --data /var/lib/tebekey --master-key-file /etc/tebekey/master.key \
    --trusted-proxies 127.0.0.1
Restart=on-failure
StateDirectory=tebekey
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/tebekey
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

Audit events go to stderr (journald keeps them) and into the database, where
the admin UI shows the newest 100,000.

## Moving users in and out

`tebekey user export > users.json` writes every user with the stored password hash, e-mail, name, disabled flag and groups. TOTP secrets and passkeys are not exported (users enroll them again). The Users page of the web administration has the same export (a download) and an import box (up to about 8 KB of pasted JSON; use `tebekey user import FILE` for more); both are written to the audit log. An export contains password hashes, so treat the file like a secret.

`tebekey user import users.json` reads the same shape. Per user, give either `password` (hashed on import) or `password_hash` (an argon2 hash; bcrypt and other schemes cannot be verified here, so set `password` or have users reset). Missing groups are created, existing user names are skipped, and a malformed entry stops the import before anything is written.

## Custom user attributes

`tebekey user attr set alice department eng ops` stores a multi-valued attribute for a user (`unset` removes it, `list` shows them). Nothing is released by default. `tebekey saml sp attrs ENTITY_ID department` (or `*`) lists what a SAML service provider receives, as attributes of the same name; `tebekey client attrs CLIENT_ID department` puts them in an OpenID client's ID token and userinfo as claims of the same name (scope `profile`; standard claim names are refused; one value is a string, several an array). The same lists are on the service provider and application pages of the web administration, where users' attributes are edited too.  LDAP has no per-client filter, so one list covers it: `tebekey ldap attrs department` (or `*`; also on the Users page of the web administration). Listed attributes appear on the user's LDAP entry (searchable, e.g. `(department=eng)`) for the user themselves and for members of the readers group; unlisted ones never do. Names are letters, digits, `.`, `_`, `-`, starting with a letter; names the server already uses (`uid`, `cn`, `sn`, `mail`, `displayName`, `memberOf`, `groups`, ...) are refused. They are included in `user export` / `user import` under `"attributes"`. Values are text unless you say otherwise: `tebekey user attr type level int` (or `bool`) makes the attribute a number or boolean for every user (existing values must fit; integers are plain decimal, booleans `true`/`false`), shown as a JSON number/boolean in OIDC claims, `xs:integer`/`xs:boolean` in SAML, and `TRUE`/`FALSE` over LDAP. The type belongs to the name and travels in `user export` as `"attribute_types"`; `user import` applies it before the values (a type the existing values do not fit is an error).

## Backup and restore

```sh
tebekey backup /backups/tebekey-$(date +%F).db     # consistent, safe while serving; refuses to overwrite
```

A backup is a complete SQLite file; with a master key the secrets inside are
still encrypted, so back the key up separately. To restore: stop the server,
`tebekey restore FILE` (it checks integrity and the schema version first and
keeps the old file as `tebekey.db.before-restore`; `--force` replaces existing
data), start the server. Test a restore before you need one.

## Upgrading

1. `tebekey backup` first.
2. Replace the binary and restart. Schema migrations run when the database is
   opened, in one transaction each; a failed migration leaves the file as it was.
3. There is no downgrade: a database written by a newer build is refused by an
   older one. Restore the backup to go back.

## Keys

* **OpenID Connect** signing keys: `tebekey key rotate` (or *Keys* in the admin
  UI). The new key is published in the JWKS immediately and signs after 10
  minutes; old keys stay published.
* **SAML** certificate: `tebekey saml key rotate --issuer URL [--delay 3d]`
  publishes the new certificate in the metadata and signs after the delay;
  update service providers that cached the old metadata, then
  `tebekey saml key prune --issuer URL`.

## Monitoring

* `GET /healthz` returns `ok` when the database answers.
* `GET /metrics` (if enabled) is Prometheus text: accounts, sessions, uptime,
  schema version and counters of audit events such as `login.failed`.
  Alert on a rise of `login.failed`, `login.locked`, `login.ip_limited`,
  `client.ip_limited` and `token.refresh_reuse_revoked`.

## Checklist before real users

* https in front, `--issuer` matches the public URL exactly.
* Master key in place and stored away from the backups.
* `--trusted-proxies` set if (and only if) you are behind a proxy.
* `/admin` limited to your network if you can; few members in `admins`; give
  administrators a second factor or a passkey.
* Backups running and a restore tested.
* LDAP only on loopback or a trusted network, or enable LDAPS with `--ldap-tls-cert/--ldap-tls-key` (without them it is not encrypted).
* You have read the known limits in SECURITY.md.
