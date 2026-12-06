//! SQLite storage. Tokens and codes are stored only as hashes.

use rusqlite::{Connection, OptionalExtension, params};
use std::path::Path;
use std::sync::Mutex;

const MIGRATIONS: &[&str] = &[
    // 1
    "CREATE TABLE signing_keys (kid TEXT PRIMARY KEY, der BLOB NOT NULL, created INTEGER NOT NULL, active INTEGER NOT NULL);
     CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
                         email TEXT, name TEXT, created INTEGER NOT NULL);
     CREATE TABLE clients (client_id TEXT PRIMARY KEY, secret_hash TEXT, name TEXT NOT NULL,
                           redirect_uris TEXT NOT NULL, created INTEGER NOT NULL);
     CREATE TABLE auth_codes (hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, user_id TEXT NOT NULL,
                              redirect_uri TEXT NOT NULL, scope TEXT NOT NULL, nonce TEXT,
                              code_challenge TEXT, auth_time INTEGER NOT NULL, expires INTEGER NOT NULL);
     CREATE TABLE sessions (hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, auth_time INTEGER NOT NULL, expires INTEGER NOT NULL);
     CREATE TABLE access_tokens (hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, user_id TEXT NOT NULL,
                                 scope TEXT NOT NULL, expires INTEGER NOT NULL);",
    // 2
    "ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0;
     ALTER TABLE clients ADD COLUMN post_logout_uris TEXT NOT NULL DEFAULT '[]';
     CREATE TABLE groups (name TEXT PRIMARY KEY, created INTEGER NOT NULL);
     CREATE TABLE memberships (group_name TEXT NOT NULL REFERENCES groups(name) ON DELETE CASCADE,
                               user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                               PRIMARY KEY (group_name, user_id));
     CREATE TABLE refresh_tokens (hash TEXT PRIMARY KEY, family TEXT NOT NULL, client_id TEXT NOT NULL,
                                  user_id TEXT NOT NULL, scope TEXT NOT NULL, auth_time INTEGER NOT NULL,
                                  expires INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);
     CREATE INDEX refresh_family ON refresh_tokens (family);
     CREATE INDEX refresh_user ON refresh_tokens (user_id);
     CREATE INDEX sessions_user ON sessions (user_id);
     CREATE INDEX access_user ON access_tokens (user_id);",
    // 3
    "CREATE TABLE saml_signing (id INTEGER PRIMARY KEY CHECK (id = 1), der BLOB NOT NULL, cert BLOB NOT NULL, created INTEGER NOT NULL);
     CREATE TABLE service_providers (entity_id TEXT PRIMARY KEY, name TEXT NOT NULL, acs_urls TEXT NOT NULL,
                                     name_id TEXT NOT NULL, sign TEXT NOT NULL, created INTEGER NOT NULL);",
    // 4
    "CREATE TABLE user_totp (user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, secret BLOB NOT NULL,
                            last_step INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);
     CREATE TABLE mfa_pending (hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0);",
    // 5
    "CREATE TABLE passkeys (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                            public_key BLOB NOT NULL, sign_count INTEGER NOT NULL, name TEXT NOT NULL,
                            created INTEGER NOT NULL, last_used INTEGER);
     CREATE INDEX passkeys_user ON passkeys (user_id);
     CREATE TABLE webauthn_challenges (challenge TEXT PRIMARY KEY, user_id TEXT, kind TEXT NOT NULL, expires INTEGER NOT NULL);",
    // 6: several SAML signing keys (rotation). Row 1 keeps its id, so its sealed form stays valid.
    "CREATE TABLE saml_keys (id INTEGER PRIMARY KEY AUTOINCREMENT, der BLOB NOT NULL, cert BLOB NOT NULL,
                             created INTEGER NOT NULL, active_from INTEGER NOT NULL);
     INSERT INTO saml_keys (id, der, cert, created, active_from) SELECT id, der, cert, created, created FROM saml_signing;
     DROP TABLE saml_signing;",
    // 7: audit log kept in the database (the admin UI reads it)
    "CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, event TEXT NOT NULL,
                             who TEXT NOT NULL, detail TEXT NOT NULL);
     CREATE INDEX audit_ts ON audit_log (ts);",
    // 8: an authenticator-app secret waiting for its first valid code (self-service enrolment)
    "CREATE TABLE totp_pending (user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                                secret BLOB NOT NULL, expires INTEGER NOT NULL);",
    // 9: where a web session was started (shown to the user and the administrator)
    "ALTER TABLE sessions ADD COLUMN ip TEXT;",
    // 10: single logout: where a service provider sends LogoutRequests and which certificates sign them
    "CREATE TABLE sp_slo (entity_id TEXT PRIMARY KEY REFERENCES service_providers(entity_id) ON DELETE CASCADE,
                          slo_url TEXT NOT NULL, certs TEXT NOT NULL);",
    // 11: administrator-defined user attributes (released over SAML and LDAP)
    "CREATE TABLE user_attrs (user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                              name TEXT NOT NULL, value TEXT NOT NULL, PRIMARY KEY (user_id, name, value));",
    // 12: which custom user attributes a service provider (kind 'saml') or an OpenID client (kind 'oidc') receives
    "CREATE TABLE attr_release (kind TEXT NOT NULL, id TEXT NOT NULL, names TEXT NOT NULL, PRIMARY KEY (kind, id));",
    // 13: value type of a custom attribute ('int' or 'bool'; absent means string), the same for every user
    "CREATE TABLE attr_types (name TEXT PRIMARY KEY, type TEXT NOT NULL CHECK (type IN ('int','bool')));",
];

mod admin_ops;
pub use admin_ops::{AuditEntry, SessionInfo, UserCounts};

/// Names the server itself uses; custom attributes may not shadow them.
pub const RESERVED_ATTRS: &[&str] = &[
    "uid",
    "cn",
    "sn",
    "mail",
    "displayName",
    "memberOf",
    "member",
    "objectClass",
    "entryUUID",
    "groups",
    "userPassword",
    "ou",
    "dc",
    "o",
];

/// user id -> [(attribute name, values)]
pub type UserAttrs = std::collections::HashMap<String, Vec<(String, Vec<String>)>>;

/// Claim names an OpenID Connect client must never get from a custom attribute.
pub const OIDC_CLAIMS: &[&str] = &[
    "sub",
    "iss",
    "aud",
    "exp",
    "iat",
    "nbf",
    "jti",
    "auth_time",
    "nonce",
    "at_hash",
    "c_hash",
    "azp",
    "sid",
    "acr",
    "amr",
    "scope",
    "client_id",
    "name",
    "given_name",
    "family_name",
    "middle_name",
    "nickname",
    "preferred_username",
    "profile",
    "picture",
    "website",
    "email",
    "email_verified",
    "gender",
    "birthdate",
    "zoneinfo",
    "locale",
    "phone_number",
    "phone_number_verified",
    "address",
    "updated_at",
    "groups",
];

pub fn valid_attr_name(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_alphabetic()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
        && !RESERVED_ATTRS.iter().any(|r| r.eq_ignore_ascii_case(n))
}

/// Value types of custom attributes. Text is the default.
pub const ATTR_TYPES: &[&str] = &["string", "int", "bool"];

/// Whether `v` is a valid value of `ty` ("string", "int", "bool"). Integers are plain decimal i64
/// without a leading plus or zeros; booleans are exactly `true` or `false`.
pub fn attr_value_fits(ty: &str, v: &str) -> bool {
    match ty {
        "int" => v.parse::<i64>().is_ok_and(|n| n.to_string() == v),
        "bool" => v == "true" || v == "false",
        _ => true,
    }
}

pub const SCHEMA_VERSION: i64 = MIGRATIONS.len() as i64;

pub struct Db {
    conn: Mutex<Connection>,
    vault: Option<crate::vault::Vault>,
}

#[derive(Debug, Clone)]
pub struct SamlKey {
    pub id: i64,
    pub der: Vec<u8>,
    pub cert: Vec<u8>,
    pub created: i64,
    pub active_from: i64,
}

#[derive(Debug, Clone)]
pub struct User {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    pub email: Option<String>,
    pub name: Option<String>,
    pub disabled: bool,
}

#[derive(Debug, Clone)]
pub struct RefreshToken {
    pub family: String,
    pub client_id: String,
    pub user_id: String,
    pub scope: String,
    pub auth_time: i64,
}

pub enum RefreshLookup {
    NotFound,
    /// A token that was already used came back: the whole family is revoked.
    Reused,
    /// The caller's check refused the token; nothing was changed.
    Rejected(RefreshToken),
    Ok(RefreshToken),
}

#[derive(Debug, Clone)]
pub struct ServiceProvider {
    pub entity_id: String,
    pub name: String,
    pub acs_urls: Vec<String>,
    /// "persistent" | "email" | "username"
    pub name_id: String,
    /// "assertion" | "response" | "both"
    pub sign: String,
}

#[derive(Debug, Clone)]
pub struct Passkey {
    pub id: String,
    pub user_id: String,
    pub public_key: Vec<u8>,
    pub sign_count: u32,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct Client {
    pub client_id: String,
    pub secret_hash: Option<String>,
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub post_logout_uris: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct AuthCode {
    pub client_id: String,
    pub user_id: String,
    pub redirect_uri: String,
    pub scope: String,
    pub nonce: Option<String>,
    pub code_challenge: Option<String>,
    pub auth_time: i64,
    pub expires: i64,
}

#[derive(Debug, Clone)]
pub struct Session {
    pub user_id: String,
    pub auth_time: i64,
}

#[derive(Debug, Clone)]
pub struct AccessToken {
    pub client_id: String,
    pub user_id: String,
    pub scope: String,
}

pub fn valid_username(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-' | b'@')
        })
}

type Res<T> = Result<T, String>;

fn e(err: rusqlite::Error) -> String {
    err.to_string()
}

impl Db {
    pub fn open(path: &Path) -> Res<Db> {
        let conn = Connection::open(path).map_err(e)?;
        Self::init(conn)
    }

    pub fn open_memory() -> Res<Db> {
        Self::init(Connection::open_in_memory().map_err(e)?)
    }

    fn init(mut conn: Connection) -> Res<Db> {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;",
        )
        .map_err(e)?;
        conn.execute_batch("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)")
            .map_err(e)?;
        let current: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_version",
                [],
                |r| r.get(0),
            )
            .map_err(e)?;
        if current as usize > MIGRATIONS.len() {
            return Err(format!(
                "data was written by a newer version (schema {current}, this build knows {})",
                MIGRATIONS.len()
            ));
        }
        for (i, sql) in MIGRATIONS.iter().enumerate().skip(current as usize) {
            let tx = conn.transaction().map_err(e)?;
            tx.execute_batch(sql).map_err(e)?;
            tx.execute(
                "INSERT INTO schema_version (version) VALUES (?1)",
                [i as i64 + 1],
            )
            .map_err(e)?;
            tx.commit().map_err(e)?;
        }
        Ok(Db {
            conn: Mutex::new(conn),
            vault: None,
        })
    }

    /// Secrets (signing keys, TOTP secrets) written from now on are encrypted
    /// with this key; encrypted ones can be read.
    pub fn with_vault(mut self, vault: crate::vault::Vault) -> Db {
        self.vault = Some(vault);
        self
    }

    pub fn has_vault(&self) -> bool {
        self.vault.is_some()
    }

    fn seal(&self, aad: &str, plain: &[u8]) -> Vec<u8> {
        crate::vault::seal_opt(self.vault.as_ref(), aad, plain)
    }

    fn open_secret(&self, aad: &str, stored: &[u8]) -> Res<Vec<u8>> {
        crate::vault::open_opt(self.vault.as_ref(), aad, stored)
    }

    /// Encrypts every secret still stored in the clear. Safe to repeat.
    /// Returns how many values were converted.
    pub fn encrypt_secrets(&self) -> Res<usize> {
        let v = self.vault.as_ref().ok_or("no master key given")?;
        let mut c = self.c();
        let tx = c.transaction().map_err(e)?;
        let mut n = 0;
        let jobs: [(&str, &str, &str, &str); 4] = [
            ("signing_keys", "der", "kid", "signing_keys:der:"),
            ("saml_keys", "der", "id", "saml_signing:der:"),
            ("user_totp", "secret", "user_id", "user_totp:secret:"),
            ("totp_pending", "secret", "user_id", "totp_pending:secret:"),
        ];
        for (table, col, idcol, prefix) in jobs {
            let rows: Vec<(String, Vec<u8>)> = {
                let mut st = tx
                    .prepare(&format!("SELECT CAST({idcol} AS TEXT), {col} FROM {table}"))
                    .map_err(e)?;
                let it = st
                    .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                    .map_err(e)?;
                it.collect::<Result<_, _>>().map_err(e)?
            };
            for (id, val) in rows {
                if crate::vault::is_sealed(&val) {
                    continue;
                }
                let sealed = v.seal(&format!("{prefix}{id}"), &val);
                tx.execute(
                    &format!("UPDATE {table} SET {col} = ?1 WHERE CAST({idcol} AS TEXT) = ?2"),
                    params![sealed, id],
                )
                .map_err(e)?;
                n += 1;
            }
        }
        tx.commit().map_err(e)?;
        Ok(n)
    }

    pub(crate) fn c(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    // signing keys: newest active key signs, all keys are published.
    pub fn insert_key(&self, kid: &str, der: &[u8], now: i64) -> Res<()> {
        self.c()
            .execute(
                "INSERT INTO signing_keys (kid, der, created, active) VALUES (?1, ?2, ?3, 1)",
                params![kid, self.seal(&format!("signing_keys:der:{kid}"), der), now],
            )
            .map_err(e)?;
        Ok(())
    }

    /// (kid, der, created), newest first.
    pub fn keys(&self) -> Res<Vec<(String, Vec<u8>, i64)>> {
        let c = self.c();
        let mut st = c
            .prepare("SELECT kid, der, created FROM signing_keys ORDER BY created DESC, rowid DESC")
            .map_err(e)?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })
            .map_err(e)?;
        let raw: Vec<(String, Vec<u8>, i64)> = rows.collect::<Result<_, _>>().map_err(e)?;
        raw.into_iter()
            .map(|(kid, der, created)| {
                Ok((
                    kid.clone(),
                    self.open_secret(&format!("signing_keys:der:{kid}"), &der)?,
                    created,
                ))
            })
            .collect()
    }

    pub fn create_user(
        &self,
        id: &str,
        username: &str,
        password_hash: &str,
        email: Option<&str>,
        name: Option<&str>,
        now: i64,
    ) -> Res<()> {
        if !valid_username(username) {
            return Err("user names are 1-64 characters: lower-case letters, digits, . _ - @ (starting with a letter or digit)".into());
        }
        self.c()
            .execute(
                "INSERT INTO users (id, username, password_hash, email, name, created) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![id, username, password_hash, email, name, now],
            )
            .map_err(|er| format!("cannot create user: {er}"))?;
        Ok(())
    }

    fn user_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<User> {
        Ok(User {
            id: r.get(0)?,
            username: r.get(1)?,
            password_hash: r.get(2)?,
            email: r.get(3)?,
            name: r.get(4)?,
            disabled: r.get::<_, i64>(5)? != 0,
        })
    }

    pub fn user_by_name(&self, username: &str) -> Res<Option<User>> {
        self.c()
            .query_row("SELECT id, username, password_hash, email, name, disabled FROM users WHERE username = ?1", [username], Self::user_row)
            .optional()
            .map_err(e)
    }

    pub fn user_by_id(&self, id: &str) -> Res<Option<User>> {
        self.c()
            .query_row("SELECT id, username, password_hash, email, name, disabled FROM users WHERE id = ?1", [id], Self::user_row)
            .optional()
            .map_err(e)
    }

    pub fn create_client(&self, c: &Client, now: i64) -> Res<()> {
        let uris = serde_json::to_string(&c.redirect_uris).map_err(|x| x.to_string())?;
        self.c()
            .execute(
                "INSERT INTO clients (client_id, secret_hash, name, redirect_uris, post_logout_uris, created) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![c.client_id, c.secret_hash, c.name, uris, serde_json::to_string(&c.post_logout_uris).map_err(|x| x.to_string())?, now],
            )
            .map_err(|er| format!("cannot create client: {er}"))?;
        Ok(())
    }

    pub fn client(&self, client_id: &str) -> Res<Option<Client>> {
        let row = self
            .c()
            .query_row(
                "SELECT client_id, secret_hash, name, redirect_uris, post_logout_uris FROM clients WHERE client_id = ?1",
                [client_id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?)),
            )
            .optional()
            .map_err(e)?;
        match row {
            None => Ok(None),
            Some((client_id, secret_hash, name, uris, logout)) => Ok(Some(Client {
                client_id,
                secret_hash,
                name,
                redirect_uris: serde_json::from_str(&uris).map_err(|x| x.to_string())?,
                post_logout_uris: serde_json::from_str(&logout).map_err(|x| x.to_string())?,
            })),
        }
    }

    pub fn insert_code(&self, hash: &str, c: &AuthCode) -> Res<()> {
        self.c()
            .execute(
                "INSERT INTO auth_codes (hash, client_id, user_id, redirect_uri, scope, nonce, code_challenge, auth_time, expires)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![hash, c.client_id, c.user_id, c.redirect_uri, c.scope, c.nonce, c.code_challenge, c.auth_time, c.expires],
            )
            .map_err(e)?;
        Ok(())
    }

    /// Single use: the row is deleted in the same statement that reads it.
    pub fn take_code(&self, hash: &str) -> Res<Option<AuthCode>> {
        self.c()
            .query_row(
                "DELETE FROM auth_codes WHERE hash = ?1
                 RETURNING client_id, user_id, redirect_uri, scope, nonce, code_challenge, auth_time, expires",
                [hash],
                |r| {
                    Ok(AuthCode {
                        client_id: r.get(0)?,
                        user_id: r.get(1)?,
                        redirect_uri: r.get(2)?,
                        scope: r.get(3)?,
                        nonce: r.get(4)?,
                        code_challenge: r.get(5)?,
                        auth_time: r.get(6)?,
                        expires: r.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(e)
    }

    pub fn insert_session(
        &self,
        hash: &str,
        user_id: &str,
        auth_time: i64,
        expires: i64,
    ) -> Res<()> {
        self.insert_session_from(hash, user_id, auth_time, expires, None)
    }

    /// Like `insert_session`, remembering the client address for the session list.
    pub fn insert_session_from(
        &self,
        hash: &str,
        user_id: &str,
        auth_time: i64,
        expires: i64,
        ip: Option<&str>,
    ) -> Res<()> {
        self.c()
            .execute(
                "INSERT INTO sessions (hash, user_id, auth_time, expires, ip) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![hash, user_id, auth_time, expires, ip],
            )
            .map_err(e)?;
        Ok(())
    }

    pub fn session(&self, hash: &str, now: i64) -> Res<Option<Session>> {
        self.c()
            .query_row(
                "SELECT user_id, auth_time FROM sessions WHERE hash = ?1 AND expires > ?2",
                params![hash, now],
                |r| {
                    Ok(Session {
                        user_id: r.get(0)?,
                        auth_time: r.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(e)
    }

    pub fn insert_access_token(&self, hash: &str, t: &AccessToken, expires: i64) -> Res<()> {
        self.c()
            .execute(
                "INSERT INTO access_tokens (hash, client_id, user_id, scope, expires) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![hash, t.client_id, t.user_id, t.scope, expires],
            )
            .map_err(e)?;
        Ok(())
    }

    pub fn access_token(&self, hash: &str, now: i64) -> Res<Option<AccessToken>> {
        self.c()
            .query_row(
                "SELECT client_id, user_id, scope FROM access_tokens WHERE hash = ?1 AND expires > ?2",
                params![hash, now],
                |r| Ok(AccessToken { client_id: r.get(0)?, user_id: r.get(1)?, scope: r.get(2)? }),
            )
            .optional()
            .map_err(e)
    }

    // ---- management ----

    pub fn set_password(&self, username: &str, password_hash: &str) -> Res<bool> {
        let c = self.c();
        let n = c
            .execute(
                "UPDATE users SET password_hash = ?1 WHERE username = ?2",
                params![password_hash, username],
            )
            .map_err(e)?;
        if n > 0 {
            Self::revoke_user_inner(&c, username)?;
        }
        Ok(n > 0)
    }

    pub fn set_disabled(&self, username: &str, disabled: bool) -> Res<bool> {
        let c = self.c();
        let n = c
            .execute(
                "UPDATE users SET disabled = ?1 WHERE username = ?2",
                params![disabled as i64, username],
            )
            .map_err(e)?;
        if n > 0 && disabled {
            Self::revoke_user_inner(&c, username)?;
        }
        Ok(n > 0)
    }

    /// Ends every session and token of a user.
    fn revoke_user_inner(c: &Connection, username: &str) -> Res<()> {
        for t in ["sessions", "access_tokens", "refresh_tokens", "mfa_pending"] {
            c.execute(
                &format!(
                    "DELETE FROM {t} WHERE user_id = (SELECT id FROM users WHERE username = ?1)"
                ),
                [username],
            )
            .map_err(e)?;
        }
        Ok(())
    }

    /// Replaces all values of one custom attribute. False if no such user.
    pub fn set_user_attr(&self, username: &str, name: &str, values: &[String]) -> Res<bool> {
        if !valid_attr_name(name) {
            return Err(format!(
                "attribute names are 1-64 characters (letters, digits . _ -, starting with a letter) and must not be one of: {}",
                RESERVED_ATTRS.join(", ")
            ));
        }
        if values.is_empty()
            || values.len() > 50
            || values
                .iter()
                .any(|v| v.is_empty() || v.len() > 512 || v.chars().any(|c| c.is_control()))
        {
            return Err("1-50 values, each 1-512 characters without control characters".into());
        }
        let ty = self.attr_type(name);
        if let Some(v) = values.iter().find(|v| !attr_value_fits(&ty, v)) {
            return Err(format!("{v:?} is not a valid {ty} value for {name}"));
        }
        let c = self.c();
        let id: Option<String> = c
            .query_row(
                "SELECT id FROM users WHERE username = ?1",
                [username],
                |r| r.get(0),
            )
            .optional()
            .map_err(e)?;
        let Some(id) = id else { return Ok(false) };
        c.execute(
            "DELETE FROM user_attrs WHERE user_id = ?1 AND name = ?2",
            params![id, name],
        )
        .map_err(e)?;
        for v in values {
            c.execute(
                "INSERT OR IGNORE INTO user_attrs (user_id, name, value) VALUES (?1, ?2, ?3)",
                params![id, name, v],
            )
            .map_err(e)?;
        }
        Ok(true)
    }

    /// The value type of a custom attribute: "string", "int" or "bool".
    pub fn attr_type(&self, name: &str) -> String {
        self.c()
            .query_row("SELECT type FROM attr_types WHERE name = ?1", [name], |r| {
                r.get(0)
            })
            .unwrap_or_else(|_| "string".into())
    }

    /// Types of all attributes that are not plain text: name -> type.
    pub fn attr_types(&self) -> std::collections::HashMap<String, String> {
        let c = self.c();
        let Ok(mut st) = c.prepare("SELECT name, type FROM attr_types") else {
            return Default::default();
        };
        st.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map(|rows| rows.flatten().collect())
            .unwrap_or_default()
    }

    /// Sets the value type of an attribute name. Every stored value must already fit the new type.
    pub fn set_attr_type(&self, name: &str, ty: &str) -> Res<()> {
        if !valid_attr_name(name) {
            return Err("not a valid custom attribute name".into());
        }
        if !ATTR_TYPES.contains(&ty) {
            return Err(format!("type must be one of: {}", ATTR_TYPES.join(", ")));
        }
        let c = self.c();
        let mut st = c
            .prepare("SELECT value FROM user_attrs WHERE name = ?1")
            .map_err(e)?;
        let bad = st
            .query_map([name], |r| r.get::<_, String>(0))
            .map_err(e)?
            .flatten()
            .find(|v| !attr_value_fits(ty, v));
        if let Some(v) = bad {
            return Err(format!("stored value {v:?} is not a valid {ty}"));
        }
        if ty == "string" {
            c.execute("DELETE FROM attr_types WHERE name = ?1", [name])
        } else {
            c.execute(
                "INSERT OR REPLACE INTO attr_types (name, type) VALUES (?1, ?2)",
                params![name, ty],
            )
        }
        .map_err(e)?;
        Ok(())
    }

    pub fn unset_user_attr(&self, username: &str, name: &str) -> Res<bool> {
        let n = self
            .c()
            .execute(
                "DELETE FROM user_attrs WHERE name = ?2 AND user_id = (SELECT id FROM users WHERE username = ?1)",
                params![username, name],
            )
            .map_err(e)?;
        Ok(n > 0)
    }

    /// Custom attributes of every user: user id -> [(name, values)], names and values sorted.
    pub fn all_user_attrs(&self) -> Res<UserAttrs> {
        let c = self.c();
        let mut st = c
            .prepare("SELECT user_id, name, value FROM user_attrs ORDER BY user_id, name, value")
            .map_err(e)?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(e)?;
        let mut out = UserAttrs::default();
        for row in rows {
            let (uid, name, value) = row.map_err(e)?;
            let list = out.entry(uid).or_default();
            match list.last_mut() {
                Some((n, vals)) if *n == name => vals.push(value),
                _ => list.push((name, vec![value])),
            }
        }
        Ok(out)
    }

    pub fn user_attrs(&self, user_id: &str) -> Res<Vec<(String, Vec<String>)>> {
        Ok(self.all_user_attrs()?.remove(user_id).unwrap_or_default())
    }

    /// Names of custom attributes released to a service provider ("saml") or client ("oidc");
    /// "*" means all. Nothing is released until an administrator says so.
    pub fn release_list(&self, kind: &str, id: &str) -> Vec<String> {
        self.c()
            .query_row(
                "SELECT names FROM attr_release WHERE kind = ?1 AND id = ?2",
                params![kind, id],
                |r| r.get::<_, String>(0),
            )
            .optional()
            .ok()
            .flatten()
            .and_then(|j| serde_json::from_str(&j).ok())
            .unwrap_or_default()
    }

    pub fn set_release_list(&self, kind: &str, id: &str, names: &[String]) -> Res<()> {
        if names.len() > 100 || names.iter().any(|n| n != "*" && !valid_attr_name(n)) {
            return Err("names must be valid custom attribute names (or *), at most 100".into());
        }
        if kind == "oidc" {
            if names.iter().any(|n| n == "*") {
                return Err("list the attributes by name (no *) for an OpenID client".into());
            }
            if let Some(n) = names
                .iter()
                .find(|n| OIDC_CLAIMS.iter().any(|c| c.eq_ignore_ascii_case(n)))
            {
                return Err(format!("{n} is a standard OpenID Connect claim name"));
            }
        }
        let j = serde_json::to_string(names).map_err(|x| x.to_string())?;
        let c = self.c();
        if names.is_empty() {
            c.execute(
                "DELETE FROM attr_release WHERE kind = ?1 AND id = ?2",
                params![kind, id],
            )
            .map_err(e)?;
        } else {
            c.execute(
                "INSERT OR REPLACE INTO attr_release (kind, id, names) VALUES (?1, ?2, ?3)",
                params![kind, id, j],
            )
            .map_err(e)?;
        }
        Ok(())
    }

    pub fn list_users(&self) -> Res<Vec<User>> {
        let c = self.c();
        let mut st = c.prepare("SELECT id, username, password_hash, email, name, disabled FROM users ORDER BY username").map_err(e)?;
        let rows = st.query_map([], Self::user_row).map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }

    pub fn list_clients(&self) -> Res<Vec<String>> {
        let c = self.c();
        let mut st = c
            .prepare("SELECT client_id FROM clients ORDER BY client_id")
            .map_err(e)?;
        let rows = st.query_map([], |r| r.get(0)).map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }

    pub fn create_group(&self, name: &str, now: i64) -> Res<()> {
        self.c()
            .execute(
                "INSERT INTO groups (name, created) VALUES (?1, ?2)",
                params![name, now],
            )
            .map_err(|er| format!("cannot create group: {er}"))?;
        Ok(())
    }

    pub fn add_member(&self, group: &str, username: &str) -> Res<()> {
        let n = self
            .c()
            .execute(
                "INSERT OR IGNORE INTO memberships (group_name, user_id) SELECT ?1, id FROM users WHERE username = ?2 AND EXISTS (SELECT 1 FROM groups WHERE name = ?1)",
                params![group, username],
            )
            .map_err(e)?;
        let c = self.c();
        let exists: bool = c
            .query_row("SELECT EXISTS (SELECT 1 FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.group_name = ?1 AND u.username = ?2)", params![group, username], |r| r.get(0))
            .map_err(e)?;
        if n == 0 && !exists {
            return Err("unknown group or user".into());
        }
        Ok(())
    }

    pub fn remove_member(&self, group: &str, username: &str) -> Res<bool> {
        let n = self
            .c()
            .execute("DELETE FROM memberships WHERE group_name = ?1 AND user_id = (SELECT id FROM users WHERE username = ?2)", params![group, username])
            .map_err(e)?;
        Ok(n > 0)
    }

    /// (group name, member user ids)
    pub fn list_groups(&self) -> Res<Vec<(String, Vec<String>)>> {
        let c = self.c();
        let mut st = c.prepare("SELECT g.name, m.user_id FROM groups g LEFT JOIN memberships m ON m.group_name = g.name ORDER BY g.name, m.user_id").map_err(e)?;
        let rows = st
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
            })
            .map_err(e)?;
        let mut out: Vec<(String, Vec<String>)> = Vec::new();
        for row in rows {
            let (g, u) = row.map_err(e)?;
            if out.last().is_none_or(|(n, _)| *n != g) {
                out.push((g.clone(), vec![]));
            }
            if let Some(u) = u {
                out.last_mut().unwrap().1.push(u);
            }
        }
        Ok(out)
    }

    pub fn groups_of(&self, user_id: &str) -> Res<Vec<String>> {
        let c = self.c();
        let mut st = c
            .prepare("SELECT group_name FROM memberships WHERE user_id = ?1 ORDER BY group_name")
            .map_err(e)?;
        let rows = st.query_map([user_id], |r| r.get(0)).map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }

    // ---- refresh tokens ----

    pub fn insert_refresh(&self, hash: &str, t: &RefreshToken, expires: i64) -> Res<()> {
        self.c()
            .execute(
                "INSERT INTO refresh_tokens (hash, family, client_id, user_id, scope, auth_time, expires) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![hash, t.family, t.client_id, t.user_id, t.scope, t.auth_time, expires],
            )
            .map_err(e)?;
        Ok(())
    }

    /// Marks the token used (rotation). A second presentation of the same
    /// token revokes the whole family: it means the token leaked.
    pub fn use_refresh(
        &self,
        hash: &str,
        now: i64,
        check: &dyn Fn(&RefreshToken) -> bool,
    ) -> Res<RefreshLookup> {
        let mut c = self.c();
        let tx = c.transaction().map_err(e)?;
        let row = tx
            .query_row(
                "SELECT family, client_id, user_id, scope, auth_time, expires, used FROM refresh_tokens WHERE hash = ?1",
                [hash],
                |r| Ok((RefreshToken { family: r.get(0)?, client_id: r.get(1)?, user_id: r.get(2)?, scope: r.get(3)?, auth_time: r.get(4)? }, r.get::<_, i64>(5)?, r.get::<_, i64>(6)?)),
            )
            .optional()
            .map_err(e)?;
        let out = match row {
            None => RefreshLookup::NotFound,
            Some((t, _, used)) if used != 0 => {
                tx.execute("DELETE FROM refresh_tokens WHERE family = ?1", [&t.family])
                    .map_err(e)?;
                RefreshLookup::Reused
            }
            Some((_, expires, _)) if expires <= now => RefreshLookup::NotFound,
            Some((t, _, _)) if !check(&t) => RefreshLookup::Rejected(t),
            Some((t, _, _)) => {
                tx.execute("UPDATE refresh_tokens SET used = 1 WHERE hash = ?1", [hash])
                    .map_err(e)?;
                RefreshLookup::Ok(t)
            }
        };
        tx.commit().map_err(e)?;
        Ok(out)
    }

    pub fn revoke_refresh_family(&self, family: &str) -> Res<()> {
        self.c()
            .execute("DELETE FROM refresh_tokens WHERE family = ?1", [family])
            .map_err(e)?;
        Ok(())
    }

    /// Every SAML signing key, oldest first.
    pub fn saml_keys(&self) -> Res<Vec<SamlKey>> {
        let sealed: Vec<SamlKey> = {
            let c = self.c();
            let mut st = c
                .prepare("SELECT id, der, cert, created, active_from FROM saml_keys ORDER BY id")
                .map_err(e)?;
            st.query_map([], |r| {
                Ok(SamlKey {
                    id: r.get(0)?,
                    der: r.get(1)?,
                    cert: r.get(2)?,
                    created: r.get(3)?,
                    active_from: r.get(4)?,
                })
            })
            .map_err(e)?
            .collect::<Result<_, _>>()
            .map_err(e)?
        };
        sealed
            .into_iter()
            .map(|mut k| {
                k.der = self.open_secret(&format!("saml_signing:der:{}", k.id), &k.der)?;
                Ok(k)
            })
            .collect()
    }

    /// Adds a key that starts signing at `active_from`; returns its id. The
    /// sealed form is bound to the row id, so it is written after the insert.
    pub fn add_saml_key(&self, der: &[u8], cert: &[u8], now: i64, active_from: i64) -> Res<i64> {
        let mut c = self.c();
        let tx = c.transaction().map_err(e)?;
        tx.execute(
            "INSERT INTO saml_keys (der, cert, created, active_from) VALUES (x'', ?1, ?2, ?3)",
            params![cert, now, active_from],
        )
        .map_err(e)?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "UPDATE saml_keys SET der = ?1 WHERE id = ?2",
            params![self.seal(&format!("saml_signing:der:{id}"), der), id],
        )
        .map_err(e)?;
        tx.commit().map_err(e)?;
        Ok(id)
    }

    /// Adds the first key unless one exists (two servers starting at once
    /// must not each make one). Returns false when a key was already there.
    pub fn add_first_saml_key(&self, der: &[u8], cert: &[u8], now: i64) -> Res<bool> {
        let mut c = self.c();
        let tx = c.transaction().map_err(e)?;
        let n: i64 = tx
            .query_row("SELECT COUNT(*) FROM saml_keys", [], |r| r.get(0))
            .map_err(e)?;
        if n > 0 {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO saml_keys (der, cert, created, active_from) VALUES (x'', ?1, ?2, ?2)",
            params![cert, now],
        )
        .map_err(e)?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "UPDATE saml_keys SET der = ?1 WHERE id = ?2",
            params![self.seal(&format!("saml_signing:der:{id}"), der), id],
        )
        .map_err(e)?;
        tx.commit().map_err(e)?;
        Ok(true)
    }

    /// Deletes the keys that no longer sign and are not waiting to start:
    /// everything older than the key signing at `now`. Returns how many.
    pub fn prune_saml_keys(&self, now: i64) -> Res<usize> {
        let keep: Option<i64> = self
            .c()
            .query_row(
                "SELECT id FROM saml_keys WHERE active_from <= ?1 ORDER BY active_from DESC, id DESC LIMIT 1",
                [now],
                |r| r.get(0),
            )
            .optional()
            .map_err(e)?;
        let Some(keep) = keep else { return Ok(0) };
        self.c()
            .execute(
                "DELETE FROM saml_keys WHERE id < ?1 AND active_from <= ?2",
                params![keep, now],
            )
            .map_err(e)
    }

    pub fn create_sp(&self, sp: &ServiceProvider, now: i64) -> Res<()> {
        let urls = serde_json::to_string(&sp.acs_urls).map_err(|x| x.to_string())?;
        self.c()
            .execute(
                "INSERT INTO service_providers (entity_id, name, acs_urls, name_id, sign, created) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![sp.entity_id, sp.name, urls, sp.name_id, sp.sign, now],
            )
            .map_err(|er| format!("cannot create service provider: {er}"))?;
        Ok(())
    }

    pub fn sp(&self, entity_id: &str) -> Res<Option<ServiceProvider>> {
        let row = self
            .c()
            .query_row("SELECT entity_id, name, acs_urls, name_id, sign FROM service_providers WHERE entity_id = ?1", [entity_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?, r.get::<_, String>(4)?))
            })
            .optional()
            .map_err(e)?;
        match row {
            None => Ok(None),
            Some((entity_id, name, urls, name_id, sign)) => Ok(Some(ServiceProvider {
                entity_id,
                name,
                acs_urls: serde_json::from_str(&urls).map_err(|x| x.to_string())?,
                name_id,
                sign,
            })),
        }
    }

    /// Remembers a service provider's SingleLogoutService (HTTP-Redirect) URL and its signing certificates (DER).
    pub fn set_sp_slo(&self, entity_id: &str, slo_url: &str, certs: &[Vec<u8>]) -> Res<()> {
        let list: Vec<String> = certs
            .iter()
            .map(|c| base64::Engine::encode(&base64::engine::general_purpose::STANDARD, c))
            .collect();
        self.c()
            .execute(
                "INSERT OR REPLACE INTO sp_slo (entity_id, slo_url, certs) VALUES (?1, ?2, ?3)",
                params![
                    entity_id,
                    slo_url,
                    serde_json::to_string(&list).map_err(|x| x.to_string())?
                ],
            )
            .map_err(e)?;
        Ok(())
    }

    pub fn sp_slo(&self, entity_id: &str) -> Res<Option<(String, Vec<Vec<u8>>)>> {
        let row: Option<(String, String)> = self
            .c()
            .query_row(
                "SELECT slo_url, certs FROM sp_slo WHERE entity_id = ?1",
                [entity_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(e)?;
        let Some((url, certs)) = row else {
            return Ok(None);
        };
        let list: Vec<String> = serde_json::from_str(&certs).map_err(|x| x.to_string())?;
        let certs = list
            .iter()
            .filter_map(|c| {
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, c).ok()
            })
            .collect();
        Ok(Some((url, certs)))
    }

    pub fn list_sps(&self) -> Res<Vec<String>> {
        let c = self.c();
        let mut st = c
            .prepare("SELECT entity_id FROM service_providers ORDER BY entity_id")
            .map_err(e)?;
        let rows = st.query_map([], |r| r.get(0)).map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }

    // ---- second factor (TOTP) ----

    /// Enables TOTP for a user (replacing any earlier secret). False if no such user.
    pub fn set_totp(&self, username: &str, secret: &[u8], now: i64) -> Res<bool> {
        let id: Option<String> = self
            .c()
            .query_row(
                "SELECT id FROM users WHERE username = ?1",
                [username],
                |r| r.get(0),
            )
            .optional()
            .map_err(e)?;
        let Some(id) = id else { return Ok(false) };
        self.c()
            .execute(
                "INSERT OR REPLACE INTO user_totp (user_id, secret, last_step, created) VALUES (?1, ?2, 0, ?3)",
                params![id, self.seal(&format!("user_totp:secret:{id}"), secret), now],
            )
            .map_err(e)?;
        Ok(true)
    }

    pub fn remove_totp(&self, username: &str) -> Res<bool> {
        let n = self
            .c()
            .execute(
                "DELETE FROM user_totp WHERE user_id = (SELECT id FROM users WHERE username = ?1)",
                [username],
            )
            .map_err(e)?;
        Ok(n > 0)
    }

    pub fn totp_secret(&self, user_id: &str) -> Res<Option<Vec<u8>>> {
        let raw: Option<Vec<u8>> = self
            .c()
            .query_row(
                "SELECT secret FROM user_totp WHERE user_id = ?1",
                [user_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(e)?;
        raw.map(|v| self.open_secret(&format!("user_totp:secret:{user_id}"), &v))
            .transpose()
    }

    /// Records that `step` was used; false if that step (or a later one) was already used: a replay.
    pub fn use_totp_step(&self, user_id: &str, step: i64) -> Res<bool> {
        let n = self
            .c()
            .execute(
                "UPDATE user_totp SET last_step = ?1 WHERE user_id = ?2 AND last_step < ?1",
                params![step, user_id],
            )
            .map_err(e)?;
        Ok(n == 1)
    }

    pub fn create_mfa(&self, hash: &str, user_id: &str, expires: i64) -> Res<()> {
        self.c()
            .execute(
                "INSERT INTO mfa_pending (hash, user_id, expires) VALUES (?1, ?2, ?3)",
                params![hash, user_id, expires],
            )
            .map_err(e)?;
        Ok(())
    }

    /// Counts one attempt against a pending second step; None if unknown, expired or used up (5 tries).
    pub fn mfa_attempt(&self, hash: &str, now: i64) -> Res<Option<String>> {
        let mut c = self.c();
        let tx = c.transaction().map_err(e)?;
        let row: Option<(String, i64)> = tx
            .query_row(
                "SELECT user_id, attempts FROM mfa_pending WHERE hash = ?1 AND expires > ?2",
                params![hash, now],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(e)?;
        let out = match row {
            None => None,
            Some((_, n)) if n >= 5 => {
                tx.execute("DELETE FROM mfa_pending WHERE hash = ?1", [hash])
                    .map_err(e)?;
                None
            }
            Some((uid, _)) => {
                tx.execute(
                    "UPDATE mfa_pending SET attempts = attempts + 1 WHERE hash = ?1",
                    [hash],
                )
                .map_err(e)?;
                Some(uid)
            }
        };
        tx.commit().map_err(e)?;
        Ok(out)
    }

    pub fn delete_mfa(&self, hash: &str) -> Res<()> {
        self.c()
            .execute("DELETE FROM mfa_pending WHERE hash = ?1", [hash])
            .map_err(e)?;
        Ok(())
    }

    // ---- passkeys ----

    /// Stores a one-time challenge. Refuses when too many are pending (the
    /// login challenge endpoint is public).
    pub fn create_challenge(
        &self,
        challenge: &str,
        user_id: Option<&str>,
        kind: &str,
        expires: i64,
    ) -> Res<()> {
        let c = self.c();
        let n: i64 = c
            .query_row("SELECT COUNT(*) FROM webauthn_challenges", [], |r| r.get(0))
            .map_err(e)?;
        if n >= 10_000 {
            return Err("too many pending challenges".into());
        }
        c.execute("INSERT INTO webauthn_challenges (challenge, user_id, kind, expires) VALUES (?1, ?2, ?3, ?4)", params![challenge, user_id, kind, expires]).map_err(e)?;
        Ok(())
    }

    /// Single use. Outer None: unknown/expired/other kind. Inner: the user it was issued to.
    pub fn take_challenge(
        &self,
        challenge: &str,
        kind: &str,
        now: i64,
    ) -> Res<Option<Option<String>>> {
        self.c()
            .query_row(
                "DELETE FROM webauthn_challenges WHERE challenge = ?1 AND kind = ?2 AND expires > ?3 RETURNING user_id",
                params![challenge, kind, now],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()
            .map_err(e)
    }

    pub fn add_passkey(
        &self,
        id: &str,
        user_id: &str,
        public_key: &[u8],
        sign_count: u32,
        name: &str,
        now: i64,
    ) -> Res<()> {
        self.c()
            .execute(
                "INSERT INTO passkeys (id, user_id, public_key, sign_count, name, created) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![id, user_id, public_key, sign_count, name, now],
            )
            .map_err(e)?;
        Ok(())
    }

    fn passkey_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Passkey> {
        Ok(Passkey {
            id: r.get(0)?,
            user_id: r.get(1)?,
            public_key: r.get(2)?,
            sign_count: r.get(3)?,
            name: r.get(4)?,
        })
    }

    pub fn passkey(&self, id: &str) -> Res<Option<Passkey>> {
        self.c()
            .query_row(
                "SELECT id, user_id, public_key, sign_count, name FROM passkeys WHERE id = ?1",
                [id],
                Self::passkey_row,
            )
            .optional()
            .map_err(e)
    }

    pub fn passkeys_of(&self, user_id: &str) -> Res<Vec<Passkey>> {
        let c = self.c();
        let mut st = c.prepare("SELECT id, user_id, public_key, sign_count, name FROM passkeys WHERE user_id = ?1 ORDER BY created").map_err(e)?;
        let rows = st.query_map([user_id], Self::passkey_row).map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }

    pub fn passkey_used(&self, id: &str, sign_count: u32, now: i64) -> Res<()> {
        self.c()
            .execute(
                "UPDATE passkeys SET sign_count = ?1, last_used = ?2 WHERE id = ?3",
                params![sign_count, now, id],
            )
            .map_err(e)?;
        Ok(())
    }

    pub fn delete_passkey(&self, user_id: &str, id: &str) -> Res<bool> {
        Ok(self
            .c()
            .execute(
                "DELETE FROM passkeys WHERE id = ?1 AND user_id = ?2",
                params![id, user_id],
            )
            .map_err(e)?
            > 0)
    }

    /// Records that the user proved who they are again just now.
    pub fn touch_session_auth(&self, hash: &str, now: i64) -> Res<()> {
        self.c()
            .execute(
                "UPDATE sessions SET auth_time = ?1 WHERE hash = ?2",
                params![now, hash],
            )
            .map_err(e)?;
        Ok(())
    }

    pub fn delete_session(&self, hash: &str) -> Res<()> {
        self.c()
            .execute("DELETE FROM sessions WHERE hash = ?1", [hash])
            .map_err(e)?;
        Ok(())
    }

    pub fn revoke_family_of_session_user(&self, user_id: &str) -> Res<()> {
        self.c()
            .execute("DELETE FROM refresh_tokens WHERE user_id = ?1", [user_id])
            .map_err(e)?;
        Ok(())
    }

    pub fn key_created(&self, kid: &str) -> Res<Option<i64>> {
        self.c()
            .query_row(
                "SELECT created FROM signing_keys WHERE kid = ?1",
                [kid],
                |r| r.get(0),
            )
            .optional()
            .map_err(e)
    }

    /// Consistent online copy (works while the server runs). Refuses to overwrite.
    pub fn backup_to(&self, path: &Path) -> Res<()> {
        if path.exists() {
            return Err(format!(
                "{} already exists; refusing to overwrite",
                path.display()
            ));
        }
        let p = path.to_str().ok_or("path is not valid UTF-8")?;
        self.c().execute("VACUUM INTO ?1", [p]).map_err(e)?;
        Ok(())
    }

    /// Checks a backup file before it is allowed to replace live data.
    pub fn verify_file(path: &Path) -> Res<i64> {
        let conn =
            rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(e)?;
        let ok: String = conn
            .query_row("PRAGMA integrity_check", [], |r| r.get(0))
            .map_err(e)?;
        if ok != "ok" {
            return Err(format!("integrity check failed: {ok}"));
        }
        let v: i64 = conn
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM schema_version",
                [],
                |r| r.get(0),
            )
            .map_err(|_| "not a Tebekey data file".to_string())?;
        if v as usize > MIGRATIONS.len() {
            return Err(format!(
                "backup is from a newer version (schema {v}, this build knows {})",
                MIGRATIONS.len()
            ));
        }
        Ok(v)
    }

    pub fn purge_expired(&self, now: i64) -> Res<()> {
        let c = self.c();
        for t in [
            "auth_codes",
            "sessions",
            "access_tokens",
            "refresh_tokens",
            "mfa_pending",
            "webauthn_challenges",
            "totp_pending",
        ] {
            c.execute(&format!("DELETE FROM {t} WHERE expires <= ?1"), [now])
                .map_err(e)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code() -> AuthCode {
        AuthCode {
            client_id: "c".into(),
            user_id: "u".into(),
            redirect_uri: "https://app/cb".into(),
            scope: "openid".into(),
            nonce: None,
            code_challenge: Some("x".into()),
            auth_time: 1,
            expires: 100,
        }
    }

    #[test]
    fn code_is_single_use() {
        let db = Db::open_memory().unwrap();
        db.insert_code("h", &code()).unwrap();
        assert!(db.take_code("h").unwrap().is_some());
        assert!(db.take_code("h").unwrap().is_none());
    }

    #[test]
    fn user_unique_and_session_expiry() {
        let db = Db::open_memory().unwrap();
        db.create_user("1", "alice", "h", None, None, 0).unwrap();
        assert!(db.create_user("2", "alice", "h", None, None, 0).is_err());
        db.insert_session("s", "1", 0, 50).unwrap();
        assert!(db.session("s", 49).unwrap().is_some());
        assert!(db.session("s", 50).unwrap().is_none());
    }

    #[test]
    fn refuses_newer_schema() {
        let dir =
            std::env::temp_dir().join(format!("tebekey-test-{}", crate::util::random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("db");
        drop(Db::open(&p).unwrap());
        Connection::open(&p)
            .unwrap()
            .execute("INSERT INTO schema_version VALUES (999)", [])
            .unwrap();
        assert!(Db::open(&p).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
