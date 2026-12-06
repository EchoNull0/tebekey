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
];

pub struct Db {
    conn: Mutex<Connection>,
}

#[derive(Debug, Clone)]
pub struct User {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    pub email: Option<String>,
    pub name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Client {
    pub client_id: String,
    pub secret_hash: Option<String>,
    pub name: String,
    pub redirect_uris: Vec<String>,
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
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;").map_err(e)?;
        conn.execute_batch("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)").map_err(e)?;
        let current: i64 = conn
            .query_row("SELECT COALESCE(MAX(version), 0) FROM schema_version", [], |r| r.get(0))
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
            tx.execute("INSERT INTO schema_version (version) VALUES (?1)", [i as i64 + 1]).map_err(e)?;
            tx.commit().map_err(e)?;
        }
        Ok(Db { conn: Mutex::new(conn) })
    }

    fn c(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|p| p.into_inner())
    }

    // signing keys: newest active key signs, all keys are published.
    pub fn insert_key(&self, kid: &str, der: &[u8], now: i64) -> Res<()> {
        self.c()
            .execute("INSERT INTO signing_keys (kid, der, created, active) VALUES (?1, ?2, ?3, 1)", params![kid, der, now])
            .map_err(e)?;
        Ok(())
    }

    pub fn keys(&self) -> Res<Vec<(String, Vec<u8>, bool)>> {
        let c = self.c();
        let mut st = c.prepare("SELECT kid, der, active FROM signing_keys ORDER BY created DESC, rowid DESC").map_err(e)?;
        let rows = st.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? != 0))).map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }

    pub fn create_user(&self, id: &str, username: &str, password_hash: &str, email: Option<&str>, name: Option<&str>, now: i64) -> Res<()> {
        self.c()
            .execute(
                "INSERT INTO users (id, username, password_hash, email, name, created) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![id, username, password_hash, email, name, now],
            )
            .map_err(|er| format!("cannot create user: {er}"))?;
        Ok(())
    }

    fn user_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<User> {
        Ok(User { id: r.get(0)?, username: r.get(1)?, password_hash: r.get(2)?, email: r.get(3)?, name: r.get(4)? })
    }

    pub fn user_by_name(&self, username: &str) -> Res<Option<User>> {
        self.c()
            .query_row("SELECT id, username, password_hash, email, name FROM users WHERE username = ?1", [username], Self::user_row)
            .optional()
            .map_err(e)
    }

    pub fn user_by_id(&self, id: &str) -> Res<Option<User>> {
        self.c()
            .query_row("SELECT id, username, password_hash, email, name FROM users WHERE id = ?1", [id], Self::user_row)
            .optional()
            .map_err(e)
    }

    pub fn create_client(&self, c: &Client, now: i64) -> Res<()> {
        let uris = serde_json::to_string(&c.redirect_uris).map_err(|x| x.to_string())?;
        self.c()
            .execute(
                "INSERT INTO clients (client_id, secret_hash, name, redirect_uris, created) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![c.client_id, c.secret_hash, c.name, uris, now],
            )
            .map_err(|er| format!("cannot create client: {er}"))?;
        Ok(())
    }

    pub fn client(&self, client_id: &str) -> Res<Option<Client>> {
        let row = self
            .c()
            .query_row(
                "SELECT client_id, secret_hash, name, redirect_uris FROM clients WHERE client_id = ?1",
                [client_id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?)),
            )
            .optional()
            .map_err(e)?;
        match row {
            None => Ok(None),
            Some((client_id, secret_hash, name, uris)) => Ok(Some(Client {
                client_id,
                secret_hash,
                name,
                redirect_uris: serde_json::from_str(&uris).map_err(|x| x.to_string())?,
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

    pub fn insert_session(&self, hash: &str, user_id: &str, auth_time: i64, expires: i64) -> Res<()> {
        self.c()
            .execute("INSERT INTO sessions (hash, user_id, auth_time, expires) VALUES (?1, ?2, ?3, ?4)", params![hash, user_id, auth_time, expires])
            .map_err(e)?;
        Ok(())
    }

    pub fn session(&self, hash: &str, now: i64) -> Res<Option<Session>> {
        self.c()
            .query_row(
                "SELECT user_id, auth_time FROM sessions WHERE hash = ?1 AND expires > ?2",
                params![hash, now],
                |r| Ok(Session { user_id: r.get(0)?, auth_time: r.get(1)? }),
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

    pub fn purge_expired(&self, now: i64) -> Res<()> {
        let c = self.c();
        for t in ["auth_codes", "sessions", "access_tokens"] {
            c.execute(&format!("DELETE FROM {t} WHERE expires <= ?1"), [now]).map_err(e)?;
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
        let dir = std::env::temp_dir().join(format!("wicket-test-{}", crate::util::random_token()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("db");
        drop(Db::open(&p).unwrap());
        Connection::open(&p).unwrap().execute("INSERT INTO schema_version VALUES (999)", []).unwrap();
        assert!(Db::open(&p).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
