//! Queries the admin UI needs: paging, search, edits, deletes, counts and
//! the audit log. Kept apart from the core store so the core stays readable.

use super::*;

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub id: i64,
    pub ts: i64,
    pub event: String,
    pub who: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub id: String,
    pub auth_time: i64,
    pub expires: i64,
    pub ip: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct UserCounts {
    pub users: i64,
    pub disabled: i64,
    pub groups: i64,
    pub clients: i64,
    pub service_providers: i64,
    pub live_sessions: i64,
    pub with_totp: i64,
    pub passkeys: i64,
}

/// Escapes `%`, `_` and the escape character for use in LIKE ... ESCAPE '\'.
fn like_pattern(q: &str) -> String {
    let mut out = String::from("%");
    for c in q.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

impl Db {
    // ---- audit log ----

    pub fn audit_add(&self, ts: i64, event: &str, who: &str, detail: &str) -> Res<()> {
        self.c()
            .execute(
                "INSERT INTO audit_log (ts, event, who, detail) VALUES (?1, ?2, ?3, ?4)",
                params![ts, event, who, detail],
            )
            .map_err(e)?;
        Ok(())
    }

    /// Newest first. `filter` matches the event name (prefix) or the user.
    pub fn audit_page(&self, filter: &str, limit: i64, offset: i64) -> Res<(Vec<AuditEntry>, i64)> {
        let c = self.c();
        let pat = like_pattern(filter);
        let prefix = pat.trim_start_matches('%').to_string();
        let total: i64 = c
            .query_row(
                "SELECT COUNT(*) FROM audit_log WHERE event LIKE ?1 ESCAPE '\\' OR who LIKE ?2 ESCAPE '\\'",
                params![prefix, pat],
                |r| r.get(0),
            )
            .map_err(e)?;
        let mut st = c
            .prepare(
                "SELECT id, ts, event, who, detail FROM audit_log
                 WHERE event LIKE ?1 ESCAPE '\\' OR who LIKE ?2 ESCAPE '\\'
                 ORDER BY id DESC LIMIT ?3 OFFSET ?4",
            )
            .map_err(e)?;
        let rows = st
            .query_map(params![prefix, pat, limit, offset], |r| {
                Ok(AuditEntry {
                    id: r.get(0)?,
                    ts: r.get(1)?,
                    event: r.get(2)?,
                    who: r.get(3)?,
                    detail: r.get(4)?,
                })
            })
            .map_err(e)?;
        Ok((rows.collect::<Result<_, _>>().map_err(e)?, total))
    }

    /// Keeps the newest `keep` rows.
    pub fn audit_trim(&self, keep: i64) -> Res<usize> {
        self.c()
            .execute(
                "DELETE FROM audit_log WHERE id <= (SELECT COALESCE(MAX(id), 0) FROM audit_log) - ?1",
                [keep],
            )
            .map_err(e)
    }

    // ---- users ----

    /// A page of users (by user name) matching `query` in name, e-mail or display name.
    pub fn users_page(&self, query: &str, limit: i64, offset: i64) -> Res<(Vec<User>, i64)> {
        let c = self.c();
        let pat = like_pattern(query);
        let filter = "(username LIKE ?1 ESCAPE '\\' OR COALESCE(email, '') LIKE ?1 ESCAPE '\\' OR COALESCE(name, '') LIKE ?1 ESCAPE '\\')";
        let total: i64 = c
            .query_row(
                &format!("SELECT COUNT(*) FROM users WHERE {filter}"),
                [&pat],
                |r| r.get(0),
            )
            .map_err(e)?;
        let mut st = c
            .prepare(&format!(
                "SELECT id, username, password_hash, email, name, disabled FROM users WHERE {filter} ORDER BY username LIMIT ?2 OFFSET ?3"
            ))
            .map_err(e)?;
        let rows = st
            .query_map(params![pat, limit, offset], Self::user_row)
            .map_err(e)?;
        Ok((rows.collect::<Result<_, _>>().map_err(e)?, total))
    }

    pub fn update_user(
        &self,
        username: &str,
        email: Option<&str>,
        name: Option<&str>,
    ) -> Res<bool> {
        let n = self
            .c()
            .execute(
                "UPDATE users SET email = ?1, name = ?2 WHERE username = ?3",
                params![email, name, username],
            )
            .map_err(e)?;
        Ok(n > 0)
    }

    /// Removes the user with everything that belongs to them.
    pub fn delete_user(&self, username: &str) -> Res<bool> {
        let mut c = self.c();
        let tx = c.transaction().map_err(e)?;
        let id: Option<String> = tx
            .query_row(
                "SELECT id FROM users WHERE username = ?1",
                [username],
                |r| r.get(0),
            )
            .optional()
            .map_err(e)?;
        let Some(id) = id else { return Ok(false) };
        for t in [
            "sessions",
            "access_tokens",
            "refresh_tokens",
            "mfa_pending",
            "auth_codes",
            "memberships",
            "user_totp",
            "passkeys",
        ] {
            tx.execute(&format!("DELETE FROM {t} WHERE user_id = ?1"), [&id])
                .map_err(e)?;
        }
        tx.execute("DELETE FROM webauthn_challenges WHERE user_id = ?1", [&id])
            .map_err(e)?;
        tx.execute("DELETE FROM users WHERE id = ?1", [&id])
            .map_err(e)?;
        tx.commit().map_err(e)?;
        Ok(true)
    }

    /// Ends every session and token of a user without touching the account.
    pub fn revoke_user(&self, username: &str) -> Res<()> {
        let c = self.c();
        Self::revoke_user_inner(&c, username)
    }

    pub fn has_totp(&self, user_id: &str) -> Res<bool> {
        self.c()
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM user_totp WHERE user_id = ?1)",
                [user_id],
                |r| r.get(0),
            )
            .map_err(e)
    }

    pub fn live_sessions_of(&self, user_id: &str, now: i64) -> Res<i64> {
        self.c()
            .query_row(
                "SELECT COUNT(*) FROM sessions WHERE user_id = ?1 AND expires > ?2",
                params![user_id, now],
                |r| r.get(0),
            )
            .map_err(e)
    }

    /// Whether the user belongs to the group.
    pub fn is_member(&self, group: &str, user_id: &str) -> Res<bool> {
        self.c()
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM memberships WHERE group_name = ?1 AND user_id = ?2)",
                params![group, user_id],
                |r| r.get(0),
            )
            .map_err(e)
    }

    // ---- groups ----

    pub fn group_exists(&self, name: &str) -> Res<bool> {
        self.c()
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM groups WHERE name = ?1)",
                [name],
                |r| r.get(0),
            )
            .map_err(e)
    }

    /// User names in the group.
    pub fn members_of(&self, group: &str) -> Res<Vec<String>> {
        let c = self.c();
        let mut st = c
            .prepare("SELECT u.username FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.group_name = ?1 ORDER BY u.username")
            .map_err(e)?;
        let rows = st.query_map([group], |r| r.get(0)).map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }

    pub fn delete_group(&self, name: &str) -> Res<bool> {
        let mut c = self.c();
        let tx = c.transaction().map_err(e)?;
        tx.execute("DELETE FROM memberships WHERE group_name = ?1", [name])
            .map_err(e)?;
        let n = tx
            .execute("DELETE FROM groups WHERE name = ?1", [name])
            .map_err(e)?;
        tx.commit().map_err(e)?;
        Ok(n > 0)
    }

    // ---- clients ----

    pub fn clients_all(&self) -> Res<Vec<Client>> {
        let ids = self.list_clients()?;
        let mut out = Vec::new();
        for id in ids {
            if let Some(c) = self.client(&id)? {
                out.push(c);
            }
        }
        Ok(out)
    }

    pub fn update_client(
        &self,
        client_id: &str,
        name: &str,
        redirect_uris: &[String],
        post_logout_uris: &[String],
    ) -> Res<bool> {
        let n = self
            .c()
            .execute(
                "UPDATE clients SET name = ?1, redirect_uris = ?2, post_logout_uris = ?3 WHERE client_id = ?4",
                params![
                    name,
                    serde_json::to_string(redirect_uris).map_err(|x| x.to_string())?,
                    serde_json::to_string(post_logout_uris).map_err(|x| x.to_string())?,
                    client_id
                ],
            )
            .map_err(e)?;
        Ok(n > 0)
    }

    /// Replaces the secret hash and ends the client's refresh tokens (they
    /// were issued to whoever held the old secret).
    pub fn set_client_secret(&self, client_id: &str, secret_hash: &str) -> Res<bool> {
        let mut c = self.c();
        let tx = c.transaction().map_err(e)?;
        let n = tx
            .execute(
                "UPDATE clients SET secret_hash = ?1 WHERE client_id = ?2 AND secret_hash IS NOT NULL",
                params![secret_hash, client_id],
            )
            .map_err(e)?;
        if n > 0 {
            tx.execute(
                "DELETE FROM refresh_tokens WHERE client_id = ?1",
                [client_id],
            )
            .map_err(e)?;
        }
        tx.commit().map_err(e)?;
        Ok(n > 0)
    }

    pub fn delete_client(&self, client_id: &str) -> Res<bool> {
        let mut c = self.c();
        let tx = c.transaction().map_err(e)?;
        for t in ["auth_codes", "access_tokens", "refresh_tokens"] {
            tx.execute(
                &format!("DELETE FROM {t} WHERE client_id = ?1"),
                [client_id],
            )
            .map_err(e)?;
        }
        tx.execute(
            "DELETE FROM attr_release WHERE kind = 'oidc' AND id = ?1",
            [client_id],
        )
        .map_err(e)?;
        let n = tx
            .execute("DELETE FROM clients WHERE client_id = ?1", [client_id])
            .map_err(e)?;
        tx.commit().map_err(e)?;
        Ok(n > 0)
    }

    // ---- SAML service providers ----

    pub fn sps_all(&self) -> Res<Vec<ServiceProvider>> {
        let ids = self.list_sps()?;
        let mut out = Vec::new();
        for id in ids {
            if let Some(s) = self.sp(&id)? {
                out.push(s);
            }
        }
        Ok(out)
    }

    pub fn update_sp(&self, sp: &ServiceProvider) -> Res<bool> {
        let n = self
            .c()
            .execute(
                "UPDATE service_providers SET name = ?1, acs_urls = ?2, name_id = ?3, sign = ?4 WHERE entity_id = ?5",
                params![
                    sp.name,
                    serde_json::to_string(&sp.acs_urls).map_err(|x| x.to_string())?,
                    sp.name_id,
                    sp.sign,
                    sp.entity_id
                ],
            )
            .map_err(e)?;
        Ok(n > 0)
    }

    pub fn delete_sp(&self, entity_id: &str) -> Res<bool> {
        let _ = self
            .c()
            .execute("DELETE FROM sp_slo WHERE entity_id = ?1", [entity_id]);
        let _ = self.c().execute(
            "DELETE FROM attr_release WHERE kind = 'saml' AND id = ?1",
            [entity_id],
        );
        let n = self
            .c()
            .execute(
                "DELETE FROM service_providers WHERE entity_id = ?1",
                [entity_id],
            )
            .map_err(e)?;
        Ok(n > 0)
    }

    // ---- overview ----

    pub fn counts(&self, now: i64) -> Res<UserCounts> {
        let c = self.c();
        let one = |sql: &str, p: &[&dyn rusqlite::ToSql]| -> Res<i64> {
            c.query_row(sql, p, |r| r.get(0)).map_err(e)
        };
        Ok(UserCounts {
            users: one("SELECT COUNT(*) FROM users", &[])?,
            disabled: one("SELECT COUNT(*) FROM users WHERE disabled != 0", &[])?,
            groups: one("SELECT COUNT(*) FROM groups", &[])?,
            clients: one("SELECT COUNT(*) FROM clients", &[])?,
            service_providers: one("SELECT COUNT(*) FROM service_providers", &[])?,
            live_sessions: one("SELECT COUNT(*) FROM sessions WHERE expires > ?1", &[&now])?,
            with_totp: one("SELECT COUNT(*) FROM user_totp", &[])?,
            passkeys: one("SELECT COUNT(*) FROM passkeys", &[])?,
        })
    }

    // ---- token revocation and introspection (RFC 7009, RFC 7662) ----

    /// An access token with its expiry, if it exists and has not expired.
    pub fn access_token_expiry(&self, hash: &str, now: i64) -> Res<Option<(AccessToken, i64)>> {
        self.c()
            .query_row(
                "SELECT client_id, user_id, scope, expires FROM access_tokens WHERE hash = ?1 AND expires > ?2",
                params![hash, now],
                |r| {
                    Ok((
                        AccessToken {
                            client_id: r.get(0)?,
                            user_id: r.get(1)?,
                            scope: r.get(2)?,
                        },
                        r.get(3)?,
                    ))
                },
            )
            .optional()
            .map_err(e)
    }

    /// Deletes the access token if it was issued to `client_id`.
    pub fn revoke_access_token(&self, hash: &str, client_id: &str) -> Res<bool> {
        let n = self
            .c()
            .execute(
                "DELETE FROM access_tokens WHERE hash = ?1 AND client_id = ?2",
                params![hash, client_id],
            )
            .map_err(e)?;
        Ok(n > 0)
    }

    /// A refresh token that is still usable: not yet rotated, not expired.
    pub fn live_refresh(&self, hash: &str, now: i64) -> Res<Option<(RefreshToken, i64)>> {
        self.c()
            .query_row(
                "SELECT family, client_id, user_id, scope, auth_time, expires FROM refresh_tokens WHERE hash = ?1 AND used = 0 AND expires > ?2",
                params![hash, now],
                |r| {
                    Ok((
                        RefreshToken {
                            family: r.get(0)?,
                            client_id: r.get(1)?,
                            user_id: r.get(2)?,
                            scope: r.get(3)?,
                            auth_time: r.get(4)?,
                        },
                        r.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(e)
    }

    /// Revokes the whole family of a refresh token issued to `client_id`
    /// (used or not: presenting an old one must still end the session).
    pub fn revoke_refresh_token(&self, hash: &str, client_id: &str) -> Res<bool> {
        let c = self.c();
        let fam: Option<String> = c
            .query_row(
                "SELECT family FROM refresh_tokens WHERE hash = ?1 AND client_id = ?2",
                params![hash, client_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(e)?;
        let Some(fam) = fam else { return Ok(false) };
        c.execute("DELETE FROM refresh_tokens WHERE family = ?1", [fam])
            .map_err(e)?;
        Ok(true)
    }

    // ---- authenticator-app enrolment by the user ----

    pub fn set_totp_pending(&self, user_id: &str, secret: &[u8], expires: i64) -> Res<()> {
        self.c()
            .execute(
                "INSERT OR REPLACE INTO totp_pending (user_id, secret, expires) VALUES (?1, ?2, ?3)",
                params![user_id, self.seal(&format!("totp_pending:secret:{user_id}"), secret), expires],
            )
            .map_err(e)?;
        Ok(())
    }

    pub fn totp_pending(&self, user_id: &str, now: i64) -> Res<Option<Vec<u8>>> {
        let row: Option<Vec<u8>> = self
            .c()
            .query_row(
                "SELECT secret FROM totp_pending WHERE user_id = ?1 AND expires > ?2",
                params![user_id, now],
                |r| r.get(0),
            )
            .optional()
            .map_err(e)?;
        row.map(|s| self.open_secret(&format!("totp_pending:secret:{user_id}"), &s))
            .transpose()
    }

    pub fn clear_totp_pending(&self, user_id: &str) -> Res<()> {
        self.c()
            .execute("DELETE FROM totp_pending WHERE user_id = ?1", [user_id])
            .map_err(e)?;
        Ok(())
    }

    // ---- sessions and connected applications of a user ----

    /// Live web sessions, newest first. `id` is the stored hash of the
    /// session token: it identifies the session without allowing its use.
    pub fn sessions_of(&self, user_id: &str, now: i64) -> Res<Vec<SessionInfo>> {
        let c = self.c();
        let mut st = c
            .prepare("SELECT hash, auth_time, expires, ip FROM sessions WHERE user_id = ?1 AND expires > ?2 ORDER BY auth_time DESC, hash")
            .map_err(e)?;
        let rows = st
            .query_map(params![user_id, now], |r| {
                Ok(SessionInfo {
                    id: r.get(0)?,
                    auth_time: r.get(1)?,
                    expires: r.get(2)?,
                    ip: r.get(3)?,
                })
            })
            .map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }

    /// Ends one session of the user; false if it was not theirs or is gone.
    pub fn delete_session_of(&self, user_id: &str, id: &str) -> Res<bool> {
        let n = self
            .c()
            .execute(
                "DELETE FROM sessions WHERE hash = ?1 AND user_id = ?2",
                params![id, user_id],
            )
            .map_err(e)?;
        Ok(n > 0)
    }

    /// Applications holding refresh tokens for the user: (family, client id, expires).
    pub fn connected_apps(&self, user_id: &str, now: i64) -> Res<Vec<(String, String, i64)>> {
        let c = self.c();
        let mut st = c
            .prepare("SELECT family, client_id, MAX(expires) FROM refresh_tokens WHERE user_id = ?1 AND used = 0 AND expires > ?2 GROUP BY family, client_id ORDER BY client_id")
            .map_err(e)?;
        let rows = st
            .query_map(params![user_id, now], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .map_err(e)?;
        rows.collect::<Result<_, _>>().map_err(e)
    }

    /// Ends one refresh-token family of the user (all its tokens).
    pub fn revoke_family_of(&self, user_id: &str, family: &str) -> Res<bool> {
        let n = self
            .c()
            .execute(
                "DELETE FROM refresh_tokens WHERE family = ?1 AND user_id = ?2",
                params![family, user_id],
            )
            .map_err(e)?;
        Ok(n > 0)
    }
}
