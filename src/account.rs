//! Self-service on /account: change the password, enrol or remove an
//! authenticator app, sign out everywhere. Passkeys are in `webauthn.rs`.
//!
//! Every action is a POST with the CSRF token of the page, needs the signed-in
//! session, and asks for the current password again, so a stolen session
//! alone cannot take the account over. Wrong passwords and codes count
//! against the same lockout as sign-in.

use crate::oidc::{Provider, Request, Response, cookie_value, error_page, page};
use crate::store::User;
use crate::util::*;

/// The shortest password the account page accepts.
pub const MIN_PASSWORD: usize = 10;

type Form = Vec<(String, String)>;

fn get<'a>(f: &'a Form, k: &str) -> &'a str {
    f.iter()
        .find(|(n, _)| n == k)
        .map_or("", |(_, v)| v.as_str())
}

fn back(msg: &str, ok: bool) -> Response {
    Response::redirect(
        303,
        &format!(
            "/account?{}={}",
            if ok { "msg" } else { "err" },
            percent_encode(msg)
        ),
    )
}

impl Provider {
    /// Session user and form of a POST, with the CSRF token checked.
    fn account_form(&self, req: &Request) -> Result<(User, Form), Response> {
        let expired =
            || error_page("The page expired or you are signed out. Go back and try again.");
        let form = parse_form(&req.body).ok_or_else(|| error_page("The form is malformed."))?;
        let cookie = cookie_value(req.cookie.as_deref(), "wk_csrf").unwrap_or_default();
        if cookie.is_empty() || !ct_eq(cookie.as_bytes(), get(&form, "csrf").as_bytes()) {
            return Err(expired());
        }
        let session = self.current_session(req, self.now()).ok_or_else(expired)?;
        let user = self
            .db
            .user_by_id(&session.user_id)
            .ok()
            .flatten()
            .filter(|u| !u.disabled)
            .ok_or_else(expired)?;
        Ok((user, form))
    }

    /// Re-asks for the password; wrong ones count toward the lockout.
    pub(crate) fn reauthenticate(&self, user: &User, password: &str) -> bool {
        let now = self.now();
        if self.locked_out(&user.username, now) {
            self.audit("login.locked", &user.username, "account page");
            return false;
        }
        if crate::auth::verify_password(password, Some(&user.password_hash)) {
            true
        } else {
            self.audit("login.failed", &user.username, "account page");
            self.record_failure(&user.username, now);
            false
        }
    }

    pub(crate) fn account_password(&self, req: &Request) -> Response {
        let (user, f) = match self.account_form(req) {
            Ok(x) => x,
            Err(r) => return r,
        };
        if !self.reauthenticate(&user, get(&f, "current")) {
            return back("The current password is wrong.", false);
        }
        let new = get(&f, "new");
        if new != get(&f, "confirm") {
            return back("The new password and its confirmation differ.", false);
        }
        if new.chars().count() < MIN_PASSWORD {
            return back(
                &format!("The new password must be at least {MIN_PASSWORD} characters."),
                false,
            );
        }
        let Ok(hash) = crate::auth::hash_password(new) else {
            return back("Could not store the new password.", false);
        };
        // setting a password ends every session, this one included; start a new one
        match self.db.set_password(&user.username, &hash) {
            Ok(true) => {}
            _ => return back("Could not change the password.", false),
        }
        self.audit("account.password_changed", &user.username, "");
        let (now, token) = (self.now(), random_token());
        if self
            .db
            .insert_session_from(
                &token_hash(&token),
                &user.id,
                now,
                now + self.lifetimes.session,
                req.client_ip.as_deref(),
            )
            .is_err()
        {
            return Response::redirect(303, "/account");
        }
        back(
            "Password changed. Your other sessions and tokens ended.",
            true,
        )
        .with_header(
            "set-cookie",
            self.cookie("wk_session", &token, self.lifetimes.session),
        )
    }

    pub(crate) fn account_totp_start(&self, req: &Request) -> Response {
        let (user, f) = match self.account_form(req) {
            Ok(x) => x,
            Err(r) => return r,
        };
        if self.db.has_totp(&user.id).unwrap_or(false) {
            return back(
                "An authenticator app is already set up. Remove it first to replace it.",
                false,
            );
        }
        if !self.reauthenticate(&user, get(&f, "current")) {
            return back("The password is wrong.", false);
        }
        let mut secret = random_bytes::<20>();
        while secret.starts_with(crate::vault::MARKER) {
            secret = random_bytes::<20>(); // never look like an encrypted value
        }
        if self
            .db
            .set_totp_pending(&user.id, &secret, self.now() + 600)
            .is_err()
        {
            return back("Could not start the setup.", false);
        }
        self.totp_setup_page(
            &user,
            &secret,
            cookie_value(req.cookie.as_deref(), "wk_csrf").unwrap_or_default(),
            None,
        )
    }

    fn totp_setup_page(
        &self,
        user: &User,
        secret: &[u8],
        csrf: String,
        error: Option<&str>,
    ) -> Response {
        let err = error.map_or(String::new(), |m| {
            format!("<p class=\"err\">{}</p>", html_escape(m))
        });
        Response::html(
            200,
            page(
                "Authenticator app",
                &format!(
                    "<h1>Set up an authenticator app</h1>{err}\
                     <p>Add this account to your authenticator app, then enter the 6-digit code it shows. The setup is valid for 10 minutes.</p>\
                     <p>Secret: <code>{}</code></p><p>URI: <code style=\"word-break:break-all\">{}</code></p>\
                     <form method=\"post\" action=\"/account/totp/confirm\"><input type=\"hidden\" name=\"csrf\" value=\"{}\">\
                     <input name=\"code\" placeholder=\"123456\" inputmode=\"numeric\" autocomplete=\"one-time-code\" autofocus required>\
                     <button type=\"submit\">Turn on</button></form><p><a href=\"/account\">Cancel</a></p>",
                    crate::totp::base32(secret),
                    html_escape(&crate::totp::otpauth_uri("Tebekey", &user.username, secret)),
                    html_escape(&csrf),
                ),
            ),
        )
    }

    pub(crate) fn account_totp_confirm(&self, req: &Request) -> Response {
        let (user, f) = match self.account_form(req) {
            Ok(x) => x,
            Err(r) => return r,
        };
        let now = self.now();
        let csrf = cookie_value(req.cookie.as_deref(), "wk_csrf").unwrap_or_default();
        let Ok(Some(secret)) = self.db.totp_pending(&user.id, now) else {
            return back("The setup expired. Start again.", false);
        };
        if self.locked_out(&user.username, now) {
            return back(
                "Too many failed attempts. Try again in a few minutes.",
                false,
            );
        }
        let Some(step) = crate::totp::check(&secret, get(&f, "code"), now) else {
            self.audit("login.failed", &user.username, "totp setup");
            self.record_failure(&user.username, now);
            return self.totp_setup_page(
                &user,
                &secret,
                csrf,
                Some("That code is not right. Check the time on your device and try again."),
            );
        };
        if !matches!(self.db.set_totp(&user.username, &secret, now), Ok(true)) {
            return back("Could not turn on the authenticator app.", false);
        }
        // the code that proved the setup must not be accepted again at sign-in
        let _ = self.db.use_totp_step(&user.id, step);
        let _ = self.db.clear_totp_pending(&user.id);
        self.audit("account.totp_enabled", &user.username, "");
        back("Authenticator app turned on.", true)
    }

    pub(crate) fn account_totp_disable(&self, req: &Request) -> Response {
        let (user, f) = match self.account_form(req) {
            Ok(x) => x,
            Err(r) => return r,
        };
        if !self.db.has_totp(&user.id).unwrap_or(false) {
            return back("There is no authenticator app to remove.", false);
        }
        if !self.reauthenticate(&user, get(&f, "current")) {
            return back("The password is wrong.", false);
        }
        // turning off a second factor needs that factor
        if !self.verify_second_factor(&user, get(&f, "code")) {
            return back("The code is wrong.", false);
        }
        match self.db.remove_totp(&user.username) {
            Ok(true) => {
                self.audit("account.totp_disabled", &user.username, "");
                back("Authenticator app removed.", true)
            }
            _ => back("Could not remove the authenticator app.", false),
        }
    }

    pub(crate) fn account_signout_everywhere(&self, req: &Request) -> Response {
        let (user, _) = match self.account_form(req) {
            Ok(x) => x,
            Err(r) => return r,
        };
        let _ = self.db.revoke_user(&user.username);
        self.audit("account.signout_everywhere", &user.username, "");
        Response::html(
            200,
            page("Signed out", "<h1>Signed out everywhere</h1><p>Every session and token of this account has ended.</p>"),
        )
        .with_header("set-cookie", self.cookie("wk_session", "", 0))
    }

    pub(crate) fn account_session_revoke(&self, req: &Request) -> Response {
        let (user, f) = match self.account_form(req) {
            Ok(x) => x,
            Err(r) => return r,
        };
        let id = get(&f, "sid");
        if !self.db.delete_session_of(&user.id, id).unwrap_or(false) {
            return back("That session is already gone.", false);
        }
        self.audit("account.session_ended", &user.username, "");
        let own =
            cookie_value(req.cookie.as_deref(), "wk_session").is_some_and(|t| token_hash(&t) == id);
        if own {
            return Response::redirect(303, "/account")
                .with_header("set-cookie", self.cookie("wk_session", "", 0));
        }
        back("Session ended.", true)
    }

    pub(crate) fn account_app_revoke(&self, req: &Request) -> Response {
        let (user, f) = match self.account_form(req) {
            Ok(x) => x,
            Err(r) => return r,
        };
        if !self
            .db
            .revoke_family_of(&user.id, get(&f, "family"))
            .unwrap_or(false)
        {
            return back("That application was already disconnected.", false);
        }
        self.audit("account.app_disconnected", &user.username, "");
        back("Application disconnected: its refresh tokens ended.", true)
    }

    /// The "Sessions" and "Connected applications" lists for the account page.
    pub(crate) fn account_sessions_html(&self, user: &User, req: &Request, csrf: &str) -> String {
        let now = self.now();
        let own = cookie_value(req.cookie.as_deref(), "wk_session").map(|t| token_hash(&t));
        let post = |action: &str, name: &str, value: &str, button: &str| {
            format!(
                "<form method=\"post\" action=\"{action}\" style=\"display:inline\"><input type=\"hidden\" name=\"csrf\" value=\"{}\"><input type=\"hidden\" name=\"{name}\" value=\"{}\"><button type=\"submit\">{button}</button></form>",
                html_escape(csrf),
                html_escape(value)
            )
        };
        let sessions: String = self
            .db
            .sessions_of(&user.id, now)
            .unwrap_or_default()
            .iter()
            .map(|s| {
                format!(
                    "<li>Signed in {} from {}{} {}</li>",
                    iso8601(s.auth_time),
                    html_escape(s.ip.as_deref().unwrap_or("an unknown address")),
                    if Some(&s.id) == own.as_ref() {
                        " (this session)"
                    } else {
                        ""
                    },
                    post("/account/session/revoke", "sid", &s.id, "End"),
                )
            })
            .collect();
        let apps: String = self
            .db
            .connected_apps(&user.id, now)
            .unwrap_or_default()
            .iter()
            .map(|(family, client, expires)| {
                let name = self
                    .db
                    .client(client)
                    .ok()
                    .flatten()
                    .map_or(client.clone(), |c| c.name);
                format!(
                    "<li>{} (access renews until {}) {}</li>",
                    html_escape(&name),
                    iso8601(*expires),
                    post("/account/app/revoke", "family", family, "Disconnect"),
                )
            })
            .collect();
        format!(
            "<h2>Sessions</h2><ul>{}</ul><h2>Connected applications</h2><ul>{}</ul>",
            if sessions.is_empty() {
                "<li>None.</li>".to_string()
            } else {
                sessions
            },
            if apps.is_empty() {
                "<li>None.</li>".to_string()
            } else {
                apps
            },
        )
    }
}
