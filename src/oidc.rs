//! OpenID Connect provider: discovery, JWKS, authorization code flow with
//! PKCE, token and userinfo endpoints. Pure request -> response; no I/O
//! besides the database, so it can be tested without a socket.

use crate::auth;
use crate::jwt::SigningKeyPair;
use crate::store::{AccessToken, AuthCode, Client, Db, RefreshLookup, RefreshToken};
use crate::util::*;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Mutex, RwLock};

pub const CODE_TTL: i64 = 60;
pub const ACCESS_TTL: i64 = 3600;
pub const SESSION_TTL: i64 = 8 * 3600;
pub const REFRESH_TTL: i64 = 30 * 24 * 3600;
/// Token and session lifetimes in seconds. The constants above are the
/// defaults; `serve` can override them (`--access-ttl` and friends).
#[derive(Debug, Clone, Copy)]
pub struct Lifetimes {
    pub access: i64,
    pub session: i64,
    pub refresh: i64,
    pub refresh_max_age: i64,
}

impl Default for Lifetimes {
    fn default() -> Self {
        Lifetimes {
            access: ACCESS_TTL,
            session: SESSION_TTL,
            refresh: REFRESH_TTL,
            refresh_max_age: REFRESH_MAX_AGE,
        }
    }
}

impl Lifetimes {
    /// Rejects values that would be useless or unsafe rather than clamping.
    pub fn validate(&self) -> Result<(), String> {
        const MIN: i64 = 60;
        const DAY: i64 = 86_400;
        let range = |name: &str, v: i64, max: i64| {
            if (MIN..=max).contains(&v) {
                Ok(())
            } else {
                Err(format!(
                    "{name} must be between 1 minute and {} days",
                    max / DAY
                ))
            }
        };
        range("--access-ttl", self.access, DAY)?;
        range("--session-ttl", self.session, 90 * DAY)?;
        range("--refresh-ttl", self.refresh, 365 * DAY)?;
        range("--refresh-max-age", self.refresh_max_age, 3650 * DAY)?;
        if self.refresh > self.refresh_max_age {
            return Err("--refresh-ttl cannot exceed --refresh-max-age".into());
        }
        Ok(())
    }
}

/// A refresh chain never outlives the original login by more than this,
/// however often it is rotated.
pub const REFRESH_MAX_AGE: i64 = 90 * 24 * 3600;
/// A new signing key is published in the JWKS this long before it signs.
pub const KEY_PUBLISH_DELAY: i64 = 600;
pub const MFA_TTL: i64 = 300;
const LOGIN_WINDOW: i64 = 300;
const LOGIN_MAX_FAILURES: u32 = 10;
/// Failed passwords from one address in one window. Higher than the
/// per-account limit so a shared address (an office) is not locked by a
/// few typos, low enough to stop password spraying across accounts.
pub const IP_MAX_FAILURES: u32 = 50;

pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    pub cookie: Option<String>,
    pub authorization: Option<String>,
    pub content_type: Option<String>,
    pub body: String,
    /// The client's address as a rate-limit key (IPv6 reduced to its /64),
    /// when the transport knows it.
    pub client_ip: Option<String>,
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    pub(crate) fn new(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Response {
        Response {
            status,
            headers: vec![
                ("content-type".into(), content_type.into()),
                ("cache-control".into(), "no-store".into()),
            ],
            body: body.into(),
        }
    }

    pub(crate) fn json(status: u16, v: &Value) -> Response {
        let mut r = Response::new(status, "application/json", v.to_string());
        r.headers.push(("pragma".into(), "no-cache".into()));
        r
    }

    pub(crate) fn html(status: u16, body: String) -> Response {
        let mut r = Response::new(status, "text/html; charset=utf-8", body);
        r.headers.push(("x-frame-options".into(), "DENY".into()));
        r.headers.push((
            "content-security-policy".into(),
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'".into(),
        ));
        r.headers
            .push(("x-content-type-options".into(), "nosniff".into()));
        r
    }

    pub(crate) fn redirect(status: u16, location: &str) -> Response {
        let mut r = Response::new(status, "text/plain", "");
        r.headers.push(("location".into(), location.into()));
        r
    }

    /// Adds a header; for single-valued headers other than set-cookie the
    /// new value replaces any existing one.
    pub(crate) fn with_status(mut self, status: u16) -> Response {
        self.status = status;
        self
    }

    pub(crate) fn with_header(mut self, k: &str, v: String) -> Response {
        if k != "set-cookie" {
            self.headers.retain(|(n, _)| n != k);
        }
        self.headers.push((k.into(), v));
        self
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
}

#[derive(Debug)]
pub enum AuthFailure {
    Invalid,
    Locked,
    /// The password was right but the account has a second factor: the
    /// caller must collect and check a code (see `verify_second_factor`).
    /// Callers that do not know about this simply fail the login.
    NeedsCode(Box<crate::store::User>),
}

pub(crate) enum LoginStep {
    Done(crate::store::User),
    Retry(String),
    NeedCode { token: String, msg: Option<String> },
}

pub struct Provider {
    pub db: Db,
    pub issuer: String,
    keys: RwLock<Vec<(i64, SigningKeyPair)>>, // newest first
    offset: AtomicI64,
    failures: Mutex<HashMap<String, (i64, u32)>>,
    /// Peers whose `X-Forwarded-For` is believed (reverse proxies).
    pub trusted_proxies: Vec<std::net::IpAddr>,
    pub lifetimes: Lifetimes,
    /// Members of this group may use /admin. None switches the UI off.
    pub admin_group: Option<String>,
    /// Bearer token that unlocks /metrics; None keeps /metrics off.
    pub metrics_token: Option<String>,
    started: i64,
    events: Mutex<std::collections::BTreeMap<String, u64>>,
}

impl Provider {
    pub fn new(db: Db, issuer: &str) -> Result<Provider, String> {
        let issuer = issuer.trim_end_matches('/').to_string();
        if !(issuer.starts_with("https://") || issuer.starts_with("http://")) {
            return Err("issuer must be an http(s) URL".into());
        }
        if db.keys()?.is_empty() {
            Self::rotate_key(&db)?;
        }
        let p = Provider {
            db,
            issuer,
            keys: RwLock::new(vec![]),
            offset: AtomicI64::new(0),
            failures: Mutex::new(HashMap::new()),
            trusted_proxies: Vec::new(),
            lifetimes: Lifetimes::default(),
            admin_group: Some("admins".into()),
            metrics_token: None,
            started: now(),
            events: Mutex::new(std::collections::BTreeMap::new()),
        };
        p.reload_keys()?;
        Ok(p)
    }

    /// Adds a new signing key. It is published at once and starts signing
    /// after KEY_PUBLISH_DELAY; old keys stay in the JWKS.
    pub fn rotate_key(db: &Db) -> Result<String, String> {
        let k = SigningKeyPair::generate(random_token()[..16].to_string());
        db.insert_key(&k.kid, &k.to_der(), now())?;
        Ok(k.kid)
    }

    pub fn reload_keys(&self) -> Result<(), String> {
        let keys = self
            .db
            .keys()?
            .into_iter()
            .map(|(kid, der, created)| SigningKeyPair::from_der(kid, &der).map(|k| (created, k)))
            .collect::<Result<Vec<_>, _>>()?;
        *self.keys.write().unwrap_or_else(|p| p.into_inner()) = keys;
        Ok(())
    }

    fn sign(&self, claims: &Value) -> String {
        let keys = self.keys.read().unwrap_or_else(|p| p.into_inner());
        let now = self.now();
        let k = keys
            .iter()
            .find(|(created, _)| created + KEY_PUBLISH_DELAY <= now)
            .or(keys.last())
            .expect("at least one key");
        k.1.sign(claims)
    }

    /// One line per security-relevant event on stderr (journald/launchd keep
    /// it). Values are scrubbed so a hostile user name cannot forge log lines.
    /// No passwords, codes or tokens are ever logged.
    pub fn audit(&self, event: &str, who: &str, detail: &str) {
        let clean = |s: &str| {
            s.chars()
                .map(|c| if c.is_control() || c == ' ' { '_' } else { c })
                .take(80)
                .collect::<String>()
        };
        let (who, detail) = (clean(who), clean(detail));
        eprintln!(
            "{} audit {} user={} {}",
            iso8601(self.now()),
            event,
            who,
            detail
        );
        // the admin UI reads the same events from the database; a failed
        // write must never break a login
        let _ = self.db.audit_add(self.now(), event, &who, &detail);
        *self
            .events
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(event.to_string())
            .or_default() += 1;
    }

    pub fn now(&self) -> i64 {
        now() + self.offset.load(Ordering::Relaxed)
    }

    /// Tests only: move this provider's clock forward.
    pub fn advance_clock(&self, secs: i64) {
        self.offset.fetch_add(secs, Ordering::Relaxed);
    }

    fn secure(&self) -> bool {
        self.issuer.starts_with("https://")
    }

    pub fn handle(&self, req: &Request) -> Response {
        match (req.method.as_str(), req.path.as_str()) {
            ("GET", "/.well-known/openid-configuration") => self.discovery(),
            ("GET", "/jwks.json") => self.jwks(),
            ("GET" | "POST", "/authorize") => self.authorize(req),
            ("POST", "/token") => self.token(req),
            ("POST", "/revoke") => self.revoke(req),
            ("POST", "/introspect") => self.introspect(req),
            ("GET" | "POST", "/logout") => self.logout(req),
            ("GET" | "POST", "/account") => self.account(req),
            (_, p) if p == "/admin" || p.starts_with("/admin/") => self.admin(req),
            ("POST", "/account/password") => self.account_password(req),
            ("POST", "/account/totp/start") => self.account_totp_start(req),
            ("POST", "/account/totp/confirm") => self.account_totp_confirm(req),
            ("POST", "/account/totp/disable") => self.account_totp_disable(req),
            ("POST", "/account/session/revoke") => self.account_session_revoke(req),
            ("POST", "/account/app/revoke") => self.account_app_revoke(req),
            ("POST", "/account/signout-everywhere") => self.account_signout_everywhere(req),
            ("POST", "/account/passkey/begin") => self.passkey_register_begin(req),
            ("POST", "/account/passkey/finish") => self.passkey_register_finish(req),
            ("POST", "/account/passkey/delete") => self.passkey_delete(req),
            ("POST", "/webauthn/login/begin") => self.webauthn_login_begin(),
            ("GET", "/static/webauthn.js") => self.static_js(),
            #[cfg(feature = "saml")]
            ("GET", "/saml/metadata") => self.saml_metadata(),
            #[cfg(feature = "saml")]
            ("GET" | "POST", "/saml/sso") => self.saml_sso(req),
            #[cfg(feature = "saml")]
            ("GET", "/saml/slo") => self.saml_slo(req),
            ("GET" | "POST", "/userinfo") => self.userinfo(req),
            ("GET", "/healthz") => self.healthz(),
            ("GET", "/metrics") => self.metrics(req),
            _ => Response::new(404, "text/plain", "not found"),
        }
    }

    /// For load balancers and orchestrators: 200 when the database answers.
    fn healthz(&self) -> Response {
        match self.db.counts(self.now()) {
            Ok(_) => Response::new(200, "text/plain", "ok"),
            Err(_) => Response::new(503, "text/plain", "database unavailable"),
        }
    }

    /// Prometheus text format, behind a bearer token (`--metrics-token-file`).
    /// Counters restart with the process; they count audit events.
    fn metrics(&self, req: &Request) -> Response {
        let Some(want) = &self.metrics_token else {
            return Response::new(404, "text/plain", "not found");
        };
        let given = req
            .authorization
            .as_deref()
            .and_then(|a| a.strip_prefix("Bearer "))
            .unwrap_or("");
        if !ct_eq(token_hash(given).as_bytes(), token_hash(want).as_bytes()) {
            return Response::new(401, "text/plain", "")
                .with_header("www-authenticate", "Bearer".into());
        }
        let now = self.now();
        let c = self.db.counts(now).unwrap_or_default();
        let mut out = String::new();
        let mut gauge = |name: &str, help: &str, v: i64| {
            out.push_str(&format!(
                "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {v}\n"
            ));
        };
        gauge("tebekey_users", "Accounts.", c.users);
        gauge("tebekey_users_disabled", "Disabled accounts.", c.disabled);
        gauge("tebekey_groups", "Groups.", c.groups);
        gauge("tebekey_clients", "OpenID Connect applications.", c.clients);
        gauge(
            "tebekey_saml_service_providers",
            "SAML service providers.",
            c.service_providers,
        );
        gauge("tebekey_sessions", "Live web sessions.", c.live_sessions);
        gauge(
            "tebekey_uptime_seconds",
            "Seconds since the server started.",
            now - self.started,
        );
        gauge(
            "tebekey_schema_version",
            "Database schema version.",
            crate::store::SCHEMA_VERSION,
        );
        out.push_str(&format!(
            "# HELP tebekey_build_info Version of the running server.\n# TYPE tebekey_build_info gauge\ntebekey_build_info{{version=\"{}\"}} 1\n",
            env!("CARGO_PKG_VERSION")
        ));
        out.push_str("# HELP tebekey_events_total Audit events since the server started.\n# TYPE tebekey_events_total counter\n");
        for (event, n) in self.events.lock().unwrap_or_else(|p| p.into_inner()).iter() {
            out.push_str(&format!("tebekey_events_total{{event=\"{event}\"}} {n}\n"));
        }
        Response::new(200, "text/plain; version=0.0.4; charset=utf-8", out)
    }

    fn discovery(&self) -> Response {
        let i = &self.issuer;
        Response::json(
            200,
            &json!({
                "issuer": i,
                "authorization_endpoint": format!("{i}/authorize"),
                "token_endpoint": format!("{i}/token"),
                "revocation_endpoint": format!("{i}/revoke"),
                "introspection_endpoint": format!("{i}/introspect"),
                "revocation_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
                "introspection_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
                "userinfo_endpoint": format!("{i}/userinfo"),
                "jwks_uri": format!("{i}/jwks.json"),
                "response_types_supported": ["code"],
                "response_modes_supported": ["query"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "end_session_endpoint": format!("{i}/logout"),
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"],
                "scopes_supported": ["openid", "profile", "email", "groups", "offline_access"],
                "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
                "code_challenge_methods_supported": ["S256"],
                "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "at_hash",
                                     "name", "preferred_username", "email", "email_verified", "groups"],
                "authorization_response_iss_parameter_supported": true,
            }),
        )
        .with_header("cache-control", "public, max-age=300".into())
    }

    fn jwks(&self) -> Response {
        let keys: Vec<Value> = self
            .keys
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .map(|(_, k)| k.jwk())
            .collect();
        Response::json(200, &json!({ "keys": keys }))
            .with_header("cache-control", "public, max-age=300".into())
    }

    // ---- /authorize ----

    fn authorize(&self, req: &Request) -> Response {
        let Some(params) = parse_form(&req.query) else {
            return error_page("The request is malformed.");
        };
        let mut map: HashMap<&str, &str> = HashMap::new();
        for (k, v) in &params {
            if map.insert(k.as_str(), v.as_str()).is_some() {
                return error_page("A parameter was sent more than once.");
            }
        }
        // Until the client and redirect_uri are verified, errors are shown to
        // the user and never redirected (open redirect protection).
        let Some(client_id) = map.get("client_id") else {
            return error_page("client_id is missing.");
        };
        let client = match self.db.client(client_id) {
            Ok(Some(c)) => c,
            Ok(None) => return error_page("Unknown client."),
            Err(_) => return error_page("Server error."),
        };
        let Some(redirect_uri) = map.get("redirect_uri") else {
            return error_page("redirect_uri is missing.");
        };
        if !client.redirect_uris.iter().any(|u| u == redirect_uri) {
            return error_page("redirect_uri is not registered for this client.");
        }
        let state = map.get("state").copied();
        let fail = |code: &str, desc: &str| self.error_redirect(redirect_uri, state, code, desc);

        if map.get("response_type") != Some(&"code") {
            return fail(
                "unsupported_response_type",
                "only response_type=code is supported",
            );
        }
        let scope = map.get("scope").copied().unwrap_or("");
        let scopes: Vec<&str> = scope.split(' ').filter(|s| !s.is_empty()).collect();
        if !scopes.contains(&"openid") {
            return fail("invalid_scope", "scope must include openid");
        }
        let challenge = map.get("code_challenge").copied();
        match challenge {
            Some(ch) => {
                if map.get("code_challenge_method") != Some(&"S256") {
                    return fail("invalid_request", "code_challenge_method must be S256");
                }
                // base64url of a SHA-256 digest is exactly 43 characters.
                if ch.len() != 43
                    || !ch
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                {
                    return fail("invalid_request", "malformed code_challenge");
                }
            }
            None => {
                if client.secret_hash.is_none() {
                    return fail(
                        "invalid_request",
                        "public clients must use PKCE (code_challenge)",
                    );
                }
                if map.contains_key("code_challenge_method") {
                    return fail(
                        "invalid_request",
                        "code_challenge_method without code_challenge",
                    );
                }
            }
        }
        let prompt = map.get("prompt").copied().unwrap_or("");
        let max_age: Option<i64> = match map.get("max_age") {
            Some(v) => match v.parse::<i64>() {
                Ok(n) if n >= 0 => Some(n),
                _ => return fail("invalid_request", "malformed max_age"),
            },
            None => None,
        };

        let now = self.now();
        let session = if prompt == "login" {
            None
        } else {
            self.current_session(req, now)
        };
        let session = session.filter(|s| max_age.is_none_or(|m| now - s.auth_time <= m));

        let issue = |user_id: &str, auth_time: i64| -> Response {
            let code = random_token();
            let ac = AuthCode {
                client_id: client.client_id.clone(),
                user_id: user_id.to_string(),
                redirect_uri: redirect_uri.to_string(),
                scope: scopes.join(" "),
                nonce: map.get("nonce").map(|s| s.to_string()),
                code_challenge: challenge.map(|s| s.to_string()),
                auth_time,
                expires: now + CODE_TTL,
            };
            if self.db.insert_code(&token_hash(&code), &ac).is_err() {
                return fail("server_error", "could not store the code");
            }
            let mut q = format!("code={}", percent_encode(&code));
            if let Some(s) = state {
                q.push_str(&format!("&state={}", percent_encode(s)));
            }
            q.push_str(&format!("&iss={}", percent_encode(&self.issuer)));
            Response::redirect(303, &append_query(redirect_uri, &q))
        };

        if let Some(s) = session
            && (req.method == "GET" || req.body.is_empty())
        {
            return issue(&s.user_id, s.auth_time);
        }
        if prompt == "none" {
            return fail("login_required", "no active session");
        }

        if req.method == "GET" {
            let csrf = random_token();
            return login_page(&req.query, &client, &csrf, None)
                .with_header("set-cookie", self.cookie("wk_csrf", &csrf, 600));
        }

        // POST: credentials.
        let Some(form) = parse_form(&req.body) else {
            return error_page("The form is malformed.");
        };
        let field = |n: &str| {
            form.iter()
                .find(|(k, _)| k == n)
                .map(|(_, v)| v.as_str())
                .unwrap_or("")
        };
        let cookie_csrf = cookie_value(req.cookie.as_deref(), "wk_csrf").unwrap_or_default();
        if cookie_csrf.is_empty() || !ct_eq(cookie_csrf.as_bytes(), field("csrf").as_bytes()) {
            return error_page("The login form expired. Go back and try again.");
        }
        let new_csrf = random_token();
        let retry = |msg: &str| {
            login_page(&req.query, &client, &new_csrf, Some(msg))
                .with_header("set-cookie", self.cookie("wk_csrf", &new_csrf, 600))
        };
        let user = match self.process_login(&|n| field(n).to_string(), req.client_ip.as_deref()) {
            LoginStep::Done(u) => u,
            LoginStep::Retry(m) => return retry(&m),
            LoginStep::NeedCode { token, msg } => {
                return code_form(
                    &format!("/authorize?{}", req.query),
                    &[],
                    &client.name,
                    &new_csrf,
                    &token,
                    msg.as_deref(),
                )
                .with_header("set-cookie", self.cookie("wk_csrf", &new_csrf, 600));
            }
        };
        let session_token = random_token();
        if self
            .db
            .insert_session_from(
                &token_hash(&session_token),
                &user.id,
                now,
                now + self.lifetimes.session,
                req.client_ip.as_deref(),
            )
            .is_err()
        {
            return fail("server_error", "could not create a session");
        }
        issue(&user.id, now)
            .with_header(
                "set-cookie",
                self.cookie("wk_session", &session_token, self.lifetimes.session),
            )
            .with_header("set-cookie", self.cookie("wk_csrf", "", 0))
    }

    /// One step of the web login form: password, or (after a password for an
    /// account with a second factor) the code.
    pub(crate) fn process_login(
        &self,
        field: &dyn Fn(&str) -> String,
        ip: Option<&str>,
    ) -> LoginStep {
        let now = self.now();
        let passkey = field("passkey");
        if !passkey.is_empty() {
            return match self.passkey_login(&passkey) {
                Some(u) => LoginStep::Done(u),
                None => LoginStep::Retry("The passkey was not accepted.".into()),
            };
        }
        let mfa_token = field("mfa_token");
        if mfa_token.is_empty() {
            return match self.authenticate_from(&field("username"), &field("password"), ip) {
                Ok(u) => LoginStep::Done(u),
                Err(AuthFailure::Locked) => {
                    LoginStep::Retry("Too many failed attempts. Try again in a few minutes.".into())
                }
                Err(AuthFailure::Invalid) => LoginStep::Retry("Wrong username or password.".into()),
                Err(AuthFailure::NeedsCode(u)) => {
                    let token = random_token();
                    if self
                        .db
                        .create_mfa(&token_hash(&token), &u.id, now + MFA_TTL)
                        .is_err()
                    {
                        return LoginStep::Retry("Server error.".into());
                    }
                    LoginStep::NeedCode { token, msg: None }
                }
            };
        }
        let hash = token_hash(&mfa_token);
        let expired = || {
            LoginStep::Retry("That sign-in step expired or ran out of tries. Start again.".into())
        };
        let Ok(Some(uid)) = self.db.mfa_attempt(&hash, now) else {
            return expired();
        };
        let Ok(Some(user)) = self.db.user_by_id(&uid).map(|u| u.filter(|u| !u.disabled)) else {
            return expired();
        };
        if self.verify_second_factor(&user, &field("code")) {
            let _ = self.db.delete_mfa(&hash);
            LoginStep::Done(user)
        } else {
            LoginStep::NeedCode {
                token: mfa_token,
                msg: Some("Wrong code.".into()),
            }
        }
    }

    /// Checks a TOTP code: within one step either side, never twice, and
    /// counted against the same lockout as wrong passwords.
    pub fn verify_second_factor(&self, user: &crate::store::User, code: &str) -> bool {
        let now = self.now();
        if self.locked_out(&user.username, now) {
            return false;
        }
        let Ok(Some(secret)) = self.db.totp_secret(&user.id) else {
            return false;
        };
        let ok = crate::totp::check(&secret, code, now)
            .is_some_and(|step| self.db.use_totp_step(&user.id, step).unwrap_or(false));
        if ok {
            self.audit("login.ok", &user.username, "password+totp");
            self.clear_failures(&user.username);
        } else {
            self.audit("login.failed", &user.username, "totp");
            self.record_failure(&user.username, now);
        }
        ok
    }

    /// LDAP has one secret field: for accounts with a second factor it must
    /// be the password followed by the 6-digit code.
    pub fn authenticate_combined(
        &self,
        username: &str,
        secret: &str,
    ) -> Result<crate::store::User, AuthFailure> {
        self.authenticate_combined_from(username, secret, None)
    }

    pub fn authenticate_combined_from(
        &self,
        username: &str,
        secret: &str,
        ip: Option<&str>,
    ) -> Result<crate::store::User, AuthFailure> {
        let uname = username.to_lowercase();
        let has_totp = self
            .db
            .user_by_name(&uname)
            .ok()
            .flatten()
            .is_some_and(|u| self.db.totp_secret(&u.id).ok().flatten().is_some());
        if !has_totp {
            return match self.authenticate_from(username, secret, ip) {
                Err(AuthFailure::NeedsCode(_)) => Err(AuthFailure::Invalid),
                other => other,
            };
        }
        let cut = secret.len().saturating_sub(crate::totp::DIGITS as usize);
        let (password, code) = if secret.is_char_boundary(cut) {
            secret.split_at(cut)
        } else {
            (secret, "")
        };
        match self.authenticate_from(username, password, ip) {
            Err(AuthFailure::NeedsCode(u)) => {
                if self.verify_second_factor(&u, code) {
                    Ok(*u)
                } else {
                    Err(AuthFailure::Invalid)
                }
            }
            Ok(_) => Err(AuthFailure::Invalid), // cannot happen for a TOTP account
            Err(e) => Err(e),
        }
    }

    /// Password check shared by every protocol (web login, LDAP bind): same
    /// lockout, same timing for unknown users, disabled users never pass.
    pub fn authenticate(
        &self,
        username: &str,
        password: &str,
    ) -> Result<crate::store::User, AuthFailure> {
        self.authenticate_from(username, password, None)
    }

    /// Like `authenticate`, and also counts failures per client address:
    /// the per-account lockout alone does not stop one address from trying
    /// one password against many accounts, and lets it lock accounts out.
    pub fn authenticate_from(
        &self,
        username: &str,
        password: &str,
        ip: Option<&str>,
    ) -> Result<crate::store::User, AuthFailure> {
        let now = self.now();
        let ip_key = ip.map(|i| format!("ip:{i}"));
        if let Some(k) = &ip_key
            && self.limit_reached(k, now, IP_MAX_FAILURES)
        {
            self.audit("login.ip_limited", "-", k);
            return Err(AuthFailure::Locked);
        }
        let username = username.to_lowercase(); // user names are stored lower-case
        let username = username.as_str();
        if self.locked_out(username, now) {
            self.audit("login.locked", username, "");
            return Err(AuthFailure::Locked);
        }
        let user = self.db.user_by_name(username).ok().flatten();
        let ok = auth::verify_password(password, user.as_ref().map(|u| u.password_hash.as_str()));
        match (ok, user.filter(|u| !u.disabled)) {
            (true, Some(u)) => {
                if self.db.totp_secret(&u.id).ok().flatten().is_some() {
                    self.audit("login.password_ok_code_needed", username, "");
                    return Err(AuthFailure::NeedsCode(Box::new(u)));
                }
                self.audit("login.ok", username, "password");
                self.clear_failures(username);
                Ok(u)
            }
            _ => {
                self.audit(
                    "login.failed",
                    username,
                    &format!("password ip={}", ip.unwrap_or("-")),
                );
                self.record_failure(username, now);
                if let Some(k) = &ip_key {
                    self.record_failure(k, now);
                }
                Err(AuthFailure::Invalid)
            }
        }
    }

    pub(crate) fn current_session(&self, req: &Request, now: i64) -> Option<crate::store::Session> {
        let tok = cookie_value(req.cookie.as_deref(), "wk_session")?;
        self.db.session(&token_hash(&tok), now).ok().flatten()
    }

    pub(crate) fn cookie(&self, name: &str, value: &str, max_age: i64) -> String {
        let secure = if self.secure() { "; Secure" } else { "" };
        format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}")
    }

    fn error_redirect(
        &self,
        redirect_uri: &str,
        state: Option<&str>,
        code: &str,
        desc: &str,
    ) -> Response {
        let mut q = format!(
            "error={}&error_description={}",
            percent_encode(code),
            percent_encode(desc)
        );
        if let Some(s) = state {
            q.push_str(&format!("&state={}", percent_encode(s)));
        }
        q.push_str(&format!("&iss={}", percent_encode(&self.issuer)));
        Response::redirect(303, &append_query(redirect_uri, &q))
    }

    pub(crate) fn locked_out(&self, username: &str, now: i64) -> bool {
        self.limit_reached(username, now, LOGIN_MAX_FAILURES)
    }

    fn limit_reached(&self, key: &str, now: i64, limit: u32) -> bool {
        let mut f = self.failures.lock().unwrap_or_else(|p| p.into_inner());
        match f.get(key) {
            Some((start, n)) if now - start < LOGIN_WINDOW => *n >= limit,
            Some(_) => {
                f.remove(key);
                false
            }
            None => false,
        }
    }

    pub(crate) fn record_failure(&self, username: &str, now: i64) {
        let mut f = self.failures.lock().unwrap_or_else(|p| p.into_inner());
        if f.len() > 10_000 {
            f.retain(|_, (start, _)| now - *start < LOGIN_WINDOW);
        }
        let e = f.entry(username.to_string()).or_insert((now, 0));
        if now - e.0 >= LOGIN_WINDOW {
            *e = (now, 0);
        }
        e.1 += 1;
    }

    fn clear_failures(&self, username: &str) {
        self.failures
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(username);
    }

    // ---- /token ----

    fn token(&self, req: &Request) -> Response {
        let is_form = req
            .content_type
            .as_deref()
            .is_some_and(|c| c.starts_with("application/x-www-form-urlencoded"));
        if !is_form {
            return token_error(
                400,
                "invalid_request",
                "content-type must be application/x-www-form-urlencoded",
            );
        }
        let Some(form) = parse_form(&req.body) else {
            return token_error(400, "invalid_request", "malformed body");
        };
        let mut map: HashMap<&str, &str> = HashMap::new();
        for (k, v) in &form {
            if map.insert(k, v).is_some() {
                return token_error(400, "invalid_request", "duplicate parameter");
            }
        }
        let client = match self.authenticate_client(req, &map) {
            Ok(c) => c,
            Err(r) => return r,
        };
        match map.get("grant_type").copied() {
            Some("authorization_code") => self.grant_code(&client, &map),
            Some("refresh_token") => self.grant_refresh(&client, &map),
            _ => token_error(
                400,
                "unsupported_grant_type",
                "supported: authorization_code, refresh_token",
            ),
        }
    }

    /// Parses the form shared by /revoke and /introspect and authenticates
    /// the client. Errors are already responses.
    fn token_endpoint_form<'a>(
        &self,
        req: &Request,
        form: &'a [(String, String)],
    ) -> Result<(Client, &'a str), Response> {
        let is_form = req
            .content_type
            .as_deref()
            .is_some_and(|c| c.starts_with("application/x-www-form-urlencoded"));
        if !is_form {
            return Err(token_error(
                400,
                "invalid_request",
                "content-type must be application/x-www-form-urlencoded",
            ));
        }
        let mut map: HashMap<&str, &str> = HashMap::new();
        for (k, v) in form {
            if map.insert(k, v).is_some() {
                return Err(token_error(400, "invalid_request", "duplicate parameter"));
            }
        }
        let client = self.authenticate_client(req, &map)?;
        match map.get("token") {
            Some(t) if !t.is_empty() => Ok((client, t)),
            _ => Err(token_error(400, "invalid_request", "token is missing")),
        }
    }

    /// RFC 7009. The answer is 200 whether or not the token existed, so it
    /// cannot be used to probe for tokens. Only tokens issued to the calling
    /// client can be revoked.
    fn revoke(&self, req: &Request) -> Response {
        let Some(form) = parse_form(&req.body) else {
            return token_error(400, "invalid_request", "malformed body");
        };
        let (client, token) = match self.token_endpoint_form(req, &form) {
            Ok(x) => x,
            Err(r) => return r,
        };
        let hash = token_hash(token);
        let a = self.db.revoke_access_token(&hash, &client.client_id);
        let r = self.db.revoke_refresh_token(&hash, &client.client_id);
        if a.is_err() && r.is_err() {
            return token_error(500, "server_error", "storage error");
        }
        if a.unwrap_or(false) || r.unwrap_or(false) {
            self.audit(
                "token.revoked",
                "-",
                &format!("client={}", client.client_id),
            );
        }
        Response::new(200, "application/json", "{}").with_header("pragma", "no-cache".into())
    }

    /// RFC 7662, for resource servers. Only confidential clients may ask
    /// (a public client's "secret" would be nothing). Answers `active: false`
    /// without detail for anything unknown, expired, revoked or belonging to
    /// a disabled user.
    fn introspect(&self, req: &Request) -> Response {
        let Some(form) = parse_form(&req.body) else {
            return token_error(400, "invalid_request", "malformed body");
        };
        let (client, token) = match self.token_endpoint_form(req, &form) {
            Ok(x) => x,
            Err(r) => return r,
        };
        if client.secret_hash.is_none() {
            return token_error(
                401,
                "invalid_client",
                "introspection needs a confidential client",
            );
        }
        let (now, hash) = (self.now(), token_hash(token));
        let inactive = || Response::json(200, &json!({ "active": false }));
        let found = if let Ok(Some((t, exp))) = self.db.access_token_expiry(&hash, now) {
            Some((t.client_id, t.user_id, t.scope, exp, "Bearer"))
        } else if let Ok(Some((t, exp))) = self.db.live_refresh(&hash, now) {
            Some((t.client_id, t.user_id, t.scope, exp, "refresh_token"))
        } else {
            None
        };
        let Some((client_id, user_id, scope, exp, kind)) = found else {
            return inactive();
        };
        let Ok(Some(user)) = self
            .db
            .user_by_id(&user_id)
            .map(|u| u.filter(|u| !u.disabled))
        else {
            return inactive();
        };
        let mut out = json!({
            "active": true, "scope": scope, "client_id": client_id, "token_type": kind,
            "exp": exp, "sub": user.id, "iss": self.issuer,
        });
        let scopes: Vec<&str> = scope.split(' ').collect();
        if scopes.contains(&"profile") {
            out["username"] = json!(user.username);
        }
        if scopes.contains(&"email")
            && let Some(m) = &user.email
        {
            out["email"] = json!(m);
            // addresses are entered by an administrator, who vouches for them
            out["email_verified"] = json!(true);
        }
        if scopes.contains(&"groups") {
            out["groups"] = json!(self.db.groups_of(&user.id).unwrap_or_default());
        }
        Response::json(200, &out)
    }

    fn grant_code(&self, client: &Client, map: &HashMap<&str, &str>) -> Response {
        let Some(code) = map.get("code") else {
            return token_error(400, "invalid_request", "code is missing");
        };
        let now = self.now();
        let ac = match self.db.take_code(&token_hash(code)) {
            Ok(Some(a)) => a,
            Ok(None) => return token_error(400, "invalid_grant", "unknown, used or expired code"),
            Err(_) => return token_error(500, "server_error", "storage error"),
        };
        if ac.expires <= now || ac.client_id != client.client_id {
            return token_error(400, "invalid_grant", "unknown, used or expired code");
        }
        if map.get("redirect_uri").copied() != Some(ac.redirect_uri.as_str()) {
            return token_error(400, "invalid_grant", "redirect_uri does not match");
        }
        if let Some(challenge) = &ac.code_challenge {
            let Some(v) = map.get("code_verifier") else {
                return token_error(400, "invalid_grant", "code_verifier is missing");
            };
            let valid_chars = v
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'));
            if !(43..=128).contains(&v.len())
                || !valid_chars
                || !ct_eq(b64(&sha256(v.as_bytes())).as_bytes(), challenge.as_bytes())
            {
                return token_error(400, "invalid_grant", "code_verifier does not match");
            }
        } else if map.contains_key("code_verifier") {
            return token_error(
                400,
                "invalid_grant",
                "code_verifier sent but the request had no code_challenge",
            );
        }
        let family = ac
            .scope
            .split(' ')
            .any(|s| s == "offline_access")
            .then(random_token);
        self.issue_tokens(
            client,
            &ac.user_id,
            &ac.scope,
            ac.auth_time,
            ac.nonce.as_deref(),
            family,
        )
    }

    fn grant_refresh(&self, client: &Client, map: &HashMap<&str, &str>) -> Response {
        let Some(rt) = map.get("refresh_token") else {
            return token_error(400, "invalid_request", "refresh_token is missing");
        };
        let invalid = || token_error(400, "invalid_grant", "invalid or expired refresh token");
        // The scope may be narrowed, never widened. A request that is
        // refused here leaves the token usable.
        let requested = map.get("scope").map(|s| s.to_string());
        let scope_ok = |t: &RefreshToken| match &requested {
            Some(req) => {
                let have: Vec<&str> = t.scope.split(' ').collect();
                req.split(' ')
                    .filter(|s| !s.is_empty())
                    .all(|s| have.contains(&s))
            }
            None => true,
        };
        let cid = client.client_id.clone();
        let t: RefreshToken = match self.db.use_refresh(&token_hash(rt), self.now(), &|t| {
            t.client_id == cid && scope_ok(t)
        }) {
            Ok(RefreshLookup::Ok(t)) => t,
            Ok(RefreshLookup::Rejected(t)) if t.client_id != client.client_id => {
                let _ = self.db.revoke_refresh_family(&t.family);
                return invalid();
            }
            Ok(RefreshLookup::Rejected(_)) => {
                return token_error(400, "invalid_scope", "scope exceeds the original grant");
            }
            Ok(RefreshLookup::NotFound) => return invalid(),
            Ok(RefreshLookup::Reused) => {
                return {
                    self.audit(
                        "token.refresh_reuse_revoked",
                        "-",
                        &format!("client={}", client.client_id),
                    );
                    token_error(
                        400,
                        "invalid_grant",
                        "refresh token was already used; the session is revoked",
                    )
                };
            }
            Err(_) => return token_error(500, "server_error", "storage error"),
        };
        let scope = requested.unwrap_or_else(|| t.scope.clone());
        self.issue_tokens(
            client,
            &t.user_id,
            &scope,
            t.auth_time,
            None,
            Some(t.family),
        )
    }

    fn issue_tokens(
        &self,
        client: &Client,
        user_id: &str,
        scope: &str,
        auth_time: i64,
        nonce: Option<&str>,
        refresh_family: Option<String>,
    ) -> Response {
        let now = self.now();
        let user = match self.db.user_by_id(user_id) {
            Ok(Some(u)) if !u.disabled => u,
            _ => return token_error(400, "invalid_grant", "the user is not available"),
        };
        let access = random_token();
        let at = AccessToken {
            client_id: client.client_id.clone(),
            user_id: user.id.clone(),
            scope: scope.to_string(),
        };
        if self
            .db
            .insert_access_token(&token_hash(&access), &at, now + self.lifetimes.access)
            .is_err()
        {
            return token_error(500, "server_error", "storage error");
        }
        let at_hash = b64(&sha256(access.as_bytes())[..16]);
        let mut claims = json!({
            "iss": self.issuer, "sub": user.id, "aud": client.client_id,
            "iat": now, "exp": now + self.lifetimes.access, "auth_time": auth_time, "at_hash": at_hash,
        });
        if let Some(n) = nonce {
            claims["nonce"] = json!(n);
        }
        // Many relying parties (kube-apiserver, for one) read only the ID token,
        // so the claims the granted scopes allow are repeated here.
        let granted: Vec<&str> = scope.split(' ').collect();
        if granted.contains(&"profile") {
            claims["preferred_username"] = json!(user.username);
            if let Some(n) = &user.name {
                claims["name"] = json!(n);
            }
        }
        if granted.contains(&"email")
            && let Some(m) = &user.email
        {
            claims["email"] = json!(m);
            claims["email_verified"] = json!(true);
        }
        if granted.contains(&"groups") {
            claims["groups"] = json!(self.db.groups_of(&user.id).unwrap_or_default());
        }
        if granted.contains(&"profile") {
            self.add_custom_claims(&mut claims, &client.client_id, &user.id);
        }
        let mut out = json!({
            "access_token": access, "token_type": "Bearer", "expires_in": self.lifetimes.access,
            "id_token": self.sign(&claims), "scope": scope,
        });
        if let Some(family) = refresh_family {
            let expires = (now + self.lifetimes.refresh)
                .min(auth_time.saturating_add(self.lifetimes.refresh_max_age));
            if expires <= now {
                let _ = self.db.revoke_refresh_family(&family);
                return token_error(
                    400,
                    "invalid_grant",
                    "the refresh chain reached its maximum age; sign in again",
                );
            }
            let rt = random_token();
            let row = RefreshToken {
                family,
                client_id: client.client_id.clone(),
                user_id: user.id.clone(),
                scope: scope.to_string(),
                auth_time,
            };
            if self
                .db
                .insert_refresh(&token_hash(&rt), &row, expires)
                .is_err()
            {
                return token_error(500, "server_error", "storage error");
            }
            out["refresh_token"] = json!(rt);
        }
        Response::json(200, &out)
    }

    fn authenticate_client(
        &self,
        req: &Request,
        map: &HashMap<&str, &str>,
    ) -> Result<Client, Response> {
        let invalid = |basic: bool| {
            let mut r = token_error(401, "invalid_client", "client authentication failed");
            if basic {
                r = r.with_header("www-authenticate", "Basic realm=\"token\"".into());
            }
            r
        };
        // Wrong client secrets are counted per address like wrong passwords.
        let ip_key = req.client_ip.as_ref().map(|i| format!("cip:{i}"));
        let now = self.now();
        if let Some(k) = &ip_key
            && self.limit_reached(k, now, IP_MAX_FAILURES)
        {
            self.audit("client.ip_limited", "-", k);
            return Err(token_error(
                429,
                "invalid_request",
                "too many failed attempts; try again later",
            ));
        }
        let fail = |basic: bool| {
            if let Some(k) = &ip_key {
                self.record_failure(k, now);
            }
            invalid(basic)
        };
        let mut presented: Option<(String, Option<String>)> = None;
        if let Some(auth) = &req.authorization {
            let Some(enc) = auth.strip_prefix("Basic ") else {
                return Err(fail(true));
            };
            let dec =
                base64::Engine::decode(&base64::engine::general_purpose::STANDARD, enc.trim())
                    .map_err(|_| fail(true))?;
            let dec = String::from_utf8(dec).map_err(|_| fail(true))?;
            let (id, secret) = dec.split_once(':').ok_or_else(|| fail(true))?;
            let id = percent_decode(id).ok_or_else(|| fail(true))?;
            let secret = percent_decode(secret).ok_or_else(|| fail(true))?;
            if map.contains_key("client_secret") {
                return Err(token_error(
                    400,
                    "invalid_request",
                    "more than one client authentication method",
                ));
            }
            presented = Some((id, Some(secret)));
        } else if let Some(id) = map.get("client_id") {
            presented = Some((
                id.to_string(),
                map.get("client_secret").map(|s| s.to_string()),
            ));
        }
        let Some((id, secret)) = presented else {
            return Err(fail(false));
        };
        if let Some(body_id) = map.get("client_id")
            && *body_id != id
        {
            return Err(fail(false));
        }
        let client = match self.db.client(&id) {
            Ok(Some(c)) => c,
            _ => {
                // Same work for unknown clients as for wrong secrets.
                let _ = ct_eq(token_hash(secret.as_deref().unwrap_or("")).as_bytes(), b"x");
                return Err(fail(req.authorization.is_some()));
            }
        };
        match (&client.secret_hash, secret) {
            (None, None) => Ok(client),
            (Some(h), Some(s)) if ct_eq(token_hash(&s).as_bytes(), h.as_bytes()) => Ok(client),
            _ => Err(fail(req.authorization.is_some())),
        }
    }

    // ---- /userinfo ----

    /// Custom user attributes the administrator released to this client, as claims of the same name
    /// (a single value as a string, several as an array).
    fn add_custom_claims(&self, claims: &mut serde_json::Value, client_id: &str, user_id: &str) {
        let release = self.db.release_list("oidc", client_id);
        if release.is_empty() {
            return;
        }
        let types = self.db.attr_types();
        for (name, values) in self.db.user_attrs(user_id).unwrap_or_default() {
            if release.contains(&name) && claims.get(&name).is_none() {
                let ty = types.get(&name).map(String::as_str).unwrap_or("string");
                let typed: Vec<serde_json::Value> = values
                    .iter()
                    .map(|v| match ty {
                        "int" => v.parse::<i64>().map(|n| json!(n)).unwrap_or(json!(v)),
                        "bool" => json!(v == "true"),
                        _ => json!(v),
                    })
                    .collect();
                claims[&name] = if typed.len() == 1 {
                    typed[0].clone()
                } else {
                    json!(typed)
                };
            }
        }
    }

    fn userinfo(&self, req: &Request) -> Response {
        let unauthorized = |desc: &str| {
            Response::new(401, "text/plain", "").with_header(
                "www-authenticate",
                format!("Bearer error=\"invalid_token\", error_description=\"{desc}\""),
            )
        };
        let Some(token) = req
            .authorization
            .as_deref()
            .and_then(|a| a.strip_prefix("Bearer "))
        else {
            return Response::new(401, "text/plain", "")
                .with_header("www-authenticate", "Bearer".into());
        };
        let Ok(Some(at)) = self.db.access_token(&token_hash(token.trim()), self.now()) else {
            return unauthorized("unknown or expired token");
        };
        let Ok(Some(user)) = self
            .db
            .user_by_id(&at.user_id)
            .map(|u| u.filter(|u| !u.disabled))
        else {
            return unauthorized("user no longer exists");
        };
        let scopes: Vec<&str> = at.scope.split(' ').collect();
        let mut out = json!({ "sub": user.id });
        if scopes.contains(&"profile") {
            out["preferred_username"] = json!(user.username);
            if let Some(n) = &user.name {
                out["name"] = json!(n);
            }
        }
        if scopes.contains(&"email")
            && let Some(m) = &user.email
        {
            out["email"] = json!(m);
            // addresses are entered by an administrator, who vouches for them
            out["email_verified"] = json!(true);
        }
        if scopes.contains(&"groups") {
            out["groups"] = json!(self.db.groups_of(&user.id).unwrap_or_default());
        }
        if scopes.contains(&"profile") {
            self.add_custom_claims(&mut out, &at.client_id, &user.id);
        }
        Response::json(200, &out)
    }

    // ---- /logout (RP-initiated logout, client_id form) ----

    fn logout(&self, req: &Request) -> Response {
        let Some(params) = parse_form(&req.query) else {
            return error_page("The request is malformed.");
        };
        let get = |n: &str| params.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
        let mut target: Option<String> = None;
        if let Some(uri) = get("post_logout_redirect_uri") {
            let ok = get("client_id")
                .and_then(|id| self.db.client(id).ok().flatten())
                .is_some_and(|c| c.post_logout_uris.iter().any(|u| u == uri));
            if !ok {
                return error_page("post_logout_redirect_uri is not registered for this client.");
            }
            target = Some(match get("state") {
                Some(s) => append_query(uri, &format!("state={}", percent_encode(s))),
                None => uri.to_string(),
            });
        }
        let done = |extra_cookie: Option<String>| {
            let r = match &target {
                Some(t) => Response::redirect(303, t),
                None => Response::html(200, page("Signed out", "<h1>Signed out</h1>")),
            };
            match extra_cookie {
                Some(c) => r.with_header("set-cookie", c),
                None => r,
            }
        };
        let session_tok = cookie_value(req.cookie.as_deref(), "wk_session");
        let session = self.current_session(req, self.now());
        if session.is_none() {
            return done(None);
        }
        if req.method == "GET" {
            let csrf = random_token();
            let body = format!(
                "<h1>Sign out?</h1><form method=\"post\" action=\"/logout?{}\">\
                 <input type=\"hidden\" name=\"csrf\" value=\"{}\"><button type=\"submit\">Sign out</button></form>",
                html_escape(&req.query),
                html_escape(&csrf)
            );
            return Response::html(200, page("Sign out", &body))
                .with_header("set-cookie", self.cookie("wk_csrf", &csrf, 600));
        }
        let Some(form) = parse_form(&req.body) else {
            return error_page("The form is malformed.");
        };
        let field = form
            .iter()
            .find(|(k, _)| k == "csrf")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        let cookie_csrf = cookie_value(req.cookie.as_deref(), "wk_csrf").unwrap_or_default();
        if cookie_csrf.is_empty() || !ct_eq(cookie_csrf.as_bytes(), field.as_bytes()) {
            return error_page("The form expired. Go back and try again.");
        }
        if let Some(t) = session_tok {
            let _ = self.db.delete_session(&token_hash(&t));
        }
        if let Some(sess) = &session {
            self.audit("logout", &sess.user_id, "");
        }
        done(Some(self.cookie("wk_session", "", 0)))
    }
}

fn token_error(status: u16, code: &str, desc: &str) -> Response {
    Response::json(status, &json!({ "error": code, "error_description": desc }))
}

fn append_query(uri: &str, q: &str) -> String {
    format!("{uri}{}{q}", if uri.contains('?') { '&' } else { '?' })
}

pub(crate) fn cookie_value(header: Option<&str>, name: &str) -> Option<String> {
    header?.split(';').find_map(|p| {
        let (k, v) = p.trim().split_once('=')?;
        (k == name).then(|| v.to_string())
    })
}

pub(crate) fn page(title: &str, inner: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{t}</title><style>body{{font-family:system-ui,sans-serif;max-width:22rem;margin:4rem auto;padding:0 1rem}}\
         input,button{{width:100%;box-sizing:border-box;padding:.6rem;margin:.3rem 0;font-size:1rem}}.err{{color:#b00020}}</style></head>\
         <body>{inner}</body></html>",
        t = html_escape(title)
    )
}

pub(crate) fn error_page(msg: &str) -> Response {
    Response::html(
        400,
        page(
            "Error",
            &format!("<h1>Error</h1><p>{}</p>", html_escape(msg)),
        ),
    )
}

fn login_page(query: &str, client: &Client, csrf: &str, error: Option<&str>) -> Response {
    login_form(
        &format!("/authorize?{query}"),
        &[],
        &client.name,
        csrf,
        error,
    )
}

/// Login form posting to `action`, carrying `hidden` fields along.
pub(crate) fn login_form(
    action: &str,
    hidden: &[(&str, &str)],
    app_name: &str,
    csrf: &str,
    error: Option<&str>,
) -> Response {
    let err = error
        .map(|m| format!("<p class=\"err\">{}</p>", html_escape(m)))
        .unwrap_or_default();
    let hid: String = hidden
        .iter()
        .map(|(k, v)| {
            format!(
                "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
                html_escape(k),
                html_escape(v)
            )
        })
        .collect();
    let body = format!(
        "<h1>Sign in</h1><p>to continue to {name}</p>{err}\
         <form method=\"post\" action=\"{action}\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">{hid}\
         <input name=\"username\" placeholder=\"Username\" autocomplete=\"username\" autofocus required>\
         <input name=\"password\" type=\"password\" placeholder=\"Password\" autocomplete=\"current-password\" required>\
         <button type=\"submit\">Sign in</button>\
         <input type=\"hidden\" name=\"passkey\" id=\"passkey-field\">\
         <button type=\"button\" id=\"passkey-login\">Use a passkey</button></form><p id=\"passkey-msg\" class=\"err\"></p>\
         <script src=\"/static/webauthn.js\" defer></script>",
        name = html_escape(app_name),
        action = html_escape(action),
        csrf = html_escape(csrf),
    );
    Response::html(200, page("Sign in", &body))
}

/// Second step of the login: the code.
pub(crate) fn code_form(
    action: &str,
    hidden: &[(&str, &str)],
    app_name: &str,
    csrf: &str,
    token: &str,
    error: Option<&str>,
) -> Response {
    let err = error
        .map(|m| format!("<p class=\"err\">{}</p>", html_escape(m)))
        .unwrap_or_default();
    let hid: String = hidden
        .iter()
        .map(|(k, v)| {
            format!(
                "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
                html_escape(k),
                html_escape(v)
            )
        })
        .collect();
    let body = format!(
        "<h1>Verification code</h1><p>Enter the code from your authenticator app to continue to {name}.</p>{err}\
         <form method=\"post\" action=\"{action}\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><input type=\"hidden\" name=\"mfa_token\" value=\"{token}\">{hid}\
         <input name=\"code\" placeholder=\"123456\" inputmode=\"numeric\" autocomplete=\"one-time-code\" pattern=\"[0-9 ]*\" autofocus required>\
         <button type=\"submit\">Verify</button></form>",
        name = html_escape(app_name),
        action = html_escape(action),
        csrf = html_escape(csrf),
        token = html_escape(token),
    );
    Response::html(200, page("Verification code", &body))
}
