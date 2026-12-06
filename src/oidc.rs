//! OpenID Connect provider: discovery, JWKS, authorization code flow with
//! PKCE, token and userinfo endpoints. Pure request -> response; no I/O
//! besides the database, so it can be tested without a socket.

use crate::auth;
use crate::jwt::SigningKeyPair;
use crate::store::{AccessToken, AuthCode, Client, Db};
use crate::util::*;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};

pub const CODE_TTL: i64 = 60;
pub const ACCESS_TTL: i64 = 3600;
pub const SESSION_TTL: i64 = 8 * 3600;
const LOGIN_WINDOW: i64 = 300;
const LOGIN_MAX_FAILURES: u32 = 10;

pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    pub cookie: Option<String>,
    pub authorization: Option<String>,
    pub content_type: Option<String>,
    pub body: String,
}

pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Response {
    fn new(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> Response {
        Response {
            status,
            headers: vec![("content-type".into(), content_type.into()), ("cache-control".into(), "no-store".into())],
            body: body.into(),
        }
    }

    fn json(status: u16, v: &Value) -> Response {
        let mut r = Response::new(status, "application/json", v.to_string());
        r.headers.push(("pragma".into(), "no-cache".into()));
        r
    }

    fn html(status: u16, body: String) -> Response {
        let mut r = Response::new(status, "text/html; charset=utf-8", body);
        r.headers.push(("x-frame-options".into(), "DENY".into()));
        r.headers.push((
            "content-security-policy".into(),
            "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'".into(),
        ));
        r.headers.push(("x-content-type-options".into(), "nosniff".into()));
        r
    }

    fn redirect(status: u16, location: &str) -> Response {
        let mut r = Response::new(status, "text/plain", "");
        r.headers.push(("location".into(), location.into()));
        r
    }

    /// Adds a header; for single-valued headers other than set-cookie the
    /// new value replaces any existing one.
    fn with_header(mut self, k: &str, v: String) -> Response {
        if k != "set-cookie" {
            self.headers.retain(|(n, _)| n != k);
        }
        self.headers.push((k.into(), v));
        self
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

pub struct Provider {
    pub db: Db,
    pub issuer: String,
    keys: Vec<SigningKeyPair>, // newest first; keys[0] signs
    offset: AtomicI64,
    failures: Mutex<HashMap<String, (i64, u32)>>,
}

impl Provider {
    pub fn new(db: Db, issuer: &str) -> Result<Provider, String> {
        let issuer = issuer.trim_end_matches('/').to_string();
        if !(issuer.starts_with("https://") || issuer.starts_with("http://")) {
            return Err("issuer must be an http(s) URL".into());
        }
        let mut stored = db.keys()?;
        if stored.is_empty() {
            let k = SigningKeyPair::generate(random_token()[..16].to_string());
            db.insert_key(&k.kid, &k.to_der(), now())?;
            stored = db.keys()?;
        }
        let keys = stored
            .into_iter()
            .map(|(kid, der, _)| SigningKeyPair::from_der(kid, &der))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Provider { db, issuer, keys, offset: AtomicI64::new(0), failures: Mutex::new(HashMap::new()) })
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
            ("GET" | "POST", "/userinfo") => self.userinfo(req),
            _ => Response::new(404, "text/plain", "not found"),
        }
    }

    fn discovery(&self) -> Response {
        let i = &self.issuer;
        Response::json(
            200,
            &json!({
                "issuer": i,
                "authorization_endpoint": format!("{i}/authorize"),
                "token_endpoint": format!("{i}/token"),
                "userinfo_endpoint": format!("{i}/userinfo"),
                "jwks_uri": format!("{i}/jwks.json"),
                "response_types_supported": ["code"],
                "response_modes_supported": ["query"],
                "grant_types_supported": ["authorization_code"],
                "subject_types_supported": ["public"],
                "id_token_signing_alg_values_supported": ["RS256"],
                "scopes_supported": ["openid", "profile", "email"],
                "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
                "code_challenge_methods_supported": ["S256"],
                "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "at_hash",
                                     "name", "preferred_username", "email"],
                "authorization_response_iss_parameter_supported": true,
            }),
        )
        .with_header("cache-control", "public, max-age=300".into())
    }

    fn jwks(&self) -> Response {
        let keys: Vec<Value> = self.keys.iter().map(|k| k.jwk()).collect();
        Response::json(200, &json!({ "keys": keys })).with_header("cache-control", "public, max-age=300".into())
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
        let Some(client_id) = map.get("client_id") else { return error_page("client_id is missing.") };
        let client = match self.db.client(client_id) {
            Ok(Some(c)) => c,
            Ok(None) => return error_page("Unknown client."),
            Err(_) => return error_page("Server error."),
        };
        let Some(redirect_uri) = map.get("redirect_uri") else { return error_page("redirect_uri is missing.") };
        if !client.redirect_uris.iter().any(|u| u == redirect_uri) {
            return error_page("redirect_uri is not registered for this client.");
        }
        let state = map.get("state").copied();
        let fail = |code: &str, desc: &str| self.error_redirect(redirect_uri, state, code, desc);

        if map.get("response_type") != Some(&"code") {
            return fail("unsupported_response_type", "only response_type=code is supported");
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
                if ch.len() != 43 || !ch.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                    return fail("invalid_request", "malformed code_challenge");
                }
            }
            None => {
                if client.secret_hash.is_none() {
                    return fail("invalid_request", "public clients must use PKCE (code_challenge)");
                }
                if map.contains_key("code_challenge_method") {
                    return fail("invalid_request", "code_challenge_method without code_challenge");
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
        let session = if prompt == "login" { None } else { self.current_session(req, now) };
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

        if let Some(s) = session {
            if req.method == "GET" || req.body.is_empty() {
                return issue(&s.user_id, s.auth_time);
            }
        }
        if prompt == "none" {
            return fail("login_required", "no active session");
        }

        if req.method == "GET" {
            let csrf = random_token();
            return login_page(&req.query, &client, &csrf, None).with_header("set-cookie", self.cookie("wk_csrf", &csrf, 600));
        }

        // POST: credentials.
        let Some(form) = parse_form(&req.body) else { return error_page("The form is malformed.") };
        let field = |n: &str| form.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str()).unwrap_or("");
        let cookie_csrf = cookie_value(req.cookie.as_deref(), "wk_csrf").unwrap_or_default();
        if cookie_csrf.is_empty() || !ct_eq(cookie_csrf.as_bytes(), field("csrf").as_bytes()) {
            return error_page("The login form expired. Go back and try again.");
        }
        let username = field("username");
        let new_csrf = random_token();
        let retry = |msg: &str| {
            login_page(&req.query, &client, &new_csrf, Some(msg)).with_header("set-cookie", self.cookie("wk_csrf", &new_csrf, 600))
        };
        if self.locked_out(username, now) {
            return retry("Too many failed attempts. Try again in a few minutes.");
        }
        let user = self.db.user_by_name(username).ok().flatten();
        let ok = auth::verify_password(field("password"), user.as_ref().map(|u| u.password_hash.as_str()));
        let (true, Some(user)) = (ok, user) else {
            self.record_failure(username, now);
            return retry("Wrong username or password.");
        };
        self.clear_failures(username);
        let session_token = random_token();
        if self.db.insert_session(&token_hash(&session_token), &user.id, now, now + SESSION_TTL).is_err() {
            return fail("server_error", "could not create a session");
        }
        issue(&user.id, now)
            .with_header("set-cookie", self.cookie("wk_session", &session_token, SESSION_TTL))
            .with_header("set-cookie", self.cookie("wk_csrf", "", 0))
    }

    fn current_session(&self, req: &Request, now: i64) -> Option<crate::store::Session> {
        let tok = cookie_value(req.cookie.as_deref(), "wk_session")?;
        self.db.session(&token_hash(&tok), now).ok().flatten()
    }

    fn cookie(&self, name: &str, value: &str, max_age: i64) -> String {
        let secure = if self.secure() { "; Secure" } else { "" };
        format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}")
    }

    fn error_redirect(&self, redirect_uri: &str, state: Option<&str>, code: &str, desc: &str) -> Response {
        let mut q = format!("error={}&error_description={}", percent_encode(code), percent_encode(desc));
        if let Some(s) = state {
            q.push_str(&format!("&state={}", percent_encode(s)));
        }
        q.push_str(&format!("&iss={}", percent_encode(&self.issuer)));
        Response::redirect(303, &append_query(redirect_uri, &q))
    }

    fn locked_out(&self, username: &str, now: i64) -> bool {
        let mut f = self.failures.lock().unwrap_or_else(|p| p.into_inner());
        match f.get(username) {
            Some((start, n)) if now - start < LOGIN_WINDOW => *n >= LOGIN_MAX_FAILURES,
            Some(_) => {
                f.remove(username);
                false
            }
            None => false,
        }
    }

    fn record_failure(&self, username: &str, now: i64) {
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
        self.failures.lock().unwrap_or_else(|p| p.into_inner()).remove(username);
    }

    // ---- /token ----

    fn token(&self, req: &Request) -> Response {
        let is_form = req.content_type.as_deref().is_some_and(|c| c.starts_with("application/x-www-form-urlencoded"));
        if !is_form {
            return token_error(400, "invalid_request", "content-type must be application/x-www-form-urlencoded");
        }
        let Some(form) = parse_form(&req.body) else { return token_error(400, "invalid_request", "malformed body") };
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
        if map.get("grant_type") != Some(&"authorization_code") {
            return token_error(400, "unsupported_grant_type", "only authorization_code is supported");
        }
        let Some(code) = map.get("code") else { return token_error(400, "invalid_request", "code is missing") };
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
            let valid_chars = v.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'));
            if !(43..=128).contains(&v.len()) || !valid_chars || !ct_eq(b64(&sha256(v.as_bytes())).as_bytes(), challenge.as_bytes()) {
                return token_error(400, "invalid_grant", "code_verifier does not match");
            }
        } else if map.contains_key("code_verifier") {
            return token_error(400, "invalid_grant", "code_verifier sent but the request had no code_challenge");
        }
        let Ok(Some(user)) = self.db.user_by_id(&ac.user_id) else {
            return token_error(400, "invalid_grant", "user no longer exists");
        };

        let access = random_token();
        let at = AccessToken { client_id: client.client_id.clone(), user_id: user.id.clone(), scope: ac.scope.clone() };
        if self.db.insert_access_token(&token_hash(&access), &at, now + ACCESS_TTL).is_err() {
            return token_error(500, "server_error", "storage error");
        }
        let at_hash = b64(&sha256(access.as_bytes())[..16]);
        let mut claims = json!({
            "iss": self.issuer, "sub": user.id, "aud": client.client_id,
            "iat": now, "exp": now + ACCESS_TTL, "auth_time": ac.auth_time, "at_hash": at_hash,
        });
        if let Some(n) = &ac.nonce {
            claims["nonce"] = json!(n);
        }
        let id_token = self.keys[0].sign(&claims);
        Response::json(
            200,
            &json!({
                "access_token": access, "token_type": "Bearer", "expires_in": ACCESS_TTL,
                "id_token": id_token, "scope": ac.scope,
            }),
        )
    }

    fn authenticate_client(&self, req: &Request, map: &HashMap<&str, &str>) -> Result<Client, Response> {
        let invalid = |basic: bool| {
            let mut r = token_error(401, "invalid_client", "client authentication failed");
            if basic {
                r = r.with_header("www-authenticate", "Basic realm=\"token\"".into());
            }
            r
        };
        let mut presented: Option<(String, Option<String>)> = None;
        if let Some(auth) = &req.authorization {
            let Some(enc) = auth.strip_prefix("Basic ") else { return Err(invalid(true)) };
            let dec = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, enc.trim()).map_err(|_| invalid(true))?;
            let dec = String::from_utf8(dec).map_err(|_| invalid(true))?;
            let (id, secret) = dec.split_once(':').ok_or_else(|| invalid(true))?;
            let id = percent_decode(id).ok_or_else(|| invalid(true))?;
            let secret = percent_decode(secret).ok_or_else(|| invalid(true))?;
            if map.contains_key("client_secret") {
                return Err(token_error(400, "invalid_request", "more than one client authentication method"));
            }
            presented = Some((id, Some(secret)));
        } else if let Some(id) = map.get("client_id") {
            presented = Some((id.to_string(), map.get("client_secret").map(|s| s.to_string())));
        }
        let Some((id, secret)) = presented else { return Err(invalid(false)) };
        if let Some(body_id) = map.get("client_id") {
            if *body_id != id {
                return Err(invalid(false));
            }
        }
        let client = match self.db.client(&id) {
            Ok(Some(c)) => c,
            _ => {
                // Same work for unknown clients as for wrong secrets.
                let _ = ct_eq(token_hash(secret.as_deref().unwrap_or("")).as_bytes(), b"x");
                return Err(invalid(req.authorization.is_some()));
            }
        };
        match (&client.secret_hash, secret) {
            (None, None) => Ok(client),
            (Some(h), Some(s)) if ct_eq(token_hash(&s).as_bytes(), h.as_bytes()) => Ok(client),
            _ => Err(invalid(req.authorization.is_some())),
        }
    }

    // ---- /userinfo ----

    fn userinfo(&self, req: &Request) -> Response {
        let unauthorized = |desc: &str| {
            Response::new(401, "text/plain", "").with_header(
                "www-authenticate",
                format!("Bearer error=\"invalid_token\", error_description=\"{desc}\""),
            )
        };
        let Some(token) = req.authorization.as_deref().and_then(|a| a.strip_prefix("Bearer ")) else {
            return Response::new(401, "text/plain", "").with_header("www-authenticate", "Bearer".into());
        };
        let Ok(Some(at)) = self.db.access_token(&token_hash(token.trim()), self.now()) else {
            return unauthorized("unknown or expired token");
        };
        let Ok(Some(user)) = self.db.user_by_id(&at.user_id) else { return unauthorized("user no longer exists") };
        let scopes: Vec<&str> = at.scope.split(' ').collect();
        let mut out = json!({ "sub": user.id });
        if scopes.contains(&"profile") {
            out["preferred_username"] = json!(user.username);
            if let Some(n) = &user.name {
                out["name"] = json!(n);
            }
        }
        if scopes.contains(&"email") {
            if let Some(m) = &user.email {
                out["email"] = json!(m);
            }
        }
        Response::json(200, &out)
    }
}

fn token_error(status: u16, code: &str, desc: &str) -> Response {
    Response::json(status, &json!({ "error": code, "error_description": desc }))
}

fn append_query(uri: &str, q: &str) -> String {
    format!("{uri}{}{q}", if uri.contains('?') { '&' } else { '?' })
}

fn cookie_value(header: Option<&str>, name: &str) -> Option<String> {
    header?.split(';').find_map(|p| {
        let (k, v) = p.trim().split_once('=')?;
        (k == name).then(|| v.to_string())
    })
}

fn page(title: &str, inner: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <title>{t}</title><style>body{{font-family:system-ui,sans-serif;max-width:22rem;margin:4rem auto;padding:0 1rem}}\
         input,button{{width:100%;box-sizing:border-box;padding:.6rem;margin:.3rem 0;font-size:1rem}}.err{{color:#b00020}}</style></head>\
         <body>{inner}</body></html>",
        t = html_escape(title)
    )
}

fn error_page(msg: &str) -> Response {
    Response::html(400, page("Error", &format!("<h1>Error</h1><p>{}</p>", html_escape(msg))))
}

fn login_page(query: &str, client: &Client, csrf: &str, error: Option<&str>) -> Response {
    let err = error.map(|m| format!("<p class=\"err\">{}</p>", html_escape(m))).unwrap_or_default();
    let body = format!(
        "<h1>Sign in</h1><p>to continue to {name}</p>{err}\
         <form method=\"post\" action=\"/authorize?{q}\">\
         <input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">\
         <input name=\"username\" placeholder=\"Username\" autocomplete=\"username\" autofocus required>\
         <input name=\"password\" type=\"password\" placeholder=\"Password\" autocomplete=\"current-password\" required>\
         <button type=\"submit\">Sign in</button></form>",
        name = html_escape(&client.name),
        q = html_escape(query),
        csrf = html_escape(csrf),
    );
    Response::html(200, page("Sign in", &body))
}
