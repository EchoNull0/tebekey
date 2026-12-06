//! WebAuthn (passkeys): registration and authentication ceremonies.
//!
//! Scope: ES256 (P-256) and RS256 credentials, attestation "none", user verification
//! required, discoverable credentials. A passkey sign-in counts as a full
//! multi-factor login (possession + user verification), so it replaces the
//! password and the TOTP code.

use crate::cbor::{self, Cbor};
use crate::oidc::{Provider, Request, Response, cookie_value, error_page, login_form, page};
use crate::store::User;
use crate::util::*;
use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier};
use serde_json::{Value, json};

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;
pub const CHALLENGE_TTL: i64 = 120;
const MAX_CREDENTIAL_ID: usize = 1023;
const MAX_PASSKEYS_PER_USER: usize = 20;

// ---- pure verification ----

pub struct ClientData {
    pub typ: String,
    pub challenge: String,
    pub origin: String,
}

pub fn parse_client_data(json: &[u8]) -> Result<ClientData, String> {
    let v: Value =
        serde_json::from_slice(json).map_err(|_| "clientDataJSON is not JSON".to_string())?;
    let s = |k: &str| {
        v.get(k)
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or_else(|| format!("clientDataJSON has no {k}"))
    };
    if v.get("crossOrigin").and_then(Value::as_bool) == Some(true) {
        return Err("cross-origin requests are not accepted".into());
    }
    Ok(ClientData {
        typ: s("type")?,
        challenge: s("challenge")?,
        origin: s("origin")?,
    })
}

pub struct AuthData {
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
    pub credential: Option<(Vec<u8>, Cbor)>,
}

pub fn parse_auth_data(b: &[u8]) -> Result<AuthData, String> {
    if b.len() < 37 {
        return Err("authenticatorData is too short".into());
    }
    let flags = b[32];
    let mut a = AuthData {
        rp_id_hash: b[..32].try_into().unwrap(),
        flags,
        sign_count: u32::from_be_bytes(b[33..37].try_into().unwrap()),
        credential: None,
    };
    let mut pos = 37;
    if flags & FLAG_AT != 0 {
        if b.len() < pos + 18 {
            return Err("attested credential data is truncated".into());
        }
        pos += 16; // aaguid
        let id_len = u16::from_be_bytes([b[pos], b[pos + 1]]) as usize;
        pos += 2;
        if id_len == 0 || id_len > MAX_CREDENTIAL_ID || b.len() < pos + id_len {
            return Err("bad credential id length".into());
        }
        let id = b[pos..pos + id_len].to_vec();
        pos += id_len;
        let (key, used) =
            cbor::decode(&b[pos..]).map_err(|e| format!("credential public key: {e}"))?;
        pos += used;
        a.credential = Some((id, key));
    }
    if flags & FLAG_ED != 0 {
        let (_, used) = cbor::decode(&b[pos..]).map_err(|e| format!("extensions: {e}"))?;
        pos += used;
    }
    if pos != b.len() {
        return Err("unexpected bytes after authenticatorData".into());
    }
    Ok(a)
}

/// COSE_Key -> the form stored in the database: ES256 (P-256) as a SEC1 uncompressed
/// point (65 bytes, starts with 0x04), RS256 as a DER SubjectPublicKeyInfo (starts with 0x30).
pub fn cose_to_public_key(k: &Cbor) -> Result<Vec<u8>, String> {
    let int = |n: i64| k.get_int(n).and_then(Cbor::as_int);
    match (int(1), int(3)) {
        (Some(2), Some(-7)) if int(-1) == Some(1) => {
            let coord = |n: i64| {
                k.get_int(n)
                    .and_then(Cbor::as_bytes)
                    .filter(|b| b.len() == 32)
                    .ok_or("malformed public key coordinates")
            };
            let mut sec1 = vec![0x04];
            sec1.extend_from_slice(coord(-2)?);
            sec1.extend_from_slice(coord(-3)?);
            VerifyingKey::from_sec1_bytes(&sec1)
                .map_err(|_| "the public key is not on the curve".to_string())?;
            Ok(sec1)
        }
        (Some(3), Some(-257)) => {
            let n = k
                .get_int(-1)
                .and_then(Cbor::as_bytes)
                .filter(|b| (256..=512).contains(&b.len()) && b[0] != 0)
                .ok_or("RSA keys must have a 2048 to 4096 bit modulus")?;
            let e = k
                .get_int(-2)
                .and_then(Cbor::as_bytes)
                .filter(|e| *e == [0x01, 0x00, 0x01])
                .ok_or("only the public exponent 65537 is supported")?;
            let spki = rsa_spki(n, e);
            // must parse as a real key before it is stored
            use rsa::pkcs8::DecodePublicKey;
            rsa::PublicKey::from_public_key_der(&spki)
                .map_err(|_| "the public key is not a valid RSA key".to_string())?;
            Ok(spki)
        }
        _ => Err("only ES256 (P-256) and RS256 credentials are supported".into()),
    }
}

fn der(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match body.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(body);
    out
}

fn der_uint(v: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    if v[0] & 0x80 != 0 {
        body.push(0);
    }
    body.extend_from_slice(v);
    der(0x02, &body)
}

fn rsa_spki(n: &[u8], e: &[u8]) -> Vec<u8> {
    let alg = der(
        0x30,
        &[
            der(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
            ),
            vec![0x05, 0x00],
        ]
        .concat(),
    );
    let key = der(0x30, &[der_uint(n), der_uint(e)].concat());
    let mut bits = vec![0u8];
    bits.extend(key);
    der(0x30, &[alg, der(0x03, &bits)].concat())
}

fn check_common(
    rp_id: &str,
    origin: &str,
    expected_challenge: &str,
    cd: &ClientData,
    expected_type: &str,
    ad: &AuthData,
) -> Result<(), String> {
    if cd.typ != expected_type {
        return Err("wrong ceremony type".into());
    }
    if !ct_eq(cd.challenge.as_bytes(), expected_challenge.as_bytes()) {
        return Err("challenge mismatch".into());
    }
    if cd.origin != origin {
        return Err("origin mismatch".into());
    }
    if !ct_eq(&ad.rp_id_hash, &sha256(rp_id.as_bytes())) {
        return Err("relying party mismatch".into());
    }
    if ad.flags & FLAG_UP == 0 || ad.flags & FLAG_UV == 0 {
        return Err("user presence and user verification are required".into());
    }
    Ok(())
}

pub struct NewCredential {
    pub id: Vec<u8>,
    pub public_key: Vec<u8>,
    pub sign_count: u32,
}

pub fn verify_registration(
    rp_id: &str,
    origin: &str,
    challenge: &str,
    client_data_json: &[u8],
    attestation_object: &[u8],
) -> Result<NewCredential, String> {
    let cd = parse_client_data(client_data_json)?;
    let (att, used) =
        cbor::decode(attestation_object).map_err(|e| format!("attestationObject: {e}"))?;
    if used != attestation_object.len() {
        return Err("trailing bytes in attestationObject".into());
    }
    if att.get_text("fmt").and_then(Cbor::as_text) != Some("none") {
        return Err("only attestation \"none\" is supported".into());
    }
    let ad_bytes = att
        .get_text("authData")
        .and_then(Cbor::as_bytes)
        .ok_or("authData is missing")?;
    let ad = parse_auth_data(ad_bytes)?;
    check_common(rp_id, origin, challenge, &cd, "webauthn.create", &ad)?;
    let (id, key) = ad.credential.ok_or("no credential in the response")?;
    Ok(NewCredential {
        id,
        public_key: cose_to_public_key(&key)?,
        sign_count: ad.sign_count,
    })
}

/// Returns the new signature counter.
pub fn verify_assertion(
    rp_id: &str,
    origin: &str,
    challenge: &str,
    public_key: &[u8],
    client_data_json: &[u8],
    authenticator_data: &[u8],
    signature: &[u8],
) -> Result<u32, String> {
    let cd = parse_client_data(client_data_json)?;
    let ad = parse_auth_data(authenticator_data)?;
    check_common(rp_id, origin, challenge, &cd, "webauthn.get", &ad)?;
    let mut msg = authenticator_data.to_vec();
    msg.extend_from_slice(&sha256(client_data_json));
    if public_key.first() == Some(&0x30) {
        if !crate::jwt::verify_rsa_sha256(public_key, &msg, signature) {
            return Err("signature does not verify".into());
        }
    } else {
        let vk = VerifyingKey::from_sec1_bytes(public_key)
            .map_err(|_| "stored key is invalid".to_string())?;
        let sig = Signature::from_der(signature).map_err(|_| "malformed signature".to_string())?;
        vk.verify(&msg, &sig)
            .map_err(|_| "signature does not verify".to_string())?;
    }
    Ok(ad.sign_count)
}

// ---- HTTP side ----

fn json_response(status: u16, v: &Value) -> Response {
    Response::json(status, v)
}

fn json_error(status: u16, msg: &str) -> Response {
    json_response(status, &json!({ "error": msg }))
}

fn body_json(req: &Request) -> Option<Value> {
    serde_json::from_str(&req.body).ok()
}

fn str_of<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

impl Provider {
    fn rp_id(&self) -> String {
        let host = self
            .issuer
            .split("://")
            .nth(1)
            .unwrap_or("")
            .split('/')
            .next()
            .unwrap_or("");
        // strip the port, keep IPv6 brackets out of scope (WebAuthn needs a domain name)
        host.rsplit_once(':')
            .filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit()))
            .map(|(h, _)| h)
            .unwrap_or(host)
            .to_string()
    }

    fn origin(&self) -> String {
        let (scheme, rest) = self.issuer.split_once("://").unwrap_or(("https", ""));
        format!("{scheme}://{}", rest.split('/').next().unwrap_or(""))
    }

    pub(crate) fn static_js(&self) -> Response {
        let mut r = Response::new(
            200,
            "text/javascript; charset=utf-8",
            include_str!("../assets/webauthn.js"),
        );
        r.headers.retain(|(k, _)| k != "cache-control");
        r.headers
            .push(("cache-control".into(), "public, max-age=3600".into()));
        r.headers
            .push(("x-content-type-options".into(), "nosniff".into()));
        r
    }

    /// Public: starts a passkey sign-in (usernameless, discoverable credentials).
    pub(crate) fn webauthn_login_begin(&self) -> Response {
        let challenge = random_token();
        if self
            .db
            .create_challenge(&challenge, None, "login", self.now() + CHALLENGE_TTL)
            .is_err()
        {
            return json_error(429, "too many sign-ins in progress");
        }
        json_response(
            200,
            &json!({ "publicKey": { "challenge": challenge, "rpId": self.rp_id(), "timeout": 60000, "userVerification": "required" } }),
        )
    }

    /// Verifies the assertion JSON a browser produced; returns the user.
    pub(crate) fn passkey_login(&self, assertion_json: &str) -> Option<User> {
        let r = self.passkey_login_inner(assertion_json);
        if r.is_none() {
            self.audit("login.failed", "-", "passkey");
        }
        r
    }

    fn passkey_login_inner(&self, assertion_json: &str) -> Option<User> {
        let v: Value = serde_json::from_str(assertion_json).ok()?;
        let resp = v.get("response")?;
        let dec = |k: &str| b64_decode(str_of(resp, k));
        let (client_data, auth_data, sig) = (
            dec("clientDataJSON")?,
            dec("authenticatorData")?,
            dec("signature")?,
        );
        let cd = parse_client_data(&client_data).ok()?;
        let cred_id = str_of(&v, "id");
        // the challenge is consumed whether or not the rest checks out
        let owner = self
            .db
            .take_challenge(&cd.challenge, "login", self.now())
            .ok()
            .flatten()?;
        if owner.is_some() {
            return None;
        }
        let cred = self.db.passkey(cred_id).ok().flatten()?;
        let count = verify_assertion(
            &self.rp_id(),
            &self.origin(),
            &cd.challenge,
            &cred.public_key,
            &client_data,
            &auth_data,
            &sig,
        )
        .ok()?;
        // a counter that does not move forward may mean a cloned authenticator
        if (count != 0 || cred.sign_count != 0) && count <= cred.sign_count {
            return None;
        }
        if let Some(h) = resp.get("userHandle").and_then(Value::as_str)
            && b64_decode(h)? != cred.user_id.as_bytes()
        {
            return None;
        }
        let user = self
            .db
            .user_by_id(&cred.user_id)
            .ok()
            .flatten()
            .filter(|u| !u.disabled)?;
        self.db.passkey_used(cred_id, count, self.now()).ok()?;
        self.audit("login.ok", &user.username, "passkey");
        Some(user)
    }

    // ---- account page ----

    pub(crate) fn account(&self, req: &Request) -> Response {
        let now = self.now();
        if req.method == "POST" {
            return self.account_login(req);
        }
        let Some(session) = self.current_session(req, now) else {
            let csrf = random_token();
            return login_form("/account", &[], "your account", &csrf, None)
                .with_header("set-cookie", self.cookie("wk_csrf", &csrf, 600));
        };
        let Ok(Some(user)) = self
            .db
            .user_by_id(&session.user_id)
            .map(|u| u.filter(|u| !u.disabled))
        else {
            return error_page("The account is not available.");
        };
        let csrf = random_token();
        let keys = self.db.passkeys_of(&user.id).unwrap_or_default();
        let mut list = String::new();
        for k in &keys {
            list.push_str(&format!(
                "<li>{} <form method=\"post\" action=\"/account/passkey/delete\" style=\"display:inline\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\"><input type=\"hidden\" name=\"id\" value=\"{}\"><button type=\"submit\">Remove</button></form></li>",
                html_escape(&k.name),
                html_escape(&k.id)
            ));
        }
        if list.is_empty() {
            list.push_str("<li>No passkeys yet.</li>");
        }
        let has_totp = self.db.totp_secret(&user.id).ok().flatten().is_some();
        let q = parse_form(&req.query).unwrap_or_default();
        let say = |k: &str, class: &str| {
            q.iter()
                .find(|(n, _)| n == k)
                .map(|(_, v)| format!("<p class=\"{class}\">{}</p>", html_escape(v)))
                .unwrap_or_default()
        };
        let flash = format!("{}{}", say("msg", "ok"), say("err", "err"));
        let post = |action: &str, fields: &str, button: &str| {
            format!(
                "<form method=\"post\" action=\"{action}\"><input type=\"hidden\" name=\"csrf\" value=\"{csrf}\">{fields}<button type=\"submit\">{button}</button></form>"
            )
        };
        let pw = |name: &str, label: &str, auto: &str| {
            format!(
                "<input name=\"{name}\" type=\"password\" placeholder=\"{label}\" autocomplete=\"{auto}\" required>"
            )
        };
        let totp_section = if has_totp {
            post(
                "/account/totp/disable",
                &format!(
                    "{}<input name=\"code\" placeholder=\"Current 6-digit code\" inputmode=\"numeric\" autocomplete=\"one-time-code\" required>",
                    pw("current", "Current password", "current-password")
                ),
                "Remove the authenticator app",
            )
        } else {
            post(
                "/account/totp/start",
                &pw("current", "Current password", "current-password"),
                "Set up an authenticator app",
            )
        };
        let password_section = post(
            "/account/password",
            &format!(
                "{}{}{}",
                pw("current", "Current password", "current-password"),
                pw(
                    "new",
                    "New password (at least 10 characters)",
                    "new-password"
                ),
                pw("confirm", "New password again", "new-password")
            ),
            "Change password",
        );
        let signout_all = post("/account/signout-everywhere", "", "Sign out everywhere");
        let sessions_html = self.account_sessions_html(&user, req, &csrf);
        let body = format!(
            "<div id=\"account\" data-csrf=\"{csrf}\"><h1>{name}</h1><p>Signed in as {uname}. Second factor (authenticator app): {totp}.</p>{flash}\
             <h2>Password</h2>{password_section}\
             <h2>Authenticator app</h2>{totp_section}\
             <h2>Passkeys</h2><ul>{list}</ul>\
             <input id=\"passkey-name\" placeholder=\"Name (e.g. laptop)\" maxlength=\"64\">\
             <input id=\"passkey-password\" type=\"password\" placeholder=\"Current password\" autocomplete=\"current-password\">\
             <button type=\"button\" id=\"passkey-register\">Add a passkey</button><p id=\"passkey-msg\" class=\"err\"></p>\
             {sessions_html}{signout_all}<p><a href=\"/logout\">Sign out</a></p></div><script src=\"/static/webauthn.js\" defer></script>",
            name = html_escape(user.name.as_deref().unwrap_or(&user.username)),
            uname = html_escape(&user.username),
            totp = if has_totp { "on" } else { "off" },
        );
        Response::html(200, page("Account", &body))
            .with_header("set-cookie", self.cookie("wk_csrf", &csrf, 3600))
    }

    fn account_login(&self, req: &Request) -> Response {
        use crate::oidc::{LoginStep, code_form};
        let Some(form) = parse_form(&req.body) else {
            return error_page("The form is malformed.");
        };
        let field = |n: &str| {
            form.iter()
                .find(|(k, _)| k == n)
                .map(|(_, v)| v.clone())
                .unwrap_or_default()
        };
        let cookie_csrf = cookie_value(req.cookie.as_deref(), "wk_csrf").unwrap_or_default();
        if cookie_csrf.is_empty() || !ct_eq(cookie_csrf.as_bytes(), field("csrf").as_bytes()) {
            return error_page("The form expired. Go back and try again.");
        }
        let new_csrf = random_token();
        let user = match self.process_login(&field, req.client_ip.as_deref()) {
            LoginStep::Done(u) => u,
            LoginStep::Retry(m) => {
                return login_form("/account", &[], "your account", &new_csrf, Some(&m))
                    .with_header("set-cookie", self.cookie("wk_csrf", &new_csrf, 600));
            }
            LoginStep::NeedCode { token, msg } => {
                return code_form(
                    "/account",
                    &[],
                    "your account",
                    &new_csrf,
                    &token,
                    msg.as_deref(),
                )
                .with_header("set-cookie", self.cookie("wk_csrf", &new_csrf, 600));
            }
        };
        let now = self.now();
        let token = random_token();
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
            return error_page("Server error.");
        }
        Response::redirect(303, "/account")
            .with_header(
                "set-cookie",
                self.cookie("wk_session", &token, self.lifetimes.session),
            )
            .with_header("set-cookie", self.cookie("wk_csrf", "", 0))
    }

    /// Session user + CSRF check shared by the three account actions.
    fn account_user(&self, req: &Request, csrf: &str) -> Result<User, Response> {
        let cookie_csrf = cookie_value(req.cookie.as_deref(), "wk_csrf").unwrap_or_default();
        if cookie_csrf.is_empty() || !ct_eq(cookie_csrf.as_bytes(), csrf.as_bytes()) {
            return Err(json_error(403, "the page expired; reload it"));
        }
        let session = self
            .current_session(req, self.now())
            .ok_or_else(|| json_error(401, "not signed in"))?;
        self.db
            .user_by_id(&session.user_id)
            .ok()
            .flatten()
            .filter(|u| !u.disabled)
            .ok_or_else(|| json_error(401, "not signed in"))
    }

    pub(crate) fn passkey_register_begin(&self, req: &Request) -> Response {
        let Some(v) = body_json(req) else {
            return json_error(400, "bad request");
        };
        let user = match self.account_user(req, str_of(&v, "csrf")) {
            Ok(u) => u,
            Err(r) => return r,
        };
        // Adding a credential is sensitive: a stolen session alone is not enough.
        if self.locked_out(&user.username, self.now())
            || !crate::auth::verify_password(str_of(&v, "password"), Some(&user.password_hash))
        {
            self.record_failure(&user.username, self.now());
            return json_error(403, "wrong password");
        }
        let existing = self.db.passkeys_of(&user.id).unwrap_or_default();
        if existing.len() >= MAX_PASSKEYS_PER_USER {
            return json_error(400, "too many passkeys");
        }
        let challenge = random_token();
        if self
            .db
            .create_challenge(
                &challenge,
                Some(&user.id),
                "register",
                self.now() + CHALLENGE_TTL,
            )
            .is_err()
        {
            return json_error(429, "too many requests");
        }
        json_response(
            200,
            &json!({ "publicKey": {
                "rp": { "id": self.rp_id(), "name": "Tebekey" },
                "user": { "id": b64(user.id.as_bytes()), "name": user.username, "displayName": user.name.clone().unwrap_or(user.username.clone()) },
                "challenge": challenge,
                "pubKeyCredParams": [{ "type": "public-key", "alg": -7 }, { "type": "public-key", "alg": -257 }],
                "timeout": 60000, "attestation": "none",
                "authenticatorSelection": { "residentKey": "required", "requireResidentKey": true, "userVerification": "required" },
                "excludeCredentials": existing.iter().map(|k| json!({ "type": "public-key", "id": k.id })).collect::<Vec<_>>(),
            } }),
        )
    }

    pub(crate) fn passkey_register_finish(&self, req: &Request) -> Response {
        let Some(v) = body_json(req) else {
            return json_error(400, "bad request");
        };
        let user = match self.account_user(req, str_of(&v, "csrf")) {
            Ok(u) => u,
            Err(r) => return r,
        };
        let Some(resp) = v.get("credential").and_then(|c| c.get("response")) else {
            return json_error(400, "bad request");
        };
        let (Some(cd_bytes), Some(att)) = (
            b64_decode(str_of(resp, "clientDataJSON")),
            b64_decode(str_of(resp, "attestationObject")),
        ) else {
            return json_error(400, "bad request");
        };
        let Ok(cd) = parse_client_data(&cd_bytes) else {
            return json_error(400, "bad client data");
        };
        match self
            .db
            .take_challenge(&cd.challenge, "register", self.now())
        {
            Ok(Some(Some(owner))) if owner == user.id => {}
            _ => return json_error(400, "the challenge is unknown or expired"),
        }
        let reg = match verify_registration(
            &self.rp_id(),
            &self.origin(),
            &cd.challenge,
            &cd_bytes,
            &att,
        ) {
            Ok(r) => r,
            Err(e) => return json_error(400, &e),
        };
        let name: String = str_of(&v, "name")
            .chars()
            .filter(|c| !c.is_control())
            .take(64)
            .collect();
        let name = if name.trim().is_empty() {
            "Passkey".to_string()
        } else {
            name
        };
        match self.db.add_passkey(
            &b64(&reg.id),
            &user.id,
            &reg.public_key,
            reg.sign_count,
            &name,
            self.now(),
        ) {
            Ok(()) => {
                self.audit("passkey.added", &user.username, "");
                json_response(200, &json!({ "ok": true }))
            }
            Err(_) => json_error(409, "that passkey is already registered"),
        }
    }

    pub(crate) fn passkey_delete(&self, req: &Request) -> Response {
        let Some(form) = parse_form(&req.body) else {
            return error_page("The form is malformed.");
        };
        let field = |n: &str| {
            form.iter()
                .find(|(k, _)| k == n)
                .map(|(_, v)| v.as_str())
                .unwrap_or("")
        };
        let user = match self.account_user(req, field("csrf")) {
            Ok(u) => u,
            Err(_) => {
                return error_page(
                    "The page expired or you are signed out. Go back and try again.",
                );
            }
        };
        if self
            .db
            .delete_passkey(&user.id, field("id"))
            .unwrap_or(false)
        {
            self.audit("passkey.removed", &user.username, "");
        }
        Response::redirect(303, "/account")
    }
}
