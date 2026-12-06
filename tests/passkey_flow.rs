#![allow(clippy::type_complexity)]
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use serde_json::{Value, json};
use tebekey::auth::hash_password;
use tebekey::oidc::*;
use tebekey::store::Db;
use tebekey::util::*;

const ISS: &str = "https://id.example.test";
const RP: &str = "id.example.test";

fn setup() -> Provider {
    let db = Db::open_memory().unwrap();
    db.create_user(
        "id-alice",
        "alice",
        &hash_password("correct horse").unwrap(),
        Some("a@example.test"),
        Some("Alice"),
        0,
    )
    .unwrap();
    db.create_user(
        "id-bob",
        "bob",
        &hash_password("bobs password").unwrap(),
        None,
        None,
        0,
    )
    .unwrap();
    Provider::new(db, ISS).unwrap()
}

// ---- a software authenticator (independent encoding code, test only) ----

fn cbor_bytes(b: &[u8]) -> Vec<u8> {
    let mut v = head(2, b.len());
    v.extend_from_slice(b);
    v
}
fn cbor_text(t: &str) -> Vec<u8> {
    let mut v = head(3, t.len());
    v.extend_from_slice(t.as_bytes());
    v
}
fn cbor_int(i: i64) -> Vec<u8> {
    if i >= 0 {
        head(0, i as usize)
    } else {
        head(1, (-1 - i) as usize)
    }
}
fn head(major: u8, n: usize) -> Vec<u8> {
    let m = major << 5;
    if n < 24 {
        vec![m | n as u8]
    } else if n < 256 {
        vec![m | 24, n as u8]
    } else {
        vec![m | 25, (n >> 8) as u8, n as u8]
    }
}
fn cbor_map(pairs: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<u8> {
    let mut v = head(5, pairs.len());
    for (k, val) in pairs {
        v.extend(k);
        v.extend(val);
    }
    v
}

struct Authenticator {
    key: SigningKey,
    rsa: Option<tebekey::jwt::SigningKeyPair>,
    id: Vec<u8>,
    counter: u32,
}

impl Authenticator {
    fn new(seed: u8) -> Self {
        let mut bytes = [seed; 32];
        bytes[0] = 1;
        Authenticator {
            key: SigningKey::from_slice(&bytes).unwrap(),
            rsa: None,
            id: vec![seed; 16],
            counter: 0,
        }
    }

    /// An authenticator whose credential is RS256.
    fn new_rsa(seed: u8) -> Self {
        let mut a = Self::new(seed);
        a.rsa = Some(tebekey::jwt::SigningKeyPair::generate("rsa".into()));
        a
    }

    fn cose_key(&self) -> Vec<u8> {
        if let Some(k) = &self.rsa {
            let jwk = k.jwk();
            let part = |n: &str| b64_decode(jwk[n].as_str().unwrap()).unwrap();
            return cbor_map(vec![
                (cbor_int(1), cbor_int(3)),
                (cbor_int(3), cbor_int(-257)),
                (cbor_int(-1), cbor_bytes(&part("n"))),
                (cbor_int(-2), cbor_bytes(&part("e"))),
            ]);
        }
        let point = self.key.verifying_key().to_sec1_point(false);
        cbor_map(vec![
            (cbor_int(1), cbor_int(2)),
            (cbor_int(3), cbor_int(-7)),
            (cbor_int(-1), cbor_int(1)),
            (cbor_int(-2), cbor_bytes(point.x().unwrap())),
            (cbor_int(-3), cbor_bytes(point.y().unwrap())),
        ])
    }

    fn client_data(typ: &str, challenge: &str, origin: &str) -> Vec<u8> {
        json!({ "type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false })
            .to_string()
            .into_bytes()
    }

    fn register_with(
        &self,
        challenge: &str,
        origin: &str,
        rp: &str,
        flags: u8,
    ) -> (Vec<u8>, Vec<u8>) {
        let mut ad = sha256(rp.as_bytes()).to_vec();
        ad.push(flags);
        ad.extend_from_slice(&self.counter.to_be_bytes());
        ad.extend_from_slice(&[0u8; 16]);
        ad.extend_from_slice(&(self.id.len() as u16).to_be_bytes());
        ad.extend_from_slice(&self.id);
        ad.extend(self.cose_key());
        let att = cbor_map(vec![
            (cbor_text("fmt"), cbor_text("none")),
            (cbor_text("attStmt"), cbor_map(vec![])),
            (cbor_text("authData"), cbor_bytes(&ad)),
        ]);
        (Self::client_data("webauthn.create", challenge, origin), att)
    }

    fn register(&self, challenge: &str) -> (Vec<u8>, Vec<u8>) {
        self.register_with(challenge, ISS, RP, 0x45)
    }

    fn assert_with(
        &mut self,
        challenge: &str,
        origin: &str,
        rp: &str,
        flags: u8,
        counter: Option<u32>,
        signer: Option<&SigningKey>,
    ) -> Value {
        self.counter = counter.unwrap_or(self.counter + 1);
        let mut ad = sha256(rp.as_bytes()).to_vec();
        ad.push(flags);
        ad.extend_from_slice(&self.counter.to_be_bytes());
        let cd = Self::client_data("webauthn.get", challenge, origin);
        let mut msg = ad.clone();
        msg.extend_from_slice(&sha256(&cd));
        let sig_bytes = match &self.rsa {
            Some(k) => k.sign_bytes(&msg),
            None => {
                let sig: Signature = signer.unwrap_or(&self.key).sign(&msg);
                sig.to_der().as_bytes().to_vec()
            }
        };
        json!({ "id": b64(&self.id), "type": "public-key", "response": {
            "clientDataJSON": b64(&cd), "authenticatorData": b64(&ad), "signature": b64(&sig_bytes), "userHandle": b64(b"id-alice") } })
    }

    fn assert(&mut self, challenge: &str) -> Value {
        self.assert_with(challenge, ISS, RP, 0x05, None, None)
    }
}

// ---- plumbing ----

fn req(method: &str, path: &str, cookie: Option<&str>, body: &str) -> Request {
    Request {
        client_ip: None,
        method: method.into(),
        path: path.into(),
        query: String::new(),
        cookie: cookie.map(Into::into),
        authorization: None,
        content_type: Some("application/x-www-form-urlencoded".into()),
        body: body.into(),
    }
}
fn body(r: &Response) -> String {
    String::from_utf8_lossy(&r.body).to_string()
}
fn jbody(r: &Response) -> Value {
    serde_json::from_slice(&r.body).unwrap_or(Value::Null)
}
fn cookie_of(r: &Response, name: &str) -> Option<String> {
    r.headers
        .iter()
        .filter(|(k, _)| k == "set-cookie")
        .find_map(|(_, v)| {
            v.split(';')
                .next()
                .unwrap()
                .strip_prefix(&format!("{name}="))
                .map(str::to_string)
        })
}
fn attr_of(html: &str, name: &str) -> String {
    let key = format!("{name}=\"");
    let i = html.find(&key).unwrap() + key.len();
    html[i..i + html[i..].find('"').unwrap()].to_string()
}

/// Password login through /account; returns the session cookie value.
fn password_login(p: &Provider, user: &str, pw: &str) -> String {
    let page = p.handle(&req("GET", "/account", None, ""));
    let csrf = attr_of(&body(&page), "name=\"csrf\" value");
    let r = p.handle(&req(
        "POST",
        "/account",
        Some(&format!("wk_csrf={csrf}")),
        &format!(
            "csrf={csrf}&username={user}&password={}",
            percent_encode(pw)
        ),
    ));
    assert_eq!(r.status, 303, "{}", body(&r));
    cookie_of(&r, "wk_session").unwrap()
}

struct Account {
    session: String,
    csrf: String,
}

fn account(p: &Provider, session: &str) -> Account {
    let r = p.handle(&req(
        "GET",
        "/account",
        Some(&format!("wk_session={session}")),
        "",
    ));
    assert_eq!(r.status, 200);
    Account {
        session: session.into(),
        csrf: cookie_of(&r, "wk_csrf").unwrap(),
    }
}

fn api(p: &Provider, a: &Account, path: &str, v: Value) -> Response {
    p.handle(&req(
        "POST",
        path,
        Some(&format!("wk_session={}; wk_csrf={}", a.session, a.csrf)),
        &v.to_string(),
    ))
}

fn begin(p: &Provider, a: &Account, password: &str) -> Response {
    api(
        p,
        a,
        "/account/passkey/begin",
        json!({ "csrf": a.csrf, "password": password }),
    )
}

fn finish(p: &Provider, a: &Account, name: &str, cd: &[u8], att: &[u8]) -> Response {
    api(
        p,
        a,
        "/account/passkey/finish",
        json!({ "csrf": a.csrf, "name": name, "credential": { "id": "x", "type": "public-key", "response": { "clientDataJSON": b64(cd), "attestationObject": b64(att) } } }),
    )
}

fn challenge_of(r: &Response) -> String {
    jbody(r)["publicKey"]["challenge"]
        .as_str()
        .unwrap()
        .to_string()
}

fn register_passkey(p: &Provider, a: &Account, auth: &Authenticator) {
    let ch = challenge_of(&begin(p, a, "correct horse"));
    let (cd, att) = auth.register(&ch);
    let r = finish(p, a, "my laptop", &cd, &att);
    assert_eq!(r.status, 200, "{}", body(&r));
}

/// Signs in with a passkey assertion through the /account form.
fn passkey_signin(p: &Provider, assertion: &Value) -> Response {
    let page = p.handle(&req("GET", "/account", None, ""));
    let csrf = attr_of(&body(&page), "name=\"csrf\" value");
    p.handle(&req(
        "POST",
        "/account",
        Some(&format!("wk_csrf={csrf}")),
        &format!(
            "csrf={csrf}&passkey={}",
            percent_encode(&assertion.to_string())
        ),
    ))
}

fn login_challenge(p: &Provider) -> String {
    challenge_of(&p.handle(&req("POST", "/webauthn/login/begin", None, "")))
}

// ---- tests ----

#[test]
fn register_list_login_delete() {
    let p = setup();
    let mut auth = Authenticator::new(7);
    let a = account(&p, &password_login(&p, "alice", "correct horse"));
    let opts = jbody(&begin(&p, &a, "correct horse"));
    assert_eq!(opts["publicKey"]["rp"]["id"], RP);
    assert_eq!(opts["publicKey"]["attestation"], "none");
    assert_eq!(
        opts["publicKey"]["authenticatorSelection"]["userVerification"],
        "required"
    );
    assert_eq!(opts["publicKey"]["pubKeyCredParams"][0]["alg"], -7);
    assert_eq!(
        b64_decode(opts["publicKey"]["user"]["id"].as_str().unwrap()).unwrap(),
        b"id-alice"
    );
    register_passkey(&p, &a, &auth);
    let page = p.handle(&req(
        "GET",
        "/account",
        Some(&format!("wk_session={}", a.session)),
        "",
    ));
    assert!(body(&page).contains("my laptop"));
    // the same authenticator cannot be registered twice
    let ch = challenge_of(&begin(&p, &a, "correct horse"));
    let (cd, att) = auth.register(&ch);
    assert_eq!(finish(&p, &a, "again", &cd, &att).status, 409);

    // sign in with the passkey: no password, a session and a normal page afterwards
    let r = passkey_signin(&p, &auth.assert(&login_challenge(&p)));
    assert_eq!(r.status, 303, "{}", body(&r));
    let s = cookie_of(&r, "wk_session").unwrap();
    assert_eq!(
        p.handle(&req(
            "GET",
            "/account",
            Some(&format!("wk_session={s}")),
            ""
        ))
        .status,
        200
    );
    // delete it
    let page = p.handle(&req(
        "GET",
        "/account",
        Some(&format!("wk_session={s}")),
        "",
    ));
    let csrf = cookie_of(&page, "wk_csrf").unwrap();
    let id = b64(&auth.id);
    let r = p.handle(&req(
        "POST",
        "/account/passkey/delete",
        Some(&format!("wk_session={s}; wk_csrf={csrf}")),
        &format!("csrf={csrf}&id={id}"),
    ));
    assert_eq!(r.status, 303);
    assert!(p.db.passkeys_of("id-alice").unwrap().is_empty());
    assert_eq!(
        passkey_signin(&p, &auth.assert(&login_challenge(&p))).status,
        200,
        "a removed passkey no longer works"
    );
}

#[test]
fn registration_needs_session_csrf_and_password() {
    let p = setup();
    let a = account(&p, &password_login(&p, "alice", "correct horse"));
    assert_eq!(begin(&p, &a, "wrong").status, 403);
    // no session
    let anon = Account {
        session: "nope".into(),
        csrf: "c".into(),
    };
    assert_eq!(begin(&p, &anon, "correct horse").status, 401);
    // csrf mismatch
    let bad = Account {
        session: a.session.clone(),
        csrf: a.csrf.clone(),
    };
    let r = p.handle(&req(
        "POST",
        "/account/passkey/begin",
        Some(&format!("wk_session={}; wk_csrf={}", bad.session, bad.csrf)),
        &json!({ "csrf": "other", "password": "correct horse" }).to_string(),
    ));
    assert_eq!(r.status, 403);
    // a challenge issued to alice cannot be used from bob's session
    let ch = challenge_of(&begin(&p, &a, "correct horse"));
    let b = account(&p, &password_login(&p, "bob", "bobs password"));
    let (cd, att) = Authenticator::new(9).register(&ch);
    assert_eq!(finish(&p, &b, "x", &cd, &att).status, 400);
}

#[test]
fn registration_checks() {
    let p = setup();
    let a = account(&p, &password_login(&p, "alice", "correct horse"));
    let auth = Authenticator::new(3);
    let try_with = |f: &dyn Fn(&str) -> (Vec<u8>, Vec<u8>)| {
        let ch = challenge_of(&begin(&p, &a, "correct horse"));
        let (cd, att) = f(&ch);
        finish(&p, &a, "x", &cd, &att).status
    };
    assert_eq!(
        try_with(&|ch| auth.register_with(ch, "https://evil.example.test", RP, 0x45)),
        400,
        "wrong origin"
    );
    assert_eq!(
        try_with(&|ch| auth.register_with(ch, ISS, "evil.example.test", 0x45)),
        400,
        "wrong rp id"
    );
    assert_eq!(
        try_with(&|ch| auth.register_with(ch, ISS, RP, 0x41)),
        400,
        "no user verification"
    );
    assert_eq!(
        try_with(&|ch| auth.register_with(ch, ISS, RP, 0x44)),
        400,
        "no user presence"
    );
    assert_eq!(
        try_with(&|ch| auth.register_with(ch, ISS, RP, 0x05)),
        400,
        "no attested credential data"
    );
    assert_eq!(
        try_with(&|_| auth.register("some-other-challenge")),
        400,
        "unknown challenge"
    );
    // attestation formats other than "none" are refused
    assert_eq!(
        try_with(&|ch| {
            let (cd, att) = auth.register(ch);
            (
                cd,
                String::from_utf8_lossy(&att)
                    .replace("none", "tpm ")
                    .into_bytes(),
            )
        }),
        400
    );
    // a challenge works once
    let ch = challenge_of(&begin(&p, &a, "correct horse"));
    let (cd, att) = auth.register(&ch);
    assert_eq!(finish(&p, &a, "ok", &cd, &att).status, 200);
    assert_eq!(finish(&p, &a, "replay", &cd, &att).status, 400);
    // and expires
    let ch = challenge_of(&begin(&p, &a, "correct horse"));
    p.advance_clock(tebekey::webauthn::CHALLENGE_TTL + 1);
    let (cd, att) = Authenticator::new(4).register(&ch);
    assert_eq!(finish(&p, &a, "late", &cd, &att).status, 400);
}

#[test]
fn assertion_checks() {
    let p = setup();
    let mut auth = Authenticator::new(5);
    register_passkey(
        &p,
        &account(&p, &password_login(&p, "alice", "correct horse")),
        &auth,
    );
    let fails = |p: &Provider, v: Value| {
        let r = passkey_signin(p, &v);
        assert_eq!(r.status, 200);
        assert!(cookie_of(&r, "wk_session").is_none());
        assert!(body(&r).contains("not accepted"));
    };
    let other = SigningKey::from_slice(&[9u8; 32]).unwrap();
    fails(
        &p,
        auth.assert_with(
            &login_challenge(&p),
            "https://evil.example.test",
            RP,
            0x05,
            None,
            None,
        ),
    ); // origin
    fails(
        &p,
        auth.assert_with(
            &login_challenge(&p),
            ISS,
            "evil.example.test",
            0x05,
            None,
            None,
        ),
    ); // rp id
    fails(
        &p,
        auth.assert_with(&login_challenge(&p), ISS, RP, 0x01, None, None),
    ); // no UV
    fails(
        &p,
        auth.assert_with(&login_challenge(&p), ISS, RP, 0x05, None, Some(&other)),
    ); // wrong key
    fails(&p, auth.assert("never-issued")); // unknown challenge
    // registration challenges cannot be used to sign in
    let a = account(&p, &password_login(&p, "alice", "correct horse"));
    let reg_ch = challenge_of(&begin(&p, &a, "correct horse"));
    fails(&p, auth.assert(&reg_ch));
    // a valid assertion works, and only once
    let ch = login_challenge(&p);
    let good = auth.assert_with(&ch, ISS, RP, 0x05, Some(100), None);
    assert_eq!(passkey_signin(&p, &good).status, 303);
    fails(&p, good);
    // counters must move forward (cloned authenticator)
    fails(
        &p,
        auth.assert_with(&login_challenge(&p), ISS, RP, 0x05, Some(100), None),
    );
    fails(
        &p,
        auth.assert_with(&login_challenge(&p), ISS, RP, 0x05, Some(5), None),
    );
    assert_eq!(
        passkey_signin(
            &p,
            &auth.assert_with(&login_challenge(&p), ISS, RP, 0x05, Some(101), None)
        )
        .status,
        303
    );
    // wrong user handle
    let mut v = auth.assert_with(&login_challenge(&p), ISS, RP, 0x05, Some(102), None);
    v["response"]["userHandle"] = json!(b64(b"id-bob"));
    fails(&p, v);
    // expired challenge
    let ch = login_challenge(&p);
    p.advance_clock(tebekey::webauthn::CHALLENGE_TTL + 1);
    fails(&p, auth.assert_with(&ch, ISS, RP, 0x05, Some(103), None));
    // tampered client data
    let mut v = auth.assert_with(&login_challenge(&p), ISS, RP, 0x05, Some(104), None);
    let cd =
        String::from_utf8(b64_decode(v["response"]["clientDataJSON"].as_str().unwrap()).unwrap())
            .unwrap()
            .replace("false", "true");
    v["response"]["clientDataJSON"] = json!(b64(cd.as_bytes()));
    fails(&p, v);
    // disabled users cannot sign in with a passkey
    p.db.set_disabled("alice", true).unwrap();
    fails(
        &p,
        auth.assert_with(&login_challenge(&p), ISS, RP, 0x05, Some(105), None),
    );
}

#[test]
fn passkey_replaces_password_and_second_factor() {
    let p = setup();
    let mut auth = Authenticator::new(6);
    register_passkey(
        &p,
        &account(&p, &password_login(&p, "alice", "correct horse")),
        &auth,
    );
    p.db.set_totp("alice", &[1u8; 20], 0).unwrap();
    // the password alone now stops at the code page ...
    let page = p.handle(&req("GET", "/account", None, ""));
    let csrf = attr_of(&body(&page), "name=\"csrf\" value");
    let r = p.handle(&req(
        "POST",
        "/account",
        Some(&format!("wk_csrf={csrf}")),
        &format!(
            "csrf={csrf}&username=alice&password={}",
            percent_encode("correct horse")
        ),
    ));
    assert!(body(&r).contains("name=\"code\""));
    // ... while the passkey (possession + user verification) is enough
    assert_eq!(
        passkey_signin(&p, &auth.assert(&login_challenge(&p))).status,
        303
    );
}

#[test]
fn passkey_login_through_oidc_authorize() {
    let p = setup();
    let mut auth = Authenticator::new(8);
    register_passkey(
        &p,
        &account(&p, &password_login(&p, "alice", "correct horse")),
        &auth,
    );
    p.db.create_client(
        &tebekey::store::Client {
            client_id: "spa".into(),
            secret_hash: None,
            name: "SPA".into(),
            redirect_uris: vec!["https://app.example.test/cb".into()],
            post_logout_uris: vec![],
        },
        0,
    )
    .unwrap();
    let c = b64(&sha256(b"v"));
    let q = format!(
        "client_id=spa&redirect_uri={}&response_type=code&scope=openid&code_challenge={c}&code_challenge_method=S256",
        percent_encode("https://app.example.test/cb")
    );
    let page = p.handle(&Request {
        client_ip: None,
        method: "GET".into(),
        path: "/authorize".into(),
        query: q.clone(),
        cookie: None,
        authorization: None,
        content_type: None,
        body: String::new(),
    });
    let html = body(&page);
    assert!(html.contains("id=\"passkey-login\""));
    assert!(html.contains("/static/webauthn.js"));
    assert!(
        page.header("content-security-policy")
            .unwrap()
            .contains("script-src 'self'")
    );
    let csrf = attr_of(&html, "name=\"csrf\" value");
    let r = p.handle(&Request {
        client_ip: None,
        method: "POST".into(),
        path: "/authorize".into(),
        query: q,
        cookie: Some(format!("wk_csrf={csrf}")),
        authorization: None,
        content_type: Some("application/x-www-form-urlencoded".into()),
        body: format!(
            "csrf={csrf}&passkey={}",
            percent_encode(&auth.assert(&login_challenge(&p)).to_string())
        ),
    });
    assert_eq!(r.status, 303);
    assert!(r.header("location").unwrap().contains("code="));
}

#[test]
fn static_script_and_limits() {
    let p = setup();
    let r = p.handle(&req("GET", "/static/webauthn.js", None, ""));
    assert_eq!(r.status, 200);
    assert!(
        r.header("content-type")
            .unwrap()
            .starts_with("text/javascript")
    );
    assert!(body(&r).contains("navigator.credentials"));
    // the public challenge endpoint cannot be used to fill the table forever
    for _ in 0..10_000 {
        p.db.create_challenge(&random_token(), None, "login", p.now() + 100)
            .unwrap();
    }
    assert_eq!(
        p.handle(&req("POST", "/webauthn/login/begin", None, ""))
            .status,
        429
    );
    p.advance_clock(200);
    p.db.purge_expired(p.now()).unwrap();
    assert_eq!(
        p.handle(&req("POST", "/webauthn/login/begin", None, ""))
            .status,
        200
    );
}

#[test]
fn parsers_survive_garbage() {
    let mut x: u64 = 0x1234_5678_dead_beef;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let auth = Authenticator::new(1);
    let (cd, att) = auth.register("ch");
    for _ in 0..30_000 {
        let mut a = att.clone();
        let mut c = cd.clone();
        for _ in 0..(next() % 4) {
            let i = (next() as usize) % a.len();
            a[i] = next() as u8;
        }
        if next() % 3 == 0 {
            let cut = (next() as usize) % a.len();
            a.truncate(cut);
        }
        if next() % 5 == 0 {
            let i = (next() as usize) % c.len();
            c[i] = next() as u8;
        }
        let _ = tebekey::webauthn::verify_registration(RP, ISS, "ch", &c, &a);
        let junk: Vec<u8> = (0..(next() % 120)).map(|_| next() as u8).collect();
        let _ = tebekey::webauthn::parse_auth_data(&junk);
        let _ = tebekey::webauthn::verify_assertion(RP, ISS, "ch", &junk, &c, &junk, &junk);
    }
    // sanity: the unmodified registration verifies
    assert!(tebekey::webauthn::verify_registration(RP, ISS, "ch", &cd, &att).is_ok());
}

#[test]
fn rs256_passkey_registers_and_signs_in() {
    let p = setup();
    let mut auth = Authenticator::new_rsa(9);
    let a = account(&p, &password_login(&p, "alice", "correct horse"));
    let opts = jbody(&begin(&p, &a, "correct horse"));
    let algs: Vec<i64> = opts["publicKey"]["pubKeyCredParams"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["alg"].as_i64().unwrap())
        .collect();
    assert_eq!(algs, vec![-7, -257]);
    register_passkey(&p, &a, &auth);
    let stored = p.db.passkeys_of("id-alice").unwrap();
    assert_eq!(stored.len(), 1);
    // a good assertion signs in
    let r = passkey_signin(&p, &auth.assert(&login_challenge(&p)));
    assert_eq!(r.status, 303, "{}", body(&r));
    // a signature from another RSA key, or a tampered one, does not
    let other = tebekey::jwt::SigningKeyPair::generate("other".into());
    let mut forged = auth.assert(&login_challenge(&p));
    let ad = b64_decode(forged["response"]["authenticatorData"].as_str().unwrap()).unwrap();
    let cd = b64_decode(forged["response"]["clientDataJSON"].as_str().unwrap()).unwrap();
    let mut msg = ad;
    msg.extend_from_slice(&sha256(&cd));
    forged["response"]["signature"] = json!(b64(&other.sign_bytes(&msg)));
    assert_eq!(passkey_signin(&p, &forged).status, 200);
    let mut bad = auth.assert(&login_challenge(&p));
    let mut sig = b64_decode(bad["response"]["signature"].as_str().unwrap()).unwrap();
    sig[10] ^= 1;
    bad["response"]["signature"] = json!(b64(&sig));
    assert_eq!(passkey_signin(&p, &bad).status, 200);
    // an ES256 passkey still works next to it
    let mut es = Authenticator::new(3);
    register_passkey(&p, &a, &es);
    assert_eq!(
        passkey_signin(&p, &es.assert(&login_challenge(&p))).status,
        303
    );
}

#[test]
fn rsa_key_requirements() {
    let p = setup();
    let a = account(&p, &password_login(&p, "alice", "correct horse"));
    // a 1024-bit-sized modulus and an odd exponent are refused
    for (n, e) in [
        (vec![0xC3u8; 128], vec![1u8, 0, 1]),
        (vec![0xC3u8; 256], vec![3u8]),
    ] {
        let key = cbor_map(vec![
            (cbor_int(1), cbor_int(3)),
            (cbor_int(3), cbor_int(-257)),
            (cbor_int(-1), cbor_bytes(&n)),
            (cbor_int(-2), cbor_bytes(&e)),
        ]);
        let ch = challenge_of(&begin(&p, &a, "correct horse"));
        let mut ad = sha256(RP.as_bytes()).to_vec();
        ad.push(0x45);
        ad.extend_from_slice(&0u32.to_be_bytes());
        ad.extend_from_slice(&[0u8; 16]);
        ad.extend_from_slice(&16u16.to_be_bytes());
        ad.extend_from_slice(&[5u8; 16]);
        ad.extend(key);
        let att = cbor_map(vec![
            (cbor_text("fmt"), cbor_text("none")),
            (cbor_text("attStmt"), cbor_map(vec![])),
            (cbor_text("authData"), cbor_bytes(&ad)),
        ]);
        let cd = Authenticator::client_data("webauthn.create", &ch, ISS);
        assert_eq!(finish(&p, &a, "weak", &cd, &att).status, 400);
    }
    assert!(p.db.passkeys_of("id-alice").unwrap().is_empty());
}
