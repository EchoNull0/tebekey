use std::sync::Arc;
use tebekey::auth::hash_password;
use tebekey::ber::*;
use tebekey::ldap::{Directory, Outcome, Session};
use tebekey::oidc::*;
use tebekey::store::{Client, Db, ServiceProvider};
use tebekey::totp::{code_for_step, step_at};
use tebekey::util::*;

const ISS: &str = "https://id.example.test";
const CB: &str = "https://app.example.test/cb";
const SECRET: [u8; 20] = [7u8; 20];

fn setup() -> Provider {
    let db = Db::open_memory().unwrap();
    db.create_user(
        "id-alice",
        "alice",
        &hash_password("correct horse").unwrap(),
        Some("a@example.test"),
        None,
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
    db.create_client(
        &Client {
            client_id: "spa".into(),
            secret_hash: None,
            name: "SPA".into(),
            redirect_uris: vec![CB.into()],
            post_logout_uris: vec![],
        },
        0,
    )
    .unwrap();
    db.create_sp(
        &ServiceProvider {
            entity_id: "https://sp.example.test/m".into(),
            name: "SP".into(),
            acs_urls: vec!["https://sp.example.test/acs".into()],
            name_id: "persistent".into(),
            sign: "assertion".into(),
        },
        0,
    )
    .unwrap();
    assert!(db.set_totp("alice", &SECRET, 0).unwrap());
    Provider::new(db, ISS).unwrap()
}

fn code(p: &Provider) -> String {
    code_for_step(&SECRET, step_at(p.now()))
}

fn get(path: &str, query: &str) -> Request {
    Request {
        client_ip: None,
        method: "GET".into(),
        path: path.into(),
        query: query.into(),
        cookie: None,
        authorization: None,
        content_type: None,
        body: String::new(),
    }
}

fn post(path: &str, query: &str, cookie: &str, body: &str) -> Request {
    Request {
        client_ip: None,
        method: "POST".into(),
        path: path.into(),
        query: query.into(),
        cookie: Some(cookie.into()),
        authorization: None,
        content_type: Some("application/x-www-form-urlencoded".into()),
        body: body.into(),
    }
}

fn body(r: &Response) -> String {
    String::from_utf8_lossy(&r.body).to_string()
}

fn field(html: &str, name: &str) -> Option<String> {
    let key = format!("name=\"{name}\" value=\"");
    let i = html.find(&key)? + key.len();
    Some(html[i..i + html[i..].find('"')?].replace("&amp;", "&"))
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

fn authz_query() -> String {
    let c = b64(&sha256(b"verifier-verifier-verifier-verifier-verifier"));
    format!(
        "client_id=spa&redirect_uri={}&response_type=code&scope=openid&code_challenge={c}&code_challenge_method=S256",
        percent_encode(CB)
    )
}

/// Posts the password; returns the response (the code page for TOTP users).
fn password_step(p: &Provider, q: &str, user: &str, pw: &str) -> Response {
    let page = p.handle(&get("/authorize", q));
    let csrf = field(&body(&page), "csrf").unwrap();
    p.handle(&post(
        "/authorize",
        q,
        &format!("wk_csrf={csrf}"),
        &format!(
            "csrf={csrf}&username={user}&password={}",
            percent_encode(pw)
        ),
    ))
}

fn code_step(p: &Provider, q: &str, prev: &Response, code: &str) -> Response {
    let html = body(prev);
    let csrf = cookie_of(prev, "wk_csrf").expect("csrf cookie on the code page");
    let token = field(&html, "mfa_token").unwrap();
    p.handle(&post(
        "/authorize",
        q,
        &format!("wk_csrf={csrf}"),
        &format!(
            "csrf={csrf}&mfa_token={}&code={code}",
            percent_encode(&token)
        ),
    ))
}

#[test]
fn password_alone_never_logs_in() {
    let p = setup();
    let q = authz_query();
    let r = password_step(&p, &q, "alice", "correct horse");
    assert_eq!(r.status, 200);
    assert!(body(&r).contains("name=\"code\""), "asks for the code");
    assert!(r.header("location").is_none());
    assert!(cookie_of(&r, "wk_session").is_none());
    assert!(
        !body(&r).contains("correct horse"),
        "the password is not echoed back"
    );
    // a user without TOTP is unaffected
    assert_eq!(password_step(&p, &q, "bob", "bobs password").status, 303);
    // wrong password does not reveal that a second factor exists
    assert!(body(&password_step(&p, &q, "alice", "wrong")).contains("Wrong username or password"));
}

#[test]
fn code_completes_the_login_once() {
    let p = setup();
    let q = authz_query();
    let step1 = password_step(&p, &q, "alice", "correct horse");
    let wrong = code_step(&p, &q, &step1, "000000");
    assert_eq!(wrong.status, 200);
    assert!(body(&wrong).contains("Wrong code"));
    assert!(cookie_of(&wrong, "wk_session").is_none());
    // the retry page carries the same pending step
    let ok = code_step(&p, &q, &wrong, &code(&p));
    assert_eq!(ok.status, 303, "{}", body(&ok));
    assert!(ok.header("location").unwrap().contains("code="));
    assert!(cookie_of(&ok, "wk_session").is_some());
    // the pending step is spent; the same code cannot be replayed on a new login
    let step1 = password_step(&p, &q, "alice", "correct horse");
    let replay = code_step(&p, &q, &step1, &code(&p));
    assert!(
        body(&replay).contains("Wrong code"),
        "a used code is refused"
    );
    // the next time step works
    p.advance_clock(30);
    assert_eq!(code_step(&p, &q, &replay, &code(&p)).status, 303);
}

#[test]
fn pending_step_expires_and_runs_out_of_tries() {
    let p = setup();
    let q = authz_query();
    let step1 = password_step(&p, &q, "alice", "correct horse");
    p.advance_clock(MFA_TTL + 1);
    let r = code_step(&p, &q, &step1, &code(&p));
    assert!(body(&r).contains("expired"));
    assert!(cookie_of(&r, "wk_session").is_none());
    // tries: 5 wrong guesses and the step is dead even for the right code
    let step1 = password_step(&p, &q, "alice", "correct horse");
    let mut last = step1;
    for i in 0..5 {
        last = code_step(&p, &q, &last, &format!("00000{i}"));
    }
    let r = code_step(&p, &q, &last, &code(&p));
    assert!(body(&r).contains("expired"), "{}", body(&r));
}

#[test]
fn wrong_codes_count_toward_the_lockout() {
    let p = setup();
    let q = authz_query();
    // the lockout limit is 10 failures per window and wrong codes are failures too
    for _ in 0..3 {
        let step1 = password_step(&p, &q, "alice", "correct horse");
        let mut last = step1;
        for i in 0..4 {
            last = code_step(&p, &q, &last, &format!("11111{i}"));
        }
    }
    let r = password_step(&p, &q, "alice", "correct horse");
    assert!(body(&r).contains("Too many failed attempts"));
}

#[test]
fn a_token_belongs_to_one_user_and_cannot_be_guessed_into_a_session() {
    let p = setup();
    let q = authz_query();
    let step1 = password_step(&p, &q, "alice", "correct horse");
    let csrf = cookie_of(&step1, "wk_csrf").unwrap();
    // unknown token
    let r = p.handle(&post(
        "/authorize",
        &q,
        &format!("wk_csrf={csrf}"),
        &format!("csrf={csrf}&mfa_token=guess&code={}", code(&p)),
    ));
    assert!(body(&r).contains("expired"));
    // stored only as a hash
    let token = field(&body(&step1), "mfa_token").unwrap();
    assert!(p.db.mfa_attempt(&token, p.now()).unwrap().is_none());
    assert!(
        p.db.mfa_attempt(&token_hash(&token), p.now())
            .unwrap()
            .is_some()
    );
}

#[test]
fn disabling_totp_and_other_callers() {
    let p = setup();
    let q = authz_query();
    // an unaware caller of authenticate() is denied, not let through
    assert!(matches!(
        p.authenticate("alice", "correct horse"),
        Err(AuthFailure::NeedsCode(_))
    ));
    assert!(p.db.remove_totp("alice").unwrap());
    assert_eq!(password_step(&p, &q, "alice", "correct horse").status, 303);
    assert!(!p.db.remove_totp("alice").unwrap());
}

fn bind_req(name: &str, pw: &str) -> Vec<u8> {
    let op = tlv(
        0x60,
        &concat(&[
            enc_int(0x02, 3),
            octets(0x04, name.as_bytes()),
            octets(0x80, pw.as_bytes()),
        ]),
    );
    tlv(0x30, &concat(&[enc_int(0x02, 1), op]))
}

fn bind_code(s: &mut Session, name: &str, pw: &str) -> i64 {
    let Outcome::Reply(r) = s.handle(&bind_req(name, pw)) else {
        panic!()
    };
    let (env, _) = parse(&r[0]).unwrap();
    let k = children(env.content).unwrap();
    int_value(children(k[1].content).unwrap()[0].content).unwrap()
}

#[test]
fn ldap_bind_needs_password_plus_code() {
    let p = Arc::new(setup());
    let mut s = Session::new(
        p.clone(),
        Arc::new(Directory::new("dc=example,dc=com", "ldap-readers").unwrap()),
    );
    let dn = "uid=alice,ou=users,dc=example,dc=com";
    assert_eq!(
        bind_code(&mut s, dn, "correct horse"),
        49,
        "password alone is refused"
    );
    assert_eq!(
        bind_code(&mut s, dn, &format!("correct horse{}", "000000")),
        49
    );
    let c = code(&p);
    assert_eq!(bind_code(&mut s, dn, &format!("correct horse{c}")), 0);
    assert_eq!(
        bind_code(&mut s, dn, &format!("correct horse{c}")),
        49,
        "the same code twice is a replay"
    );
    p.advance_clock(30);
    assert_eq!(
        bind_code(&mut s, dn, &format!("wrong password{}", code(&p))),
        49
    );
    // users without a second factor still bind with the password alone
    assert_eq!(
        bind_code(
            &mut s,
            "uid=bob,ou=users,dc=example,dc=com",
            "bobs password"
        ),
        0
    );
    // and a code appended to a password-only account is just a wrong password
    assert_eq!(
        bind_code(
            &mut s,
            "uid=bob,ou=users,dc=example,dc=com",
            "bobs password123456"
        ),
        49
    );
}

#[test]
fn saml_login_with_code() {
    let p = setup();
    let req = "<samlp:AuthnRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_t1\" Version=\"2.0\"><saml:Issuer>https://sp.example.test/m</saml:Issuer></samlp:AuthnRequest>";
    let query = format!(
        "SAMLRequest={}",
        percent_encode(&base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            miniz_oxide::deflate::compress_to_vec(req.as_bytes(), 6)
        ))
    );
    let page = p.handle(&get("/saml/sso", &query));
    let html = body(&page);
    let csrf = field(&html, "csrf").unwrap();
    let hidden = format!(
        "SAMLRequest={}&RelayState=&binding=redirect",
        percent_encode(&field(&html, "SAMLRequest").unwrap())
    );
    let r = p.handle(&post(
        "/saml/sso",
        "",
        &format!("wk_csrf={csrf}"),
        &format!(
            "csrf={csrf}&{hidden}&username=alice&password={}",
            percent_encode("correct horse")
        ),
    ));
    assert!(body(&r).contains("name=\"code\""));
    assert!(!body(&r).contains("SAMLResponse"));
    let csrf2 = cookie_of(&r, "wk_csrf").unwrap();
    let token = field(&body(&r), "mfa_token").unwrap();
    assert!(
        field(&body(&r), "SAMLRequest").is_some(),
        "the request is carried through the second step"
    );
    let wrong = p.handle(&post(
        "/saml/sso",
        "",
        &format!("wk_csrf={csrf2}"),
        &format!(
            "csrf={csrf2}&{hidden}&mfa_token={}&code=000000",
            percent_encode(&token)
        ),
    ));
    assert!(body(&wrong).contains("Wrong code"));
    let csrf3 = cookie_of(&wrong, "wk_csrf").unwrap();
    let ok = p.handle(&post(
        "/saml/sso",
        "",
        &format!("wk_csrf={csrf3}"),
        &format!(
            "csrf={csrf3}&{hidden}&mfa_token={}&code={}",
            percent_encode(&token),
            code(&p)
        ),
    ));
    assert!(body(&ok).contains("SAMLResponse"), "{}", body(&ok));
}
