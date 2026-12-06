//! Self-service on /account: password, authenticator app, sign out everywhere.
use tebekey::auth::hash_password;
use tebekey::oidc::*;
use tebekey::store::Db;
use tebekey::util::*;

const PW: &str = "correct horse battery";

fn setup() -> Provider {
    let db = Db::open_memory().unwrap();
    db.create_user(
        "id-alice",
        "alice",
        &hash_password(PW).unwrap(),
        None,
        Some("Alice"),
        0,
    )
    .unwrap();
    Provider::new(db, "https://id.example.test").unwrap()
}

fn rq(method: &str, path: &str, query: &str, cookie: &str, body: &str) -> Request {
    Request {
        client_ip: None,
        method: method.into(),
        path: path.into(),
        query: query.into(),
        cookie: (!cookie.is_empty()).then(|| cookie.to_string()),
        authorization: None,
        content_type: Some("application/x-www-form-urlencoded".into()),
        body: body.into(),
    }
}

fn body(r: &Response) -> String {
    String::from_utf8_lossy(&r.body).to_string()
}

fn set_cookie(r: &Response, name: &str) -> Option<String> {
    r.headers
        .iter()
        .filter(|(k, _)| k == "set-cookie")
        .filter_map(|(_, v)| {
            let (n, rest) = v.split_once('=')?;
            (n == name).then(|| rest.split(';').next().unwrap().to_string())
        })
        .next_back()
}

struct Me {
    session: String,
    csrf: String,
}

impl Me {
    fn cookie(&self) -> String {
        format!("wk_session={}; wk_csrf={}", self.session, self.csrf)
    }
    fn post(&self, p: &Provider, path: &str, fields: &[(&str, &str)]) -> Response {
        let mut b = format!("csrf={}", self.csrf);
        for (k, v) in fields {
            b.push_str(&format!("&{k}={}", percent_encode(v)));
        }
        p.handle(&rq("POST", path, "", &self.cookie(), &b))
    }
}

/// Signs in on /account and loads the page for its CSRF token.
fn sign_in(p: &Provider, password: &str) -> Me {
    let page = p.handle(&rq("GET", "/account", "", "", ""));
    let csrf = set_cookie(&page, "wk_csrf").unwrap();
    let r = p.handle(&rq(
        "POST",
        "/account",
        "",
        &format!("wk_csrf={csrf}"),
        &format!(
            "csrf={csrf}&username=alice&password={}",
            percent_encode(password)
        ),
    ));
    assert_eq!(r.status, 303, "{}", body(&r));
    let session = set_cookie(&r, "wk_session").unwrap();
    reload(p, &session)
}

fn reload(p: &Provider, session: &str) -> Me {
    let page = p.handle(&rq(
        "GET",
        "/account",
        "",
        &format!("wk_session={session}"),
        "",
    ));
    assert_eq!(page.status, 200, "{}", body(&page));
    Me {
        session: session.into(),
        csrf: set_cookie(&page, "wk_csrf").unwrap(),
    }
}

fn flash(r: &Response) -> String {
    r.header("location").unwrap_or("").to_string()
}

#[test]
fn password_change() {
    let p = setup();
    let me = sign_in(&p, PW);
    let other = sign_in(&p, PW); // a second session
    let new = "a brand new passphrase";
    for (fields, why) in [
        (
            vec![("current", "wrong"), ("new", new), ("confirm", new)],
            "wrong current password",
        ),
        (
            vec![("current", PW), ("new", new), ("confirm", "different")],
            "confirmation differs",
        ),
        (
            vec![("current", PW), ("new", "short"), ("confirm", "short")],
            "too short",
        ),
    ] {
        let r = me.post(&p, "/account/password", &fields);
        assert!(flash(&r).contains("err="), "{why}: {}", flash(&r));
    }
    assert!(
        p.authenticate("alice", PW).is_ok(),
        "nothing changed so far"
    );
    let r = me.post(
        &p,
        "/account/password",
        &[("current", PW), ("new", new), ("confirm", new)],
    );
    assert!(flash(&r).contains("msg="), "{}", flash(&r));
    // the new password works, the old one does not
    assert!(p.authenticate("alice", new).is_ok());
    assert!(p.authenticate("alice", PW).is_err());
    // other sessions ended; the one that changed it carries on with a fresh cookie
    assert_eq!(
        p.handle(&rq(
            "GET",
            "/account",
            "",
            &format!("wk_session={}", other.session),
            ""
        ))
        .status,
        200
    );
    let page = p.handle(&rq(
        "GET",
        "/account",
        "",
        &format!("wk_session={}", other.session),
        "",
    ));
    assert!(
        body(&page).contains("name=\"password\""),
        "the other session is signed out"
    );
    let fresh = set_cookie(&r, "wk_session").unwrap();
    assert_ne!(fresh, me.session);
    let query = flash(&r).split_once('?').unwrap().1.to_string();
    let page = p.handle(&rq(
        "GET",
        "/account",
        &query,
        &format!("wk_session={fresh}"),
        "",
    ));
    assert!(body(&page).contains("Signed in as alice"));
    assert!(
        body(&page).contains("Password changed"),
        "the notice is shown"
    );
}

#[test]
fn actions_need_csrf_and_a_session() {
    let p = setup();
    let me = sign_in(&p, PW);
    for path in [
        "/account/password",
        "/account/totp/start",
        "/account/totp/confirm",
        "/account/totp/disable",
        "/account/signout-everywhere",
    ] {
        // no token / wrong token
        for b in ["current=x", "csrf=wrong&current=x"] {
            let r = p.handle(&rq("POST", path, "", &me.cookie(), b));
            assert_eq!(r.status, 400, "{path}");
        }
        // token right, but not signed in
        let r = p.handle(&rq(
            "POST",
            path,
            "",
            &format!("wk_csrf={}", me.csrf),
            &format!("csrf={}&current={PW}", me.csrf),
        ));
        assert_eq!(r.status, 400, "{path} signed out");
    }
    assert!(p.authenticate("alice", PW).is_ok());
}

#[test]
fn authenticator_app_setup_and_removal() {
    let p = setup();
    let me = sign_in(&p, PW);
    let uid = "id-alice";
    // needs the password
    let r = me.post(&p, "/account/totp/start", &[("current", "wrong")]);
    assert!(flash(&r).contains("err="));
    assert!(p.db.totp_pending(uid, p.now()).unwrap().is_none());
    // start: the page shows the secret and the URI
    let r = me.post(&p, "/account/totp/start", &[("current", PW)]);
    assert_eq!(r.status, 200);
    let secret = p.db.totp_pending(uid, p.now()).unwrap().unwrap();
    assert!(body(&r).contains(&tebekey::totp::base32(&secret)));
    assert!(body(&r).contains("otpauth://"));
    assert!(
        !p.db.has_totp(uid).unwrap(),
        "not on until a code proves it"
    );
    // a wrong code leaves it off and the setup open
    let r = me.post(&p, "/account/totp/confirm", &[("code", "000000")]);
    assert_eq!(r.status, 200);
    assert!(body(&r).contains("not right"));
    assert!(!p.db.has_totp(uid).unwrap());
    // the right code turns it on
    let step = p.now() / 30;
    let code = tebekey::totp::code_for_step(&secret, step);
    let r = me.post(&p, "/account/totp/confirm", &[("code", &code)]);
    assert!(flash(&r).contains("msg="), "{}", flash(&r));
    assert!(p.db.has_totp(uid).unwrap());
    assert!(p.db.totp_pending(uid, p.now()).unwrap().is_none());
    // sign-in now needs a code, and the code that proved the setup is spent
    assert!(matches!(
        p.authenticate("alice", PW),
        Err(AuthFailure::NeedsCode(_))
    ));
    let u = p.db.user_by_id(uid).unwrap().unwrap();
    assert!(
        !p.verify_second_factor(&u, &code),
        "the setup code cannot be replayed"
    );
    // setting up again while on is refused
    let r = me.post(&p, "/account/totp/start", &[("current", PW)]);
    assert!(flash(&r).contains("err="));
    // removing needs the password and a current code
    let r = me.post(
        &p,
        "/account/totp/disable",
        &[("current", PW), ("code", "000000")],
    );
    assert!(flash(&r).contains("err="));
    assert!(p.db.has_totp(uid).unwrap());
    p.advance_clock(60);
    let code = tebekey::totp::code_for_step(&secret, p.now() / 30);
    let r = me.post(
        &p,
        "/account/totp/disable",
        &[("current", "wrong"), ("code", &code)],
    );
    assert!(flash(&r).contains("err="));
    let r = me.post(
        &p,
        "/account/totp/disable",
        &[("current", PW), ("code", &code)],
    );
    assert!(flash(&r).contains("msg="), "{}", flash(&r));
    assert!(!p.db.has_totp(uid).unwrap());
}

#[test]
fn a_setup_expires() {
    let p = setup();
    let me = sign_in(&p, PW);
    me.post(&p, "/account/totp/start", &[("current", PW)]);
    let secret = p.db.totp_pending("id-alice", p.now()).unwrap().unwrap();
    p.advance_clock(601);
    // (the session may have lived on; the setup has not)
    let code = tebekey::totp::code_for_step(&secret, p.now() / 30);
    let r = me.post(&p, "/account/totp/confirm", &[("code", &code)]);
    assert!(flash(&r).contains("err="), "{}", flash(&r));
    assert!(!p.db.has_totp("id-alice").unwrap());
}

#[test]
fn sign_out_everywhere_ends_every_session_and_token() {
    let p = setup();
    let a = sign_in(&p, PW);
    let b = sign_in(&p, PW);
    p.db.insert_access_token(
        &token_hash("at"),
        &tebekey::store::AccessToken {
            client_id: "c".into(),
            user_id: "id-alice".into(),
            scope: "openid".into(),
        },
        i64::MAX,
    )
    .unwrap();
    let r = a.post(&p, "/account/signout-everywhere", &[]);
    assert_eq!(r.status, 200);
    for s in [&a.session, &b.session] {
        let page = p.handle(&rq("GET", "/account", "", &format!("wk_session={s}"), ""));
        assert!(body(&page).contains("name=\"password\""), "signed out");
    }
    assert!(p.db.access_token(&token_hash("at"), 0).unwrap().is_none());
    assert!(
        p.authenticate("alice", PW).is_ok(),
        "the account itself is untouched"
    );
}

#[test]
fn wrong_passwords_on_the_account_page_count_toward_the_lockout() {
    let p = setup();
    let me = sign_in(&p, PW);
    for _ in 0..12 {
        me.post(
            &p,
            "/account/password",
            &[("current", "nope"), ("new", "x"), ("confirm", "x")],
        );
    }
    let r = me.post(
        &p,
        "/account/password",
        &[
            ("current", PW),
            ("new", "another long passphrase"),
            ("confirm", "another long passphrase"),
        ],
    );
    assert!(
        flash(&r).contains("err="),
        "locked out even with the right password"
    );
    assert!(matches!(
        p.authenticate("alice", PW),
        Err(AuthFailure::Locked)
    ));
}

fn sign_in_from(p: &Provider, ip: &str) -> Me {
    let page = p.handle(&rq("GET", "/account", "", "", ""));
    let csrf = set_cookie(&page, "wk_csrf").unwrap();
    let mut r = rq(
        "POST",
        "/account",
        "",
        &format!("wk_csrf={csrf}"),
        &format!("csrf={csrf}&username=alice&password={}", percent_encode(PW)),
    );
    r.client_ip = Some(ip.into());
    let r = p.handle(&r);
    assert_eq!(r.status, 303);
    reload(p, &set_cookie(&r, "wk_session").unwrap())
}

fn account_page(p: &Provider, me: &Me) -> String {
    body(&p.handle(&rq("GET", "/account", "", &me.cookie(), "")))
}

fn sid_of(_p: &Provider, me: &Me) -> String {
    token_hash(&me.session)
}

#[test]
fn sessions_are_listed_and_can_be_ended_one_by_one() {
    let p = setup();
    let laptop = sign_in_from(&p, "198.51.100.10");
    let phone = sign_in_from(&p, "203.0.113.20");
    let page = account_page(&p, &laptop);
    assert!(page.contains("198.51.100.10") && page.contains("203.0.113.20"));
    assert_eq!(page.matches("(this session)").count(), 1);
    // end the phone from the laptop
    let r = laptop.post(
        &p,
        "/account/session/revoke",
        &[("sid", &sid_of(&p, &phone))],
    );
    assert!(flash(&r).contains("msg="), "{}", flash(&r));
    assert!(
        account_page(&p, &phone).contains("name=\"password\""),
        "the phone is signed out"
    );
    assert!(!account_page(&p, &laptop).contains("203.0.113.20"));
    // a session id of someone else's is no use
    p.db.create_user("id-bob", "bob", "h", None, None, 0)
        .unwrap();
    p.db.insert_session("bob-session", "id-bob", 0, i64::MAX)
        .unwrap();
    let r = laptop.post(&p, "/account/session/revoke", &[("sid", "bob-session")]);
    assert!(flash(&r).contains("err="));
    assert!(p.db.session("bob-session", 1).unwrap().is_some());
    // ending your own session signs you out
    let r = laptop.post(
        &p,
        "/account/session/revoke",
        &[("sid", &sid_of(&p, &laptop))],
    );
    assert_eq!(r.status, 303);
    assert!(account_page(&p, &laptop).contains("name=\"password\""));
}

#[test]
fn connected_applications_can_be_disconnected() {
    let p = setup();
    p.db.create_client(
        &tebekey::store::Client {
            client_id: "wiki".into(),
            secret_hash: None,
            name: "Team wiki".into(),
            redirect_uris: vec!["https://wiki.example.test/cb".into()],
            post_logout_uris: vec![],
        },
        0,
    )
    .unwrap();
    let rt = |family: &str| tebekey::store::RefreshToken {
        family: family.into(),
        client_id: "wiki".into(),
        user_id: "id-alice".into(),
        scope: "openid offline_access".into(),
        auth_time: 0,
    };
    p.db.insert_refresh("h1", &rt("fam-1"), p.now() + 1000)
        .unwrap();
    let me = sign_in(&p, PW);
    let page = account_page(&p, &me);
    assert!(page.contains("Team wiki"));
    let r = me.post(&p, "/account/app/revoke", &[("family", "fam-1")]);
    assert!(flash(&r).contains("msg="));
    assert!(matches!(
        p.db.use_refresh("h1", 1, &|_| true).unwrap(),
        tebekey::store::RefreshLookup::NotFound
    ));
    assert!(!account_page(&p, &me).contains("Team wiki"));
    let r = me.post(&p, "/account/app/revoke", &[("family", "fam-1")]);
    assert!(flash(&r).contains("err="), "already gone");
}
