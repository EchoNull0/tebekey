use tebekey::auth::hash_password;
use tebekey::oidc::*;
use tebekey::store::{Client, Db};
use tebekey::util::*;

const ISS: &str = "https://id.example.test";
const CB: &str = "https://app.example.test/cb";

fn setup() -> Provider {
    let db = Db::open_memory().unwrap();
    db.create_user(
        "u1",
        "alice",
        &hash_password("correct horse").unwrap(),
        Some("a@example.test"),
        Some("Alice A"),
        0,
    )
    .unwrap();
    db.create_client(
        &Client {
            client_id: "web".into(),
            secret_hash: Some(token_hash("s3cret")),
            name: "Web".into(),
            redirect_uris: vec![CB.into()],
            post_logout_uris: vec!["https://app.example.test/bye".into()],
        },
        0,
    )
    .unwrap();
    db.create_client(
        &Client {
            client_id: "spa".into(),
            secret_hash: None,
            name: "SPA".into(),
            redirect_uris: vec![CB.into()],
            post_logout_uris: vec!["https://app.example.test/bye".into()],
        },
        0,
    )
    .unwrap();
    Provider::new(db, ISS).unwrap()
}

fn verifier() -> (String, String) {
    let v = random_token();
    let c = b64(&sha256(v.as_bytes()));
    (v, c)
}

fn get(path: &str, query: &str, cookie: Option<&str>) -> Request {
    Request {
        client_ip: None,
        method: "GET".into(),
        path: path.into(),
        query: query.into(),
        cookie: cookie.map(Into::into),
        authorization: None,
        content_type: None,
        body: String::new(),
    }
}

fn post(path: &str, query: &str, cookie: Option<&str>, body: &str) -> Request {
    Request {
        client_ip: None,
        method: "POST".into(),
        path: path.into(),
        query: query.into(),
        cookie: cookie.map(Into::into),
        authorization: None,
        content_type: Some("application/x-www-form-urlencoded".into()),
        body: body.into(),
    }
}

fn authz_query(client: &str, challenge: &str, extra: &str) -> String {
    format!(
        "client_id={client}&redirect_uri={}&response_type=code&scope=openid%20profile%20email&state=st1&nonce=n1&code_challenge={challenge}&code_challenge_method=S256{extra}",
        percent_encode(CB)
    )
}

fn set_cookies(r: &Response) -> Vec<(String, String)> {
    r.headers
        .iter()
        .filter(|(k, _)| k == "set-cookie")
        .map(|(_, v)| {
            let nv = v.split(';').next().unwrap();
            let (n, val) = nv.split_once('=').unwrap();
            (n.to_string(), val.to_string())
        })
        .collect()
}

fn location(r: &Response) -> String {
    r.header("location")
        .unwrap_or_else(|| panic!("no location, status {}", r.status))
        .to_string()
}

fn param(url: &str, name: &str) -> Option<String> {
    let q = url.split_once('?')?.1;
    parse_form(q)?
        .into_iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v)
}

/// Full login: returns (code, session cookie).
fn login(p: &Provider, query: &str) -> (String, String) {
    let page = p.handle(&get("/authorize", query, None));
    assert_eq!(page.status, 200);
    let csrf = set_cookies(&page)
        .into_iter()
        .find(|(n, _)| n == "wk_csrf")
        .unwrap()
        .1;
    let body = format!(
        "csrf={csrf}&username=alice&password={}",
        percent_encode("correct horse")
    );
    let r = p.handle(&post(
        "/authorize",
        query,
        Some(&format!("wk_csrf={csrf}")),
        &body,
    ));
    assert_eq!(r.status, 303, "{}", String::from_utf8_lossy(&r.body));
    let session = set_cookies(&r)
        .into_iter()
        .find(|(n, _)| n == "wk_session")
        .unwrap()
        .1;
    (param(&location(&r), "code").unwrap(), session)
}

fn token_req(body: &str, basic: Option<&str>) -> Request {
    let mut r = post("/token", "", None, body);
    r.authorization = basic.map(|b| {
        format!(
            "Basic {}",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, b)
        )
    });
    r
}

fn json(r: &Response) -> serde_json::Value {
    serde_json::from_slice(&r.body).unwrap()
}

#[test]
fn full_flow_confidential_client() {
    let p = setup();
    let (v, c) = verifier();
    let q = authz_query("web", &c, "");
    let (code, _) = login(&p, &q);
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}&code_verifier={v}",
        percent_encode(CB)
    );
    let r = p.handle(&token_req(&body, Some("web:s3cret")));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let t = json(&r);
    assert_eq!(t["token_type"], "Bearer");
    let idt = t["id_token"].as_str().unwrap();
    let claims: serde_json::Value =
        serde_json::from_slice(&b64_decode(idt.split('.').nth(1).unwrap()).unwrap()).unwrap();
    assert_eq!(claims["iss"], ISS);
    assert_eq!(claims["aud"], "web");
    assert_eq!(claims["sub"], "u1");
    assert_eq!(claims["nonce"], "n1");
    assert_eq!(claims["email"], "a@example.test");
    assert_eq!(claims["email_verified"], true);
    assert_eq!(claims["preferred_username"], "alice");
    assert_eq!(claims["name"], "Alice A");
    let at = t["access_token"].as_str().unwrap();
    assert_eq!(claims["at_hash"], b64(&sha256(at.as_bytes())[..16]));
    let mut ui = get("/userinfo", "", None);
    ui.authorization = Some(format!("Bearer {at}"));
    let u = json(&p.handle(&ui));
    assert_eq!(u["sub"], "u1");
    assert_eq!(u["email"], "a@example.test");
    assert_eq!(u["name"], "Alice A");
}

#[test]
fn state_and_iss_returned() {
    let p = setup();
    let (_, c) = verifier();
    let q = authz_query("web", &c, "");
    let page = p.handle(&get("/authorize", &q, None));
    let csrf = set_cookies(&page)
        .into_iter()
        .find(|(n, _)| n == "wk_csrf")
        .unwrap()
        .1;
    let r = p.handle(&post(
        "/authorize",
        &q,
        Some(&format!("wk_csrf={csrf}")),
        &format!("csrf={csrf}&username=alice&password=correct%20horse"),
    ));
    let loc = location(&r);
    assert!(loc.starts_with(CB));
    assert_eq!(param(&loc, "state").unwrap(), "st1");
    assert_eq!(param(&loc, "iss").unwrap(), ISS);
}

#[test]
fn code_cannot_be_used_twice() {
    let p = setup();
    let (v, c) = verifier();
    let (code, _) = login(&p, &authz_query("web", &c, ""));
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}&code_verifier={v}",
        percent_encode(CB)
    );
    assert_eq!(p.handle(&token_req(&body, Some("web:s3cret"))).status, 200);
    let r = p.handle(&token_req(&body, Some("web:s3cret")));
    assert_eq!(r.status, 400);
    assert_eq!(json(&r)["error"], "invalid_grant");
}

#[test]
fn code_expires() {
    let p = setup();
    let (v, c) = verifier();
    let (code, _) = login(&p, &authz_query("web", &c, ""));
    p.advance_clock(CODE_TTL + 1);
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}&code_verifier={v}",
        percent_encode(CB)
    );
    assert_eq!(
        json(&p.handle(&token_req(&body, Some("web:s3cret"))))["error"],
        "invalid_grant"
    );
}

#[test]
fn pkce_mismatch_and_missing_rejected() {
    let p = setup();
    let (_, c) = verifier();
    let (code, _) = login(&p, &authz_query("web", &c, ""));
    let (other, _) = verifier();
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}&code_verifier={other}",
        percent_encode(CB)
    );
    assert_eq!(
        json(&p.handle(&token_req(&body, Some("web:s3cret"))))["error"],
        "invalid_grant"
    );
    let (code, _) = login(&p, &authz_query("web", &c, ""));
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}",
        percent_encode(CB)
    );
    assert_eq!(
        json(&p.handle(&token_req(&body, Some("web:s3cret"))))["error"],
        "invalid_grant"
    );
}

#[test]
fn public_client_needs_pkce() {
    let p = setup();
    let q = format!(
        "client_id=spa&redirect_uri={}&response_type=code&scope=openid&state=x",
        percent_encode(CB)
    );
    let r = p.handle(&get("/authorize", &q, None));
    assert_eq!(r.status, 303);
    assert_eq!(param(&location(&r), "error").unwrap(), "invalid_request");
}

#[test]
fn public_client_flow_without_secret() {
    let p = setup();
    let (v, c) = verifier();
    let (code, _) = login(&p, &authz_query("spa", &c, ""));
    let body = format!(
        "grant_type=authorization_code&client_id=spa&code={code}&redirect_uri={}&code_verifier={v}",
        percent_encode(CB)
    );
    assert_eq!(p.handle(&token_req(&body, None)).status, 200);
}

#[test]
fn plain_pkce_method_rejected() {
    let p = setup();
    let (v, _) = verifier();
    let q = authz_query("web", &v, "").replace("S256", "plain");
    let r = p.handle(&get("/authorize", &q, None));
    assert_eq!(param(&location(&r), "error").unwrap(), "invalid_request");
}

#[test]
fn wrong_client_secret_or_other_clients_code() {
    let p = setup();
    let (v, c) = verifier();
    let (code, _) = login(&p, &authz_query("web", &c, ""));
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}&code_verifier={v}",
        percent_encode(CB)
    );
    let r = p.handle(&token_req(&body, Some("web:wrong")));
    assert_eq!(r.status, 401);
    assert_eq!(json(&r)["error"], "invalid_client");
    // a failed client authentication must not burn the code
    assert_eq!(p.handle(&token_req(&body, Some("web:s3cret"))).status, 200);
    // another client cannot redeem it
    let (code, _) = login(&p, &authz_query("web", &c, ""));
    let body = format!(
        "grant_type=authorization_code&client_id=spa&code={code}&redirect_uri={}&code_verifier={v}",
        percent_encode(CB)
    );
    assert_eq!(
        json(&p.handle(&token_req(&body, None)))["error"],
        "invalid_grant"
    );
}

#[test]
fn redirect_uri_must_match_exactly() {
    let p = setup();
    let (_, c) = verifier();
    for bad in [
        "https://app.example.test/cb/",
        "https://app.example.test/cb?x=1",
        "https://evil.example.test/cb",
        "http://app.example.test/cb",
    ] {
        let q = authz_query("web", &c, "").replace(&percent_encode(CB), &percent_encode(bad));
        let r = p.handle(&get("/authorize", &q, None));
        assert_eq!(r.status, 400, "{bad}"); // shown, never redirected
        assert!(r.header("location").is_none());
    }
    let (code, _) = login(&p, &authz_query("web", &c, ""));
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}&code_verifier=x",
        percent_encode("https://evil.example.test/cb")
    );
    assert_eq!(
        json(&p.handle(&token_req(&body, Some("web:s3cret"))))["error"],
        "invalid_grant"
    );
}

#[test]
fn unknown_client_and_duplicate_params_not_redirected() {
    let p = setup();
    let (_, c) = verifier();
    let r = p.handle(&get("/authorize", &authz_query("nope", &c, ""), None));
    assert_eq!(r.status, 400);
    let r = p.handle(&get(
        "/authorize",
        &authz_query("web", &c, "&state=again"),
        None,
    ));
    assert_eq!(r.status, 400);
}

#[test]
fn login_failures_csrf_and_lockout() {
    let p = setup();
    let (_, c) = verifier();
    let q = authz_query("web", &c, "");
    // no csrf cookie
    let r = p.handle(&post(
        "/authorize",
        &q,
        None,
        "csrf=x&username=alice&password=correct%20horse",
    ));
    assert_eq!(r.status, 400);
    // cookie and field differ
    let r = p.handle(&post(
        "/authorize",
        &q,
        Some("wk_csrf=a"),
        "csrf=b&username=alice&password=correct%20horse",
    ));
    assert_eq!(r.status, 400);
    // wrong password, and unknown user, give the same page
    let wrong = |user: &str| {
        let r = p.handle(&post(
            "/authorize",
            &q,
            Some("wk_csrf=t"),
            &format!("csrf=t&username={user}&password=nope"),
        ));
        assert_eq!(r.status, 200);
        String::from_utf8_lossy(&r.body).contains("Wrong username or password")
    };
    assert!(wrong("alice"));
    assert!(wrong("nobody"));
    for _ in 0..LOGIN_MAX_FAILURES_FOR_TEST {
        wrong("alice");
    }
    // locked: even the right password is refused for a while
    let r = p.handle(&post(
        "/authorize",
        &q,
        Some("wk_csrf=t"),
        "csrf=t&username=alice&password=correct%20horse",
    ));
    assert_eq!(r.status, 200);
    assert!(String::from_utf8_lossy(&r.body).contains("Too many"));
    p.advance_clock(400);
    let r = p.handle(&post(
        "/authorize",
        &q,
        Some("wk_csrf=t"),
        "csrf=t&username=alice&password=correct%20horse",
    ));
    assert_eq!(r.status, 303);
}
const LOGIN_MAX_FAILURES_FOR_TEST: u32 = 12;

#[test]
fn sso_session_and_prompts() {
    let p = setup();
    let (_, c) = verifier();
    let q = authz_query("web", &c, "");
    let (_, session) = login(&p, &q);
    let cookie = format!("wk_session={session}");
    // second request is silent
    let r = p.handle(&get("/authorize", &q, Some(&cookie)));
    assert_eq!(r.status, 303);
    assert!(param(&location(&r), "code").is_some());
    // prompt=login forces the form
    let r = p.handle(&get(
        "/authorize",
        &authz_query("web", &c, "&prompt=login"),
        Some(&cookie),
    ));
    assert_eq!(r.status, 200);
    // prompt=none without a session
    let r = p.handle(&get(
        "/authorize",
        &authz_query("web", &c, "&prompt=none"),
        None,
    ));
    assert_eq!(param(&location(&r), "error").unwrap(), "login_required");
    // max_age
    p.advance_clock(100);
    let r = p.handle(&get(
        "/authorize",
        &authz_query("web", &c, "&max_age=10"),
        Some(&cookie),
    ));
    assert_eq!(r.status, 200);
    // session expires
    p.advance_clock(SESSION_TTL);
    let r = p.handle(&get("/authorize", &q, Some(&cookie)));
    assert_eq!(r.status, 200);
}

#[test]
fn access_token_expires_and_garbage_rejected() {
    let p = setup();
    let (v, c) = verifier();
    let (code, _) = login(&p, &authz_query("web", &c, ""));
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}&code_verifier={v}",
        percent_encode(CB)
    );
    let at = json(&p.handle(&token_req(&body, Some("web:s3cret"))))["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let ui = |tok: &str| {
        let mut r = get("/userinfo", "", None);
        r.authorization = Some(format!("Bearer {tok}"));
        r
    };
    assert_eq!(p.handle(&ui(&at)).status, 200);
    assert_eq!(p.handle(&ui("garbage")).status, 401);
    assert_eq!(p.handle(&get("/userinfo", "", None)).status, 401);
    p.advance_clock(ACCESS_TTL + 1);
    assert_eq!(p.handle(&ui(&at)).status, 401);
}

#[test]
fn discovery_and_jwks() {
    let p = setup();
    let d = json(&p.handle(&get("/.well-known/openid-configuration", "", None)));
    assert_eq!(d["issuer"], ISS);
    assert_eq!(d["jwks_uri"], format!("{ISS}/jwks.json"));
    let k = json(&p.handle(&get("/jwks.json", "", None)));
    assert_eq!(k["keys"][0]["alg"], "RS256");
    assert!(k["keys"][0].get("d").is_none());
    let r = p.handle(&get("/jwks.json", "", None));
    assert_eq!(
        r.headers
            .iter()
            .filter(|(n, _)| n == "cache-control")
            .count(),
        1
    );
}

#[test]
fn secrets_are_not_stored_in_clear() {
    let p = setup();
    let (_, c) = verifier();
    let (code, session) = login(&p, &authz_query("web", &c, ""));
    assert!(p.db.take_code(&code).unwrap().is_none());
    assert!(p.db.session(&session, p.now()).unwrap().is_none());
    assert!(
        p.db.session(&token_hash(&session), p.now())
            .unwrap()
            .is_some()
    );
}

#[test]
fn html_is_escaped() {
    let p = setup();
    let (_, c) = verifier();
    let q = authz_query("web", &c, "&state=%3Cscript%3E");
    let r = p.handle(&get("/authorize", &q, None));
    let body = String::from_utf8_lossy(&r.body).to_string();
    assert!(!body.contains("<script>"));
}

// ---- stage 2/3: refresh tokens, groups, disabling, logout, key rotation ----

fn code_to_tokens(p: &Provider, scope: &str) -> serde_json::Value {
    let (v, c) = verifier();
    let q = authz_query("web", &c, "").replace("openid%20profile%20email", &percent_encode(scope));
    let (code, _) = login(p, &q);
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}&code_verifier={v}",
        percent_encode(CB)
    );
    json(&p.handle(&token_req(&body, Some("web:s3cret"))))
}

fn refresh(p: &Provider, rt: &str, extra: &str) -> Response {
    p.handle(&token_req(
        &format!("grant_type=refresh_token&refresh_token={rt}{extra}"),
        Some("web:s3cret"),
    ))
}

#[test]
fn no_refresh_token_without_offline_access() {
    let p = setup();
    assert!(code_to_tokens(&p, "openid")["refresh_token"].is_null());
}

#[test]
fn refresh_rotates_and_reuse_revokes_family() {
    let p = setup();
    let t = code_to_tokens(&p, "openid offline_access");
    let rt1 = t["refresh_token"].as_str().unwrap().to_string();
    let r = refresh(&p, &rt1, "");
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let t2 = json(&r);
    let rt2 = t2["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(rt1, rt2);
    assert!(t2["id_token"].is_string());
    // replaying the old token fails and kills the new one too
    assert_eq!(json(&refresh(&p, &rt1, ""))["error"], "invalid_grant");
    assert_eq!(json(&refresh(&p, &rt2, ""))["error"], "invalid_grant");
}

#[test]
fn refresh_scope_can_narrow_not_widen() {
    let p = setup();
    let t = code_to_tokens(&p, "openid email offline_access");
    let rt = t["refresh_token"].as_str().unwrap().to_string();
    assert_eq!(
        json(&refresh(&p, &rt, "&scope=openid%20groups"))["error"],
        "invalid_scope"
    );
    // the refused request did not burn the token
    let t2 = json(&refresh(&p, &rt, "&scope=openid"));
    assert_eq!(t2["scope"], "openid");
    assert!(t2["refresh_token"].is_string());
}

#[test]
fn refresh_expires_and_is_bound_to_client() {
    let p = setup();
    let rt = code_to_tokens(&p, "openid offline_access")["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();
    let other = p.handle(&token_req(
        &format!("grant_type=refresh_token&client_id=spa&refresh_token={rt}"),
        None,
    ));
    assert_eq!(json(&other)["error"], "invalid_grant");
    // using a token from the wrong client revokes its family
    assert_eq!(json(&refresh(&p, &rt, ""))["error"], "invalid_grant");
    let rt = code_to_tokens(&p, "openid offline_access")["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();
    p.advance_clock(REFRESH_TTL + 1);
    assert_eq!(json(&refresh(&p, &rt, ""))["error"], "invalid_grant");
}

#[test]
fn refresh_chain_has_an_absolute_maximum_age() {
    let p = setup();
    let mut rt = code_to_tokens(&p, "openid offline_access")["refresh_token"]
        .as_str()
        .unwrap()
        .to_string();
    // rotate every 20 days (each step within REFRESH_TTL) until the cap
    let mut elapsed = 0;
    loop {
        p.advance_clock(20 * 24 * 3600);
        elapsed += 20 * 24 * 3600;
        let r = json(&refresh(&p, &rt, ""));
        if elapsed < REFRESH_MAX_AGE {
            rt = r["refresh_token"]
                .as_str()
                .unwrap_or_else(|| panic!("rotation failed at {elapsed}: {r}"))
                .to_string();
        } else {
            assert_eq!(r["error"], "invalid_grant");
            break;
        }
    }
    // the chain is gone; the last token no longer works either
    assert_eq!(json(&refresh(&p, &rt, ""))["error"], "invalid_grant");
}

#[test]
fn configured_lifetimes_are_used() {
    let mut p = setup();
    p.lifetimes = Lifetimes {
        access: 120,
        session: 3600,
        refresh: 1000,
        refresh_max_age: 2500,
    };
    p.lifetimes.validate().unwrap();
    let t = code_to_tokens(&p, "openid offline_access");
    assert_eq!(t["expires_in"], 120);
    let claims: serde_json::Value = serde_json::from_slice(
        &b64_decode(t["id_token"].as_str().unwrap().split('.').nth(1).unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(),
        120
    );
    // the access token really stops working after its configured life
    let mut ui = get("/userinfo", "", None);
    ui.authorization = Some(format!("Bearer {}", t["access_token"].as_str().unwrap()));
    assert_eq!(p.handle(&ui).status, 200);
    p.advance_clock(121);
    assert_eq!(p.handle(&ui).status, 401);
    // refresh: idle limit 1000, chain limit 2500 from sign-in
    let mut rt = t["refresh_token"].as_str().unwrap().to_string();
    for _ in 0..2 {
        p.advance_clock(800);
        let r = json(&refresh(&p, &rt, ""));
        rt = r["refresh_token"]
            .as_str()
            .unwrap_or_else(|| panic!("{r}"))
            .to_string();
    }
    // 121 + 1600 = 1721 s since sign-in; 800 s more is past the 2500 s chain limit
    p.advance_clock(800);
    assert_eq!(json(&refresh(&p, &rt, ""))["error"], "invalid_grant");
}

#[test]
fn nonsense_lifetimes_are_rejected() {
    let ok = Lifetimes::default();
    assert!(ok.validate().is_ok());
    assert!(Lifetimes { access: 5, ..ok }.validate().is_err());
    assert!(
        Lifetimes {
            access: 90_000,
            ..ok
        }
        .validate()
        .is_err()
    );
    assert!(
        Lifetimes {
            refresh: ok.refresh_max_age + 1,
            ..ok
        }
        .validate()
        .is_err()
    );
    assert!(Lifetimes { session: 0, ..ok }.validate().is_err());
}

#[test]
fn groups_claim_by_scope() {
    let p = setup();
    p.db.create_group("admins", 0).unwrap();
    p.db.create_group("dev", 0).unwrap();
    p.db.add_member("admins", "alice").unwrap();
    p.db.add_member("dev", "alice").unwrap();
    p.db.add_member("dev", "alice").unwrap(); // idempotent
    assert!(p.db.add_member("nope", "alice").is_err());
    assert!(p.db.add_member("dev", "nobody").is_err());
    let t = code_to_tokens(&p, "openid groups");
    let claims: serde_json::Value = serde_json::from_slice(
        &b64_decode(t["id_token"].as_str().unwrap().split('.').nth(1).unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(claims["groups"], serde_json::json!(["admins", "dev"]));
    let mut ui = get("/userinfo", "", None);
    ui.authorization = Some(format!("Bearer {}", t["access_token"].as_str().unwrap()));
    assert_eq!(
        json(&p.handle(&ui))["groups"],
        serde_json::json!(["admins", "dev"])
    );
    let t = code_to_tokens(&p, "openid");
    let claims: serde_json::Value = serde_json::from_slice(
        &b64_decode(t["id_token"].as_str().unwrap().split('.').nth(1).unwrap()).unwrap(),
    )
    .unwrap();
    assert!(claims.get("groups").is_none());
}

#[test]
fn disabling_a_user_ends_everything() {
    let p = setup();
    let t = code_to_tokens(&p, "openid offline_access");
    let at = t["access_token"].as_str().unwrap().to_string();
    let rt = t["refresh_token"].as_str().unwrap().to_string();
    assert!(p.db.set_disabled("alice", true).unwrap());
    let mut ui = get("/userinfo", "", None);
    ui.authorization = Some(format!("Bearer {at}"));
    assert_eq!(p.handle(&ui).status, 401);
    assert_eq!(json(&refresh(&p, &rt, ""))["error"], "invalid_grant");
    // cannot log in either, with the right password
    let (_, c) = verifier();
    let q = authz_query("web", &c, "");
    let r = p.handle(&post(
        "/authorize",
        &q,
        Some("wk_csrf=t"),
        "csrf=t&username=alice&password=correct%20horse",
    ));
    assert_eq!(r.status, 200);
    assert!(String::from_utf8_lossy(&r.body).contains("Wrong username or password"));
    p.db.set_disabled("alice", false).unwrap();
    let r = p.handle(&post(
        "/authorize",
        &q,
        Some("wk_csrf=t"),
        "csrf=t&username=alice&password=correct%20horse",
    ));
    assert_eq!(r.status, 303);
}

#[test]
fn password_change_ends_sessions_and_tokens() {
    let p = setup();
    let (v, c) = verifier();
    let q = authz_query("web", &c, "");
    let (code, session) = login(&p, &q);
    let body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}&code_verifier={v}",
        percent_encode(CB)
    );
    let at = json(&p.handle(&token_req(&body, Some("web:s3cret"))))["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    p.db.set_password("alice", &hash_password("a new password").unwrap())
        .unwrap();
    assert!(
        p.db.session(&token_hash(&session), p.now())
            .unwrap()
            .is_none()
    );
    let mut ui = get("/userinfo", "", None);
    ui.authorization = Some(format!("Bearer {at}"));
    assert_eq!(p.handle(&ui).status, 401);
    let r = p.handle(&post(
        "/authorize",
        &q,
        Some("wk_csrf=t"),
        "csrf=t&username=alice&password=correct%20horse",
    ));
    assert_eq!(r.status, 200); // old password no longer works
    let r = p.handle(&post(
        "/authorize",
        &q,
        Some("wk_csrf=t"),
        "csrf=t&username=alice&password=a%20new%20password",
    ));
    assert_eq!(r.status, 303);
}

#[test]
fn logout_flow() {
    let p = setup();
    let (_, c) = verifier();
    let q = authz_query("web", &c, "");
    let (_, session) = login(&p, &q);
    let cookie = format!("wk_session={session}");
    let lq = format!(
        "client_id=web&post_logout_redirect_uri={}&state=bye1",
        percent_encode("https://app.example.test/bye")
    );
    // GET asks for confirmation and does not log out (no logout by link/image)
    let r = p.handle(&get("/logout", &lq, Some(&cookie)));
    assert_eq!(r.status, 200);
    assert!(
        p.db.session(&token_hash(&session), p.now())
            .unwrap()
            .is_some()
    );
    // POST without csrf is refused
    let r = p.handle(&post("/logout", &lq, Some(&cookie), ""));
    assert_eq!(r.status, 400);
    assert!(
        p.db.session(&token_hash(&session), p.now())
            .unwrap()
            .is_some()
    );
    let r = p.handle(&post(
        "/logout",
        &lq,
        Some(&format!("{cookie}; wk_csrf=z")),
        "csrf=z",
    ));
    assert_eq!(r.status, 303);
    let loc = location(&r);
    assert!(loc.starts_with("https://app.example.test/bye"));
    assert_eq!(param(&loc, "state").unwrap(), "bye1");
    assert!(
        p.db.session(&token_hash(&session), p.now())
            .unwrap()
            .is_none()
    );
    // unregistered target is never redirected to
    let bad = format!(
        "client_id=web&post_logout_redirect_uri={}",
        percent_encode("https://evil.example.test/")
    );
    let r = p.handle(&get("/logout", &bad, Some(&cookie)));
    assert_eq!(r.status, 400);
    let r = p.handle(&get(
        "/logout",
        &format!(
            "post_logout_redirect_uri={}",
            percent_encode("https://app.example.test/bye")
        ),
        None,
    ));
    assert_eq!(r.status, 400); // no client_id
}

#[test]
fn key_rotation_publishes_first_then_signs() {
    let p = setup();
    let old_kid = json(&p.handle(&get("/jwks.json", "", None)))["keys"][0]["kid"]
        .as_str()
        .unwrap()
        .to_string();
    let kid_in = |t: &serde_json::Value| -> String {
        let h = b64_decode(t["id_token"].as_str().unwrap().split('.').next().unwrap()).unwrap();
        serde_json::from_slice::<serde_json::Value>(&h).unwrap()["kid"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let new_kid = Provider::rotate_key(&p.db).unwrap();
    p.reload_keys().unwrap();
    let keys = json(&p.handle(&get("/jwks.json", "", None)));
    assert_eq!(keys["keys"].as_array().unwrap().len(), 2);
    assert!(
        keys["keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["kid"] == new_kid)
    );
    assert_eq!(kid_in(&code_to_tokens(&p, "openid")), old_kid); // new key not signing yet
    p.advance_clock(KEY_PUBLISH_DELAY + 1);
    assert_eq!(kid_in(&code_to_tokens(&p, "openid")), new_kid);
}

// ---- revocation (RFC 7009) and introspection (RFC 7662) ----

fn endpoint(path: &str, body: &str, basic: Option<&str>) -> Request {
    let mut r = token_req(body, basic);
    r.path = path.into();
    r
}

#[test]
fn introspection_reports_live_tokens_only() {
    let p = setup();
    let t = code_to_tokens(&p, "openid profile email offline_access");
    let at = t["access_token"].as_str().unwrap();
    let rt = t["refresh_token"].as_str().unwrap();
    let ask = |tok: &str, basic: Option<&str>| {
        p.handle(&endpoint("/introspect", &format!("token={tok}"), basic))
    };
    let a = json(&ask(at, Some("web:s3cret")));
    assert_eq!(a["active"], true);
    assert_eq!(a["client_id"], "web");
    assert_eq!(a["username"], "alice");
    assert_eq!(a["email"], "a@example.test");
    assert_eq!(a["email_verified"], true);
    assert_eq!(a["token_type"], "Bearer");
    assert_eq!(a["iss"], ISS);
    assert!(a["exp"].as_i64().unwrap() > 0);
    let r = json(&ask(rt, Some("web:s3cret")));
    assert_eq!(
        (r["active"].clone(), r["token_type"].clone()),
        (true.into(), "refresh_token".into())
    );
    // unknown, garbage
    for junk in ["nope", "%00", "AAAA"] {
        assert_eq!(
            json(&ask(junk, Some("web:s3cret"))),
            serde_json::json!({"active": false})
        );
    }
    // clients must authenticate; public clients may not introspect
    assert_eq!(ask(at, None).status, 401);
    assert_eq!(ask(at, Some("web:wrong")).status, 401);
    let public = p.handle(&endpoint(
        "/introspect",
        &format!("token={at}&client_id=spa"),
        None,
    ));
    assert_eq!(public.status, 401);
    // expired
    p.advance_clock(ACCESS_TTL + 1);
    assert_eq!(json(&ask(at, Some("web:s3cret")))["active"], false);
    assert_eq!(json(&ask(rt, Some("web:s3cret")))["active"], true);
    // a refreshed (used) token is no longer active
    let fresh = json(&refresh(&p, rt, ""));
    assert_eq!(json(&ask(rt, Some("web:s3cret")))["active"], false);
    assert_eq!(
        json(&ask(
            fresh["refresh_token"].as_str().unwrap(),
            Some("web:s3cret")
        ))["active"],
        true
    );
    // a disabled user's tokens stop being active at once
    p.db.set_disabled("alice", true).unwrap();
    assert_eq!(
        json(&ask(
            fresh["access_token"].as_str().unwrap(),
            Some("web:s3cret")
        ))["active"],
        false
    );
    // no token parameter
    assert_eq!(
        p.handle(&endpoint("/introspect", "", Some("web:s3cret")))
            .status,
        400
    );
}

#[test]
fn revocation_ends_access_and_refresh_tokens_of_the_caller_only() {
    let p = setup();
    let t = code_to_tokens(&p, "openid offline_access");
    let (at, rt) = (
        t["access_token"].as_str().unwrap(),
        t["refresh_token"].as_str().unwrap(),
    );
    let mut ui = get("/userinfo", "", None);
    ui.authorization = Some(format!("Bearer {at}"));
    assert_eq!(p.handle(&ui).status, 200);
    // another client cannot revoke it (and learns nothing: still 200)
    let other = p.handle(&endpoint(
        "/revoke",
        &format!("token={at}&client_id=spa"),
        None,
    ));
    assert_eq!(other.status, 200);
    assert_eq!(
        p.handle(&ui).status,
        200,
        "a token of another client is untouched"
    );
    // the owner can; unauthenticated callers cannot
    assert_eq!(
        p.handle(&endpoint("/revoke", &format!("token={at}"), None))
            .status,
        401
    );
    assert_eq!(
        p.handle(&endpoint(
            "/revoke",
            &format!("token={at}"),
            Some("web:s3cret")
        ))
        .status,
        200
    );
    assert_eq!(p.handle(&ui).status, 401);
    // revoking a refresh token ends the whole chain
    let r = json(&refresh(&p, rt, ""));
    let rt2 = r["refresh_token"].as_str().unwrap().to_string();
    assert_eq!(
        p.handle(&endpoint(
            "/revoke",
            &format!("token={rt}"),
            Some("web:s3cret")
        ))
        .status,
        200
    );
    assert_eq!(
        json(&refresh(&p, &rt2, ""))["error"],
        "invalid_grant",
        "the family is gone"
    );
    // revoking something unknown is not an error
    assert_eq!(
        p.handle(&endpoint(
            "/revoke",
            "token=never-issued",
            Some("web:s3cret")
        ))
        .status,
        200
    );
    assert_eq!(
        p.handle(&endpoint("/revoke", "", Some("web:s3cret")))
            .status,
        400
    );
    // GET is not accepted
    let mut g = endpoint("/revoke", "token=x", Some("web:s3cret"));
    g.method = "GET".into();
    assert_eq!(p.handle(&g).status, 404);
}

#[test]
fn discovery_lists_the_new_endpoints() {
    let p = setup();
    let d = json(&p.handle(&get("/.well-known/openid-configuration", "", None)));
    assert_eq!(d["revocation_endpoint"], format!("{ISS}/revoke"));
    assert_eq!(d["introspection_endpoint"], format!("{ISS}/introspect"));
}

#[test]
fn wrong_client_secrets_are_limited_per_address() {
    let p = setup();
    let from = |ip: &str, basic: &str| {
        let mut r = endpoint("/introspect", "token=x", Some(basic));
        r.client_ip = Some(ip.into());
        p.handle(&r)
    };
    for _ in 0..IP_MAX_FAILURES {
        assert_eq!(from("198.51.100.9", "web:wrong").status, 401);
    }
    // now even the right secret is refused from that address...
    assert_eq!(from("198.51.100.9", "web:s3cret").status, 429);
    // ...and not from another one
    assert_eq!(from("203.0.113.1", "web:s3cret").status, 200);
}

#[test]
fn custom_attributes_become_claims_only_when_released_and_scoped() {
    let p = setup();
    p.db.set_user_attr("alice", "department", &["eng".into()])
        .unwrap();
    p.db.set_user_attr("alice", "teams", &["a".into(), "b".into()])
        .unwrap();
    p.db.set_user_attr("alice", "secret", &["x".into()])
        .unwrap();
    let claims_of = |t: &serde_json::Value| -> serde_json::Value {
        serde_json::from_slice(
            &b64_decode(t["id_token"].as_str().unwrap().split('.').nth(1).unwrap()).unwrap(),
        )
        .unwrap()
    };
    let userinfo = |t: &serde_json::Value| {
        let mut ui = get("/userinfo", "", None);
        ui.authorization = Some(format!("Bearer {}", t["access_token"].as_str().unwrap()));
        json(&p.handle(&ui))
    };
    // nothing is released by default
    let t = code_to_tokens(&p, "openid profile");
    assert!(claims_of(&t).get("department").is_none());
    assert!(userinfo(&t).get("department").is_none());
    // standard claim names and wildcards are refused
    assert!(
        p.db.set_release_list("oidc", "web", &["email".into()])
            .is_err()
    );
    assert!(p.db.set_release_list("oidc", "web", &["*".into()]).is_err());
    p.db.set_release_list("oidc", "web", &["department".into(), "teams".into()])
        .unwrap();
    let t = code_to_tokens(&p, "openid profile");
    for c in [claims_of(&t), userinfo(&t)] {
        assert_eq!(c["department"], "eng");
        assert_eq!(c["teams"], serde_json::json!(["a", "b"]));
        assert!(c.get("secret").is_none(), "only what was released");
    }
    // without the profile scope nothing is added
    let t = code_to_tokens(&p, "openid");
    assert!(claims_of(&t).get("department").is_none());
    assert!(userinfo(&t).get("department").is_none());
}

#[test]
fn typed_attributes_become_json_numbers_and_booleans() {
    let p = setup();
    p.db.set_user_attr("alice", "level", &["7".into()]).unwrap();
    p.db.set_user_attr("alice", "admin", &["true".into()])
        .unwrap();
    p.db.set_user_attr("alice", "ids", &["1".into(), "2".into()])
        .unwrap();
    // a stored value that does not fit refuses the type change; the type is unchanged
    p.db.set_user_attr("alice", "note", &["hello".into()])
        .unwrap();
    assert!(p.db.set_attr_type("note", "int").is_err());
    assert_eq!(p.db.attr_type("note"), "string");
    p.db.set_attr_type("level", "int").unwrap();
    p.db.set_attr_type("admin", "bool").unwrap();
    p.db.set_attr_type("ids", "int").unwrap();
    // later values are checked against the type
    assert!(
        p.db.set_user_attr("alice", "level", &["07".into()])
            .is_err()
    );
    assert!(
        p.db.set_user_attr("alice", "level", &["+7".into()])
            .is_err()
    );
    assert!(
        p.db.set_user_attr("alice", "admin", &["yes".into()])
            .is_err()
    );
    p.db.set_release_list(
        "oidc",
        "web",
        &["level".into(), "admin".into(), "ids".into(), "note".into()],
    )
    .unwrap();
    let t = code_to_tokens(&p, "openid profile");
    let c: serde_json::Value = serde_json::from_slice(
        &b64_decode(t["id_token"].as_str().unwrap().split('.').nth(1).unwrap()).unwrap(),
    )
    .unwrap();
    assert_eq!(c["level"], serde_json::json!(7));
    assert_eq!(c["admin"], serde_json::json!(true));
    assert_eq!(c["ids"], serde_json::json!([1, 2]));
    assert_eq!(c["note"], "hello");
    // back to text
    p.db.set_attr_type("level", "string").unwrap();
    assert_eq!(p.db.attr_type("level"), "string");
}
