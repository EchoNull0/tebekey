//! /healthz and /metrics.
use tebekey::auth::hash_password;
use tebekey::oidc::*;
use tebekey::store::Db;

fn setup(token: Option<&str>) -> Provider {
    let db = Db::open_memory().unwrap();
    db.create_user(
        "id-alice",
        "alice",
        &hash_password("correct horse battery").unwrap(),
        None,
        None,
        0,
    )
    .unwrap();
    let mut p = Provider::new(db, "https://id.example.test").unwrap();
    p.metrics_token = token.map(str::to_string);
    p
}

fn get(path: &str, auth: Option<&str>) -> Request {
    Request {
        client_ip: None,
        method: "GET".into(),
        path: path.into(),
        query: String::new(),
        cookie: None,
        authorization: auth.map(str::to_string),
        content_type: None,
        body: String::new(),
    }
}

fn text(r: &Response) -> String {
    String::from_utf8_lossy(&r.body).to_string()
}

#[test]
fn healthz_answers_without_credentials_and_says_nothing_else() {
    let p = setup(None);
    let r = p.handle(&get("/healthz", None));
    assert_eq!((r.status, text(&r).as_str()), (200, "ok"));
}

#[test]
fn metrics_are_off_without_a_token() {
    let p = setup(None);
    assert_eq!(p.handle(&get("/metrics", None)).status, 404);
    assert_eq!(
        p.handle(&get("/metrics", Some("Bearer anything-at-all-123")))
            .status,
        404
    );
}

#[test]
fn metrics_need_the_token() {
    let tok = "a-long-enough-metrics-token";
    let p = setup(Some(tok));
    assert_eq!(p.handle(&get("/metrics", None)).status, 401);
    assert_eq!(p.handle(&get("/metrics", Some("Bearer wrong"))).status, 401);
    assert_eq!(
        p.handle(&get("/metrics", Some(tok))).status,
        401,
        "the Bearer scheme is required"
    );
    let r = p.handle(&get("/metrics", Some(&format!("Bearer {tok}"))));
    assert_eq!(r.status, 200);
    let body = text(&r);
    assert!(body.contains("tebekey_users 1\n"), "{body}");
    assert!(body.contains("tebekey_build_info{version=\""));
    assert!(body.contains(&format!(
        "tebekey_schema_version {}\n",
        tebekey::store::SCHEMA_VERSION
    )));
    assert!(r.header("content-type").unwrap().starts_with("text/plain"));
}

#[test]
fn events_are_counted_and_nothing_private_is_exposed() {
    let tok = "a-long-enough-metrics-token";
    let p = setup(Some(tok));
    assert!(p.authenticate("alice", "wrong password").is_err());
    assert!(p.authenticate("alice", "wrong password").is_err());
    assert!(p.authenticate("alice", "correct horse battery").is_ok());
    p.advance_clock(100);
    let body = text(&p.handle(&get("/metrics", Some(&format!("Bearer {tok}")))));
    assert!(
        body.contains("tebekey_events_total{event=\"login.failed\"} 2\n"),
        "{body}"
    );
    assert!(
        body.contains("tebekey_events_total{event=\"login.ok\"} 1\n"),
        "{body}"
    );
    assert!(body.contains("tebekey_uptime_seconds 1"), "{body}");
    for secret in ["alice", "wrong password", "correct horse", tok] {
        assert!(
            !body.contains(secret),
            "{secret} must not appear in the metrics"
        );
    }
}
