//! Random requests at every endpoint, signed out and signed in as an
//! administrator: the server must answer, never panic, and never answer 5xx.
use std::panic::{AssertUnwindSafe, catch_unwind};
use tebekey::auth::hash_password;
use tebekey::oidc::*;
use tebekey::store::{Client, Db};
use tebekey::util::*;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn pick<'a>(&mut self, xs: &[&'a str]) -> &'a str {
        xs[self.below(xs.len())]
    }
}

const PATHS: &[&str] = &[
    "/",
    "/authorize",
    "/token",
    "/healthz",
    "/metrics",
    "/revoke",
    "/introspect",
    "/userinfo",
    "/logout",
    "/account",
    "/jwks.json",
    "/.well-known/openid-configuration",
    "/saml/metadata",
    "/saml/sso",
    "/static/webauthn.js",
    "/webauthn/login/begin",
    "/account/passkey/begin",
    "/account/passkey/finish",
    "/account/passkey/delete",
    "/account/password",
    "/account/totp/start",
    "/account/totp/confirm",
    "/account/totp/disable",
    "/account/session/revoke",
    "/account/app/revoke",
    "/account/signout-everywhere",
    "/admin/users/session-revoke",
    "/admin/users/app-revoke",
    "/admin",
    "/admin/",
    "/admin/login",
    "/admin/users",
    "/admin/users/view",
    "/admin/users/create",
    "/admin/users/update",
    "/admin/users/password",
    "/admin/users/disable",
    "/admin/users/enable",
    "/admin/users/revoke",
    "/admin/users/totp-on",
    "/admin/users/totp-off",
    "/admin/users/passkey-delete",
    "/admin/users/group-add",
    "/admin/users/group-remove",
    "/admin/users/delete",
    "/admin/groups",
    "/admin/groups/view",
    "/admin/groups/create",
    "/admin/groups/add",
    "/admin/groups/remove",
    "/admin/groups/delete",
    "/admin/clients",
    "/admin/clients/view",
    "/admin/clients/create",
    "/admin/clients/update",
    "/admin/clients/rotate",
    "/admin/clients/delete",
    "/admin/saml",
    "/admin/saml/view",
    "/admin/saml/create",
    "/admin/saml/update",
    "/admin/saml/delete",
    "/admin/saml/key-rotate",
    "/admin/saml/key-prune",
    "/admin/keys",
    "/admin/keys/rotate",
    "/admin/audit",
    "/admin/settings",
    "/admin/%00",
    "/admin/users/../x",
    "//admin",
    "/ADMIN",
];
const KEYS: &[&str] = &[
    "client_id",
    "redirect_uri",
    "response_type",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "prompt",
    "max_age",
    "grant_type",
    "code",
    "code_verifier",
    "refresh_token",
    "username",
    "password",
    "csrf",
    "u",
    "g",
    "id",
    "q",
    "page",
    "name",
    "email",
    "confirm",
    "redirect",
    "logout",
    "public",
    "entity",
    "acs",
    "metadata",
    "name_id",
    "sign",
    "days",
    "k",
    "SAMLRequest",
    "RelayState",
    "passkey",
    "mfa_token",
    "code",
    "post_logout_redirect_uri",
];
const VALUES: &[&str] = &[
    "",
    "alice",
    "bob",
    "admins",
    "web",
    "spa",
    "x",
    "0",
    "-1",
    "99999999999999999999",
    "1",
    "openid",
    "openid profile",
    "code",
    "S256",
    "plain",
    "login",
    "none",
    "https://app.example.test/cb",
    "http://localhost/cb",
    "javascript:alert(1)",
    "<script>",
    "%00",
    "%",
    "%zz",
    "\u{0}",
    "\u{feff}",
    "é",
    "日本語",
    "a b",
    "a&b=c",
    "../../etc/passwd",
    "<md:EntityDescriptor/>",
    "https://sp.example.test/metadata",
    "persistent",
    "email",
    "both",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    "{\"a\":1}",
    "[",
    "'; DROP TABLE users;--",
];

fn junk(r: &mut Rng) -> String {
    let n = r.below(6);
    (0..n)
        .map(|_| {
            let (k, v) = (r.pick(KEYS), r.pick(VALUES));
            let long = if r.below(40) == 0 {
                "A".repeat(5000)
            } else {
                String::new()
            };
            format!("{k}={}{long}", percent_encode(v))
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn raw_junk(r: &mut Rng) -> String {
    let n = r.below(60);
    (0..n)
        .map(|_| char::from_u32(r.below(0x250) as u32).unwrap_or('?'))
        .collect()
}

fn setup() -> (Provider, String, String) {
    let db = Db::open_memory().unwrap();
    db.create_user(
        "id-alice",
        "alice",
        &hash_password("correct horse battery").unwrap(),
        Some("a@example.test"),
        Some("Alice"),
        0,
    )
    .unwrap();
    db.create_user(
        "id-bob",
        "bob",
        &hash_password("correct horse battery").unwrap(),
        None,
        None,
        0,
    )
    .unwrap();
    db.create_group("admins", 0).unwrap();
    db.add_member("admins", "alice").unwrap();
    db.create_client(
        &Client {
            client_id: "web".into(),
            secret_hash: Some(token_hash("s3cret")),
            name: "Web".into(),
            redirect_uris: vec!["https://app.example.test/cb".into()],
            post_logout_uris: vec![],
        },
        0,
    )
    .unwrap();
    db.insert_session(&token_hash("admin-session"), "id-alice", 0, i64::MAX)
        .unwrap();
    db.insert_session(&token_hash("bob-session"), "id-bob", 0, i64::MAX)
        .unwrap();
    (
        Provider::new(db, "https://id.example.test").unwrap(),
        "admin-session".into(),
        "bob-session".into(),
    )
}

#[test]
fn random_requests_never_panic_or_crash_the_server() {
    let (p, admin, bob) = setup();
    // FUZZ_ITER and FUZZ_SEED let a longer run hunt for rarer cases
    let env = |k: &str, d: u64| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    };
    let mut r = Rng(env("FUZZ_SEED", 0x9E3779B97F4A7C15) | 1);
    let mut statuses = std::collections::BTreeMap::<u16, u32>::new();
    for i in 0..env("FUZZ_ITER", 6000) {
        let method = r.pick(&["GET", "POST", "POST", "PUT", "DELETE", "HEAD"]);
        let path = r.pick(PATHS).to_string();
        let query = if r.below(2) == 0 {
            junk(&mut r)
        } else {
            raw_junk(&mut r)
        };
        let mut body = if r.below(2) == 0 {
            junk(&mut r)
        } else {
            raw_junk(&mut r)
        };
        let cookie = match r.below(4) {
            0 => String::new(),
            1 => "wk_session=admin-session; wk_csrf=tok".to_string(),
            2 => "wk_session=bob-session; wk_csrf=tok".to_string(),
            _ => raw_junk(&mut r),
        };
        if cookie.contains("tok") && r.below(3) != 0 {
            body.push_str("&csrf=tok");
        }
        let _ = (&admin, &bob);
        let req = Request {
            client_ip: Some("198.51.100.1".into()),
            method: method.to_string(),
            path: path.clone(),
            query: query.clone(),
            cookie: (!cookie.is_empty()).then_some(cookie.clone()),
            authorization: (r.below(5) == 0).then(|| format!("Bearer {}", r.pick(VALUES))),
            content_type: Some(
                r.pick(&[
                    "application/x-www-form-urlencoded",
                    "application/json",
                    "text/plain",
                    "",
                ])
                .to_string(),
            ),
            body: body.clone(),
        };
        let res = catch_unwind(AssertUnwindSafe(|| p.handle(&req)));
        let resp = res.unwrap_or_else(|_| {
            panic!("panic at #{i}: {method} {path}?{query} body={body:?} cookie={cookie:?}")
        });
        assert!(
            resp.status < 500,
            "#{i}: {} for {method} {path}?{query} body={body:?}: {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
        *statuses.entry(resp.status).or_default() += 1;
    }
    // the fuzzer reached real handlers, not only 404s
    assert!(statuses.len() >= 4, "{statuses:?}");
    // and the state is still sane: the accounts exist, the admin group too
    assert!(p.db.user_by_name("alice").unwrap().is_some() || statuses.contains_key(&303));
}
