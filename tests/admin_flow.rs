//! The /admin pages: who may enter, CSRF, and each action's effect.
use tebekey::admin::REAUTH_WINDOW;
use tebekey::auth::hash_password;
use tebekey::oidc::*;
use tebekey::store::Db;
use tebekey::util::*;

const ISS: &str = "https://id.example.test";
const PW: &str = "correct horse battery";

fn setup() -> Provider {
    let db = Db::open_memory().unwrap();
    for (id, name) in [("id-alice", "alice"), ("id-bob", "bob")] {
        db.create_user(
            id,
            name,
            &hash_password(PW).unwrap(),
            Some(&format!("{name}@example.test")),
            Some(&format!("{name} Example")),
            0,
        )
        .unwrap();
    }
    db.create_group("admins", 0).unwrap();
    db.add_member("admins", "alice").unwrap();
    Provider::new(db, ISS).unwrap()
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

fn location(r: &Response) -> String {
    r.header("location").unwrap_or("").to_string()
}

struct Session {
    cookie: String,
    csrf: String,
}

/// Signs in through the admin login form.
fn sign_in(p: &Provider, user: &str) -> Session {
    let page = p.handle(&rq("GET", "/admin", "", "", ""));
    assert_eq!(page.status, 200);
    let csrf = set_cookie(&page, "wk_csrf").unwrap();
    let form = format!(
        "csrf={csrf}&username={user}&password={}",
        percent_encode(PW)
    );
    let r = p.handle(&rq(
        "POST",
        "/admin/login",
        "",
        &format!("wk_csrf={csrf}"),
        &form,
    ));
    assert_eq!(r.status, 303, "{}", body(&r));
    let session = set_cookie(&r, "wk_session").unwrap();
    // the next page load hands out a fresh CSRF token
    let home = p.handle(&rq(
        "GET",
        "/admin",
        "",
        &format!("wk_session={session}"),
        "",
    ));
    let csrf = set_cookie(&home, "wk_csrf").unwrap_or_else(|| panic!("{}", body(&home)));
    Session {
        cookie: format!("wk_session={session}; wk_csrf={csrf}"),
        csrf,
    }
}

impl Session {
    fn get(&self, p: &Provider, path: &str, query: &str) -> Response {
        p.handle(&rq("GET", path, query, &self.cookie, ""))
    }
    fn post(&self, p: &Provider, path: &str, fields: &[(&str, &str)]) -> Response {
        let mut b = format!("csrf={}", self.csrf);
        for (k, v) in fields {
            b.push_str(&format!("&{k}={}", percent_encode(v)));
        }
        p.handle(&rq("POST", path, "", &self.cookie, &b))
    }
}

#[test]
fn only_administrators_get_in() {
    let p = setup();
    // signed out: the login form, nothing of the admin
    let r = p.handle(&rq("GET", "/admin/users", "", "", ""));
    assert_eq!(r.status, 200);
    assert!(body(&r).contains("name=\"password\""));
    assert!(!body(&r).contains("Users"));
    // a signed-in user who is not in the group is refused
    let bob = sign_in_raw(&p, "bob");
    let r = p.handle(&rq("GET", "/admin", "", &bob, ""));
    assert_eq!(r.status, 403);
    // and cannot act either
    let r = p.handle(&rq(
        "POST",
        "/admin/users/delete",
        "",
        &bob,
        "csrf=x&u=alice&confirm=alice",
    ));
    assert_eq!(r.status, 403);
    assert!(p.db.user_by_name("alice").unwrap().is_some());
    // removing the admin group switches nothing on by itself
    let s = sign_in(&p, "alice");
    assert_eq!(s.get(&p, "/admin", "").status, 200);
}

/// Session cookie for a user, without the admin-only CSRF steps.
fn sign_in_raw(p: &Provider, user: &str) -> String {
    let page = p.handle(&rq("GET", "/admin", "", "", ""));
    let csrf = set_cookie(&page, "wk_csrf").unwrap();
    let r = p.handle(&rq(
        "POST",
        "/admin/login",
        "",
        &format!("wk_csrf={csrf}"),
        &format!(
            "csrf={csrf}&username={user}&password={}",
            percent_encode(PW)
        ),
    ));
    format!("wk_session={}", set_cookie(&r, "wk_session").unwrap())
}

#[test]
fn ui_can_be_switched_off() {
    let mut p = setup();
    p.admin_group = None;
    assert_eq!(p.handle(&rq("GET", "/admin", "", "", "")).status, 404);
}

#[test]
fn every_page_renders() {
    let p = setup();
    let s = sign_in(&p, "alice");
    for path in [
        "/admin",
        "/admin/users",
        "/admin/groups",
        "/admin/clients",
        "/admin/saml",
        "/admin/keys",
        "/admin/audit",
        "/admin/settings",
    ] {
        let r = s.get(&p, path, "");
        assert_eq!(r.status, 200, "{path}");
        assert!(body(&r).contains("<nav>"), "{path}");
    }
    assert_eq!(s.get(&p, "/admin/users/view", "u=alice").status, 200);
    assert_eq!(s.get(&p, "/admin/users/view", "u=nobody").status, 404);
    assert_eq!(s.get(&p, "/admin/groups/view", "g=admins").status, 200);
    assert_eq!(s.get(&p, "/admin/nowhere", "").status, 404);
}

#[test]
fn changes_need_the_csrf_token() {
    let p = setup();
    let s = sign_in(&p, "alice");
    // no token, wrong token
    for b in ["u=bob&confirm=bob", "csrf=wrong&u=bob&confirm=bob"] {
        let r = p.handle(&rq("POST", "/admin/users/delete", "", &s.cookie, b));
        assert_eq!(r.status, 403);
    }
    // the right token in the form but no matching cookie
    let r = p.handle(&rq(
        "POST",
        "/admin/users/delete",
        "",
        s.cookie.split(';').next().unwrap(),
        &format!("csrf={}&u=bob&confirm=bob", s.csrf),
    ));
    assert_eq!(r.status, 403);
    assert!(p.db.user_by_name("bob").unwrap().is_some());
    // a GET never changes anything
    let r = p.handle(&rq(
        "GET",
        "/admin/users/delete",
        "u=bob&confirm=bob",
        &s.cookie,
        "",
    ));
    assert_eq!(r.status, 404);
    assert!(p.db.user_by_name("bob").unwrap().is_some());
}

#[test]
fn user_lifecycle() {
    let p = setup();
    let s = sign_in(&p, "alice");
    // create
    let r = s.post(
        &p,
        "/admin/users/create",
        &[
            ("username", "carol"),
            ("name", "Carol <b>C</b>"),
            ("email", "carol@example.test"),
            ("password", "a long enough password"),
        ],
    );
    assert_eq!(r.status, 303, "{}", body(&r));
    assert!(location(&r).contains("/admin/users/view?u=carol"));
    let carol = p.db.user_by_name("carol").unwrap().unwrap();
    assert_eq!(carol.email.as_deref(), Some("carol@example.test"));
    // markup in a display name is shown as text
    let page = body(&s.get(&p, "/admin/users/view", "u=carol"));
    assert!(page.contains("Carol &lt;b&gt;C&lt;/b&gt;"));
    assert!(!page.contains("<b>C</b>"));
    // bad input is refused with a message, nothing is created
    for fields in [
        vec![
            ("username", "Bad Name"),
            ("password", "a long enough password"),
        ],
        vec![("username", "dave"), ("password", "short")],
        vec![
            ("username", "carol"),
            ("password", "a long enough password"),
        ],
        vec![
            ("username", "dave"),
            ("email", "nope"),
            ("password", "a long enough password"),
        ],
    ] {
        let r = s.post(&p, "/admin/users/create", &fields);
        assert!(
            location(&r).contains("err="),
            "{fields:?} -> {}",
            location(&r)
        );
    }
    assert!(p.db.user_by_name("dave").unwrap().is_none());
    // update
    s.post(
        &p,
        "/admin/users/update",
        &[("u", "carol"), ("name", "Carol Two"), ("email", "")],
    );
    let c = p.db.user_by_name("carol").unwrap().unwrap();
    assert_eq!(
        (c.name.as_deref(), c.email.as_deref()),
        (Some("Carol Two"), None)
    );
    // password change ends sessions
    p.db.insert_session("sess-carol", &carol.id, 0, i64::MAX)
        .unwrap();
    s.post(
        &p,
        "/admin/users/password",
        &[("u", "carol"), ("password", "another long password")],
    );
    assert!(p.db.session("sess-carol", 1).unwrap().is_none());
    assert!(p.authenticate("carol", "another long password").is_ok());
    // disable / enable
    s.post(&p, "/admin/users/disable", &[("u", "carol")]);
    assert!(p.db.user_by_name("carol").unwrap().unwrap().disabled);
    s.post(&p, "/admin/users/enable", &[("u", "carol")]);
    assert!(!p.db.user_by_name("carol").unwrap().unwrap().disabled);
    // never your own account
    let r = s.post(&p, "/admin/users/disable", &[("u", "alice")]);
    assert!(location(&r).contains("err="));
    assert!(!p.db.user_by_name("alice").unwrap().unwrap().disabled);
    let r = s.post(
        &p,
        "/admin/users/delete",
        &[("u", "alice"), ("confirm", "alice")],
    );
    assert!(location(&r).contains("err="));
    assert!(p.db.user_by_name("alice").unwrap().is_some());
    // second factor
    let r = s.post(&p, "/admin/users/totp-on", &[("u", "carol")]);
    assert_eq!(r.status, 200);
    assert!(body(&r).contains("otpauth://"));
    assert!(p.db.has_totp(&carol.id).unwrap());
    s.post(&p, "/admin/users/totp-off", &[("u", "carol")]);
    assert!(!p.db.has_totp(&carol.id).unwrap());
    // passkeys
    p.db.add_passkey("cred-1", &carol.id, &[4u8; 65], 0, "laptop", 5)
        .unwrap();
    assert!(body(&s.get(&p, "/admin/users/view", "u=carol")).contains("laptop"));
    s.post(
        &p,
        "/admin/users/passkey-delete",
        &[("u", "carol"), ("k", "cred-1")],
    );
    assert!(p.db.passkeys_of(&carol.id).unwrap().is_empty());
    // delete needs the name typed
    let r = s.post(
        &p,
        "/admin/users/delete",
        &[("u", "carol"), ("confirm", "wrong")],
    );
    assert!(location(&r).contains("err="));
    assert!(p.db.user_by_name("carol").unwrap().is_some());
    p.db.insert_session("sess-carol2", &carol.id, 0, i64::MAX)
        .unwrap();
    s.post(
        &p,
        "/admin/users/delete",
        &[("u", "carol"), ("confirm", "carol")],
    );
    assert!(p.db.user_by_name("carol").unwrap().is_none());
    assert!(p.db.session("sess-carol2", 1).unwrap().is_none());
}

#[test]
fn user_list_searches_and_pages() {
    let p = setup();
    for i in 0..30 {
        p.db.create_user(
            &format!("i{i}"),
            &format!("user{i:02}"),
            "h",
            Some("x@example.test"),
            None,
            0,
        )
        .unwrap();
    }
    let s = sign_in(&p, "alice");
    let first = body(&s.get(&p, "/admin/users", ""));
    assert!(first.contains("user00") && !first.contains("user29"));
    assert!(first.contains("page=1"));
    let second = body(&s.get(&p, "/admin/users", "page=1"));
    assert!(second.contains("user29") && !second.contains("user00"));
    let found = body(&s.get(&p, "/admin/users", "q=user2"));
    assert!(found.contains("user20") && !found.contains("user10"));
    // LIKE wildcards in the query are just characters
    let found = body(&s.get(&p, "/admin/users", "q=%25"));
    assert!(!found.contains("user00"));
    let found = body(&s.get(&p, "/admin/users", "q=BOB"));
    assert!(found.contains(">bob<"));
}

#[test]
fn groups_and_the_admin_group_are_protected() {
    let p = setup();
    let s = sign_in(&p, "alice");
    s.post(&p, "/admin/groups/create", &[("name", "staff")]);
    assert!(p.db.group_exists("staff").unwrap());
    let r = s.post(&p, "/admin/groups/create", &[("name", "Not Valid")]);
    assert!(location(&r).contains("err="));
    s.post(&p, "/admin/groups/add", &[("g", "staff"), ("u", "bob")]);
    assert_eq!(p.db.members_of("staff").unwrap(), vec!["bob"]);
    let r = s.post(&p, "/admin/groups/add", &[("g", "staff"), ("u", "ghost")]);
    assert!(location(&r).contains("err="));
    s.post(
        &p,
        "/admin/users/group-add",
        &[("u", "alice"), ("g", "staff")],
    );
    assert_eq!(p.db.members_of("staff").unwrap(), vec!["alice", "bob"]);
    s.post(
        &p,
        "/admin/users/group-remove",
        &[("u", "alice"), ("g", "staff")],
    );
    s.post(&p, "/admin/groups/remove", &[("g", "staff"), ("u", "bob")]);
    assert!(p.db.members_of("staff").unwrap().is_empty());
    // an administrator cannot remove themselves from the admin group, nor delete it
    let r = s.post(
        &p,
        "/admin/groups/remove",
        &[("g", "admins"), ("u", "alice")],
    );
    assert!(location(&r).contains("err="));
    let r = s.post(
        &p,
        "/admin/users/group-remove",
        &[("g", "admins"), ("u", "alice")],
    );
    assert!(location(&r).contains("err="));
    assert_eq!(p.db.members_of("admins").unwrap(), vec!["alice"]);
    let r = s.post(&p, "/admin/groups/delete", &[("g", "admins")]);
    assert!(location(&r).contains("err="));
    assert!(p.db.group_exists("admins").unwrap());
    s.post(&p, "/admin/groups/delete", &[("g", "staff")]);
    assert!(!p.db.group_exists("staff").unwrap());
    // promoting bob lets bob in; removing bob shuts the door again
    s.post(&p, "/admin/groups/add", &[("g", "admins"), ("u", "bob")]);
    let bob = sign_in(&p, "bob");
    assert_eq!(bob.get(&p, "/admin", "").status, 200);
    s.post(&p, "/admin/groups/remove", &[("g", "admins"), ("u", "bob")]);
    assert_eq!(bob.get(&p, "/admin", "").status, 403);
}

#[test]
fn application_lifecycle() {
    let p = setup();
    let s = sign_in(&p, "alice");
    let r = s.post(
        &p,
        "/admin/clients/create",
        &[
            ("id", "web"),
            ("name", "Web app"),
            (
                "redirect",
                "https://app.example.test/cb\n\nhttp://localhost:3000/cb",
            ),
            ("logout", "https://app.example.test/bye"),
        ],
    );
    assert_eq!(r.status, 200, "{}", body(&r));
    let page = body(&r);
    let secret = page
        .split("<code>")
        .nth(1)
        .unwrap()
        .split("</code>")
        .next()
        .unwrap()
        .to_string();
    let c = p.db.client("web").unwrap().unwrap();
    assert_eq!(
        c.secret_hash.as_deref(),
        Some(token_hash(&secret).as_str()),
        "only the hash is stored"
    );
    assert_eq!(c.redirect_uris.len(), 2);
    // public client: no secret
    let r = s.post(
        &p,
        "/admin/clients/create",
        &[
            ("id", "spa"),
            ("redirect", "https://spa.example.test/cb"),
            ("public", "1"),
        ],
    );
    assert!(body(&r).contains("no secret"));
    assert!(p.db.client("spa").unwrap().unwrap().secret_hash.is_none());
    // bad input
    for fields in [
        vec![("id", "bad id"), ("redirect", "https://a.example.test/cb")],
        vec![("id", "x"), ("redirect", "")],
        vec![("id", "x"), ("redirect", "http://evil.example/cb")],
        vec![("id", "web"), ("redirect", "https://a.example.test/cb")],
    ] {
        let r = s.post(&p, "/admin/clients/create", &fields);
        assert_eq!(r.status, 303, "{fields:?}");
        assert!(location(&r).contains("err="), "{fields:?}");
    }
    // update
    s.post(
        &p,
        "/admin/clients/update",
        &[
            ("id", "web"),
            ("name", "Renamed"),
            ("redirect", "https://new.example.test/cb"),
            ("logout", ""),
        ],
    );
    let c = p.db.client("web").unwrap().unwrap();
    assert_eq!(c.name, "Renamed");
    assert_eq!(c.redirect_uris, vec!["https://new.example.test/cb"]);
    assert!(c.post_logout_uris.is_empty());
    let r = s.post(
        &p,
        "/admin/clients/update",
        &[("id", "web"), ("redirect", "")],
    );
    assert!(location(&r).contains("err="));
    // rotate: new secret, old refresh tokens gone
    let old_hash = c.secret_hash.clone().unwrap();
    p.db.insert_refresh(
        "rt1",
        &tebekey::store::RefreshToken {
            family: "f".into(),
            client_id: "web".into(),
            user_id: "id-bob".into(),
            scope: "openid".into(),
            auth_time: 0,
        },
        i64::MAX,
    )
    .unwrap();
    let r = s.post(&p, "/admin/clients/rotate", &[("id", "web")]);
    assert_eq!(r.status, 200);
    let new = body(&r)
        .split("<code>")
        .nth(1)
        .unwrap()
        .split("</code>")
        .next()
        .unwrap()
        .to_string();
    assert_ne!(token_hash(&new), old_hash);
    assert_eq!(
        p.db.client("web").unwrap().unwrap().secret_hash.unwrap(),
        token_hash(&new)
    );
    assert!(matches!(
        p.db.use_refresh("rt1", 1, &|_| true).unwrap(),
        tebekey::store::RefreshLookup::NotFound
    ));
    let r = s.post(&p, "/admin/clients/rotate", &[("id", "spa")]);
    assert!(
        location(&r).contains("err="),
        "a public client has no secret to rotate"
    );
    // delete
    s.post(&p, "/admin/clients/delete", &[("id", "web")]);
    assert!(p.db.client("web").unwrap().is_none());
}

#[test]
fn saml_providers_and_keys() {
    let p = setup();
    let s = sign_in(&p, "alice");
    let r = s.post(
        &p,
        "/admin/saml/create",
        &[
            ("entity", "https://sp.example.test/metadata"),
            ("acs", "https://sp.example.test/acs"),
            ("name", "Wiki"),
            ("name_id", "email"),
            ("sign", "both"),
        ],
    );
    assert_eq!(r.status, 303, "{}", body(&r));
    assert!(!location(&r).contains("err="), "{}", location(&r));
    let sp =
        p.db.sp("https://sp.example.test/metadata")
            .unwrap()
            .unwrap();
    assert_eq!(
        (sp.name.as_str(), sp.name_id.as_str(), sp.sign.as_str()),
        ("Wiki", "email", "both")
    );
    // from metadata
    let xml = "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"https://sp2.example.test/m\"><md:SPSSODescriptor protocolSupportEnumeration=\"urn:oasis:names:tc:SAML:2.0:protocol\"><md:AssertionConsumerService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"https://sp2.example.test/acs\" index=\"0\"/></md:SPSSODescriptor></md:EntityDescriptor>";
    let r = s.post(
        &p,
        "/admin/saml/create",
        &[
            ("metadata", xml),
            ("name_id", "persistent"),
            ("sign", "assertion"),
        ],
    );
    assert!(!location(&r).contains("err="), "{}", location(&r));
    assert!(p.db.sp("https://sp2.example.test/m").unwrap().is_some());
    // bad input
    for fields in [
        vec![
            ("entity", "https://x.example.test/m"),
            ("acs", ""),
            ("name_id", "email"),
            ("sign", "both"),
        ],
        vec![
            ("entity", "https://x.example.test/m"),
            ("acs", "http://evil.example/acs"),
            ("name_id", "email"),
            ("sign", "both"),
        ],
        vec![
            ("entity", "https://x.example.test/m"),
            ("acs", "https://x.example.test/acs"),
            ("name_id", "weird"),
            ("sign", "both"),
        ],
        vec![
            ("metadata", "<not-saml/>"),
            ("name_id", "email"),
            ("sign", "both"),
        ],
    ] {
        let r = s.post(&p, "/admin/saml/create", &fields);
        assert!(location(&r).contains("err="), "{fields:?}");
    }
    // update and delete
    s.post(
        &p,
        "/admin/saml/update",
        &[
            ("id", "https://sp.example.test/metadata"),
            ("name", "Wiki 2"),
            ("acs", "https://sp.example.test/acs2"),
            ("name_id", "username"),
            ("sign", "assertion"),
        ],
    );
    let sp =
        p.db.sp("https://sp.example.test/metadata")
            .unwrap()
            .unwrap();
    assert_eq!(
        (sp.name.as_str(), sp.acs_urls.clone(), sp.name_id.as_str()),
        (
            "Wiki 2",
            vec!["https://sp.example.test/acs2".to_string()],
            "username"
        )
    );
    assert_eq!(
        s.get(
            &p,
            "/admin/saml/view",
            "id=https%3A%2F%2Fsp.example.test%2Fmetadata"
        )
        .status,
        200
    );
    s.post(
        &p,
        "/admin/saml/delete",
        &[("id", "https://sp2.example.test/m")],
    );
    assert!(p.db.sp("https://sp2.example.test/m").unwrap().is_none());
    // certificates
    assert_eq!(p.db.saml_keys().unwrap().len(), 1);
    s.post(&p, "/admin/saml/key-rotate", &[("days", "1")]);
    assert_eq!(p.db.saml_keys().unwrap().len(), 2);
    let r = s.post(&p, "/admin/saml/key-rotate", &[("days", "-4")]);
    assert!(location(&r).contains("err="));
    assert_eq!(p.db.saml_keys().unwrap().len(), 2);
    p.advance_clock(2 * 86_400);
    let s = sign_in(&p, "alice"); // the earlier session has expired by now
    s.post(&p, "/admin/saml/key-prune", &[]);
    assert_eq!(p.db.saml_keys().unwrap().len(), 1);
}

#[test]
fn oidc_key_rotation_and_the_audit_log() {
    let p = setup();
    let s = sign_in(&p, "alice");
    let before = p.db.keys().unwrap().len();
    s.post(&p, "/admin/keys/rotate", &[]);
    assert_eq!(p.db.keys().unwrap().len(), before + 1);
    s.post(
        &p,
        "/admin/users/create",
        &[("username", "erin"), ("password", "a long enough password")],
    );
    s.post(&p, "/admin/users/disable", &[("u", "erin")]);
    // the log shows what happened and who did it
    let log = body(&s.get(&p, "/admin/audit", ""));
    for want in [
        "admin.key.rotate",
        "admin.user.create",
        "admin.user.disable",
        "login.ok",
    ] {
        assert!(log.contains(want), "{want} in the audit page");
    }
    assert!(log.contains(">alice<"));
    // filtering
    let only = body(&s.get(&p, "/admin/audit", "q=admin.user"));
    assert!(only.contains("admin.user.create") && !only.contains("admin.key.rotate"));
    // a failed sign-in shows up too, and no password appears anywhere
    let _ = p.authenticate("bob", "wrong password here");
    let log = body(&s.get(&p, "/admin/audit", "q=login.failed"));
    assert!(log.contains("login.failed") && !log.contains("wrong password here"));
    // actions of a refused visitor are logged as well
    let bob = sign_in_raw(&p, "bob");
    p.handle(&rq("GET", "/admin", "", &bob, ""));
    assert!(body(&s.get(&p, "/admin/audit", "q=admin.denied")).contains("admin.denied"));
}

#[test]
fn audit_log_is_trimmed() {
    let p = setup();
    for i in 0..50 {
        p.db.audit_add(i, "test.event", "x", "d").unwrap();
    }
    let (_, total) = p.db.audit_page("test", 10, 0).unwrap();
    assert_eq!(total, 50);
    p.db.audit_trim(20).unwrap();
    let (rows, total) = p.db.audit_page("test", 100, 0).unwrap();
    assert_eq!(total, 20);
    assert_eq!(rows[0].ts, 49, "the newest rows are kept");
}

#[test]
fn an_administrator_sees_and_ends_a_users_sessions() {
    let p = setup();
    let s = sign_in(&p, "alice");
    p.db.insert_session_from(
        "bob-s1",
        "id-bob",
        p.now(),
        p.now() + 3600,
        Some("203.0.113.7"),
    )
    .unwrap();
    p.db.insert_session_from("bob-s2", "id-bob", p.now(), p.now() + 3600, None)
        .unwrap();
    p.db.insert_refresh(
        "rt-bob",
        &tebekey::store::RefreshToken {
            family: "fam-b".into(),
            client_id: "web".into(),
            user_id: "id-bob".into(),
            scope: "openid".into(),
            auth_time: 0,
        },
        p.now() + 3600,
    )
    .unwrap();
    let page = body(&s.get(&p, "/admin/users/view", "u=bob"));
    assert!(page.contains("203.0.113.7") && page.contains("an unknown address"));
    assert!(page.contains(">web<") || page.contains("web (renews"));
    s.post(
        &p,
        "/admin/users/session-revoke",
        &[("u", "bob"), ("sid", "bob-s1")],
    );
    assert!(p.db.session("bob-s1", 1).unwrap().is_none());
    assert!(p.db.session("bob-s2", 1).unwrap().is_some());
    // a session of someone else cannot be ended through another user's page
    let r = s.post(
        &p,
        "/admin/users/session-revoke",
        &[("u", "alice"), ("sid", "bob-s2")],
    );
    assert!(location(&r).contains("err="));
    assert!(p.db.session("bob-s2", 1).unwrap().is_some());
    s.post(
        &p,
        "/admin/users/app-revoke",
        &[("u", "bob"), ("family", "fam-b")],
    );
    assert!(matches!(
        p.db.use_refresh("rt-bob", 1, &|_| true).unwrap(),
        tebekey::store::RefreshLookup::NotFound
    ));
}

#[test]
fn old_sign_ins_must_confirm_the_password_before_a_change() {
    let p = setup();
    let s = sign_in(&p, "alice");
    // fresh: no question
    s.post(&p, "/admin/groups/create", &[("name", "one")]);
    assert!(p.db.group_exists("one").unwrap());
    // reading pages never asks
    p.advance_clock(REAUTH_WINDOW + 60);
    assert_eq!(s.get(&p, "/admin/users", "").status, 200);
    // a change after the window is held back and the password is asked
    let r = s.post(&p, "/admin/groups/create", &[("name", "two")]);
    assert_eq!(r.status, 200);
    assert!(body(&r).contains("Confirm your password"));
    assert!(
        body(&r).contains("value=\"two\""),
        "the pending change is carried along"
    );
    assert!(!p.db.group_exists("two").unwrap());
    // wrong password: asked again, still nothing done
    let confirm = |pw: &str| {
        s.post(
            &p,
            "/admin/reauth",
            &[
                ("_path", "/groups/create"),
                ("name", "two"),
                ("reauth_password", pw),
            ],
        )
    };
    let r = confirm("wrong password here");
    assert_eq!(r.status, 200);
    assert!(body(&r).contains("password is wrong"));
    assert!(!p.db.group_exists("two").unwrap());
    // right password: the change goes through, and the next one is not held back
    let r = confirm(PW);
    assert_eq!(r.status, 303, "{}", body(&r));
    assert!(p.db.group_exists("two").unwrap());
    s.post(&p, "/admin/groups/create", &[("name", "three")]);
    assert!(p.db.group_exists("three").unwrap());
    // /reauth cannot be used to loop or to reach nothing
    let r = s.post(
        &p,
        "/admin/reauth",
        &[("_path", "/reauth"), ("reauth_password", PW)],
    );
    assert_eq!(r.status, 303);
    assert_eq!(location(&r), "/admin");
    let r = s.post(
        &p,
        "/admin/reauth",
        &[("_path", "/nope"), ("reauth_password", PW)],
    );
    assert!(location(&r).contains("err="));
    // repeated wrong passwords count toward the lockout
    p.advance_clock(REAUTH_WINDOW + 60);
    for _ in 0..12 {
        confirm("wrong password here");
    }
    let r = confirm(PW);
    assert_eq!(
        r.status, 200,
        "locked out: the right password is refused for a while"
    );
}

#[test]
fn custom_attributes_and_their_release_from_the_ui() {
    let p = setup();
    let s = sign_in(&p, "alice");
    let alice = p.db.user_by_name("alice").unwrap().unwrap();
    // set (several values, one per line), see it, remove it
    let r = s.post(
        &p,
        "/admin/users/attr-set",
        &[
            ("u", "alice"),
            ("attr", "department"),
            ("values", "eng\nops\n"),
        ],
    );
    assert!(!location(&r).contains("err="), "{}", location(&r));
    assert_eq!(
        p.db.user_attrs(&alice.id).unwrap(),
        vec![(
            "department".to_string(),
            vec!["eng".to_string(), "ops".to_string()]
        )]
    );
    let page = body(&s.get(&p, "/admin/users/view", "u=alice"));
    assert!(
        page.contains("department") && page.contains("eng, ops"),
        "{page}"
    );
    // reserved and malformed names are refused with a message
    for bad in ["mail", "uid", "1x", "a b"] {
        let r = s.post(
            &p,
            "/admin/users/attr-set",
            &[("u", "alice"), ("attr", bad), ("values", "x")],
        );
        assert!(location(&r).contains("err="), "{bad}");
    }
    // a service provider and an application get nothing until listed
    s.post(
        &p,
        "/admin/saml/create",
        &[
            ("entity", "https://sp.example.test/metadata"),
            ("acs", "https://sp.example.test/acs"),
            ("name_id", "email"),
            ("sign", "both"),
        ],
    );
    assert!(
        p.db.release_list("saml", "https://sp.example.test/metadata")
            .is_empty()
    );
    let r = s.post(
        &p,
        "/admin/saml/release",
        &[
            ("id", "https://sp.example.test/metadata"),
            ("names", "department\n"),
        ],
    );
    assert!(!location(&r).contains("err="), "{}", location(&r));
    assert_eq!(
        p.db.release_list("saml", "https://sp.example.test/metadata"),
        vec!["department"]
    );
    let page = body(&s.get(
        &p,
        "/admin/saml/view",
        "id=https%3A%2F%2Fsp.example.test%2Fmetadata",
    ));
    assert!(
        page.contains("Single logout") && page.contains("department"),
        "{page}"
    );
    s.post(
        &p,
        "/admin/clients/create",
        &[
            ("id", "app"),
            ("redirect", "https://app.example.test/cb"),
            ("name", "App"),
            ("public", "on"),
        ],
    );
    let r = s.post(
        &p,
        "/admin/clients/release",
        &[("id", "app"), ("names", "department, teams")],
    );
    assert!(!location(&r).contains("err="), "{}", location(&r));
    assert_eq!(
        p.db.release_list("oidc", "app"),
        vec!["department", "teams"]
    );
    let r = s.post(
        &p,
        "/admin/clients/release",
        &[("id", "app"), ("names", "email")],
    );
    assert!(
        location(&r).contains("err="),
        "standard claim names are refused"
    );
    let r = s.post(&p, "/admin/ldap/release", &[("names", "department")]);
    assert!(!location(&r).contains("err="), "{}", location(&r));
    assert_eq!(p.db.release_list("ldap", "ldap"), vec!["department"]);
    // deleting the application or provider forgets the list
    s.post(&p, "/admin/clients/delete", &[("id", "app")]);
    assert!(p.db.release_list("oidc", "app").is_empty());
    s.post(
        &p,
        "/admin/users/attr-unset",
        &[("u", "alice"), ("attr", "department")],
    );
    assert!(p.db.user_attrs(&alice.id).unwrap().is_empty());
}

#[test]
fn users_can_be_exported_and_imported_from_the_web() {
    let p = setup();
    let s = sign_in(&p, "alice");
    assert!(body(&s.get(&p, "/admin/users", "")).contains("Download export"));
    let r = s.post(&p, "/admin/users/export", &[]);
    assert_eq!(r.status, 200);
    assert!(
        r.headers
            .iter()
            .any(|(k, v)| k == "content-disposition" && v.contains("attachment"))
    );
    let doc: serde_json::Value = serde_json::from_str(&body(&r)).unwrap();
    assert!(
        doc["users"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["username"] == "alice" && u["password_hash"].as_str().is_some())
    );
    // import: new user created (with groups and attributes), existing one skipped
    let json = r#"{"users":[
        {"username":"carol","password":"a long enough password","groups":["staff"],"attributes":{"team":["red"]}},
        {"username":"alice","password":"another long password"}]}"#;
    let r = s.post(&p, "/admin/users/import", &[("json", json)]);
    assert_eq!(r.status, 303, "{}", body(&r));
    assert!(location(&r).contains("msg="), "{}", location(&r));
    assert!(p.db.user_by_name("carol").unwrap().is_some());
    let carol = p.db.user_by_name("carol").unwrap().unwrap();
    assert_eq!(
        p.db.user_attrs(&carol.id).unwrap(),
        vec![("team".to_string(), vec!["red".to_string()])]
    );
    // bad input changes nothing
    for bad in ["not json", r#"{"users":[{"username":"dave"}]}"#] {
        let r = s.post(&p, "/admin/users/import", &[("json", bad)]);
        assert!(location(&r).contains("err="), "{}", location(&r));
    }
    assert!(p.db.user_by_name("dave").unwrap().is_none());
    // the audit log records both
    let log: Vec<String> =
        p.db.audit_page("", 50, 0)
            .unwrap()
            .0
            .into_iter()
            .map(|e| e.event)
            .collect();
    assert!(log.iter().any(|e| e == "admin.user.export"));
    assert!(log.iter().any(|e| e == "admin.user.import"));
}
