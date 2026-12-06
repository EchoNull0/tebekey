#![allow(clippy::type_complexity)]
use std::sync::Arc;
use tebekey::auth::hash_password;
use tebekey::ber::*;
use tebekey::ldap::*;
use tebekey::oidc::Provider;
use tebekey::store::Db;

const BASE: &str = "dc=example,dc=com";

fn setup() -> (Arc<Provider>, Arc<Directory>) {
    let db = Db::open_memory().unwrap();
    let h = hash_password("pw-alice-1234").unwrap();
    db.create_user(
        "id-alice",
        "alice",
        &h,
        Some("alice@example.test"),
        Some("Alice Smith"),
        0,
    )
    .unwrap();
    db.create_user(
        "id-bob",
        "bob",
        &hash_password("pw-bob-1234").unwrap(),
        None,
        None,
        0,
    )
    .unwrap();
    db.create_user(
        "id-svc",
        "svc",
        &hash_password("pw-svc-1234").unwrap(),
        None,
        Some("Service"),
        0,
    )
    .unwrap();
    db.create_user("id-gone", "gone", &h, None, None, 0)
        .unwrap();
    db.set_disabled("gone", true).unwrap();
    db.create_group("staff", 0).unwrap();
    db.create_group("ldap-readers", 0).unwrap();
    db.add_member("staff", "alice").unwrap();
    db.add_member("staff", "bob").unwrap();
    db.add_member("ldap-readers", "svc").unwrap();
    let p = Arc::new(Provider::new(db, "https://id.example.test").unwrap());
    (p, Arc::new(Directory::new(BASE, "ldap-readers").unwrap()))
}

fn bind_req(id: i64, name: &str, pw: &str) -> Vec<u8> {
    let op = tlv(
        0x60,
        &concat(&[
            enc_int(0x02, 3),
            octets(0x04, name.as_bytes()),
            octets(0x80, pw.as_bytes()),
        ]),
    );
    tlv(0x30, &concat(&[enc_int(0x02, id), op]))
}

fn substr(attr: &str, init: Option<&str>, any: &[&str], fin: Option<&str>) -> Vec<u8> {
    let mut parts = vec![];
    if let Some(i) = init {
        parts.push(octets(0x80, i.as_bytes()));
    }
    for a in any {
        parts.push(octets(0x81, a.as_bytes()));
    }
    if let Some(f) = fin {
        parts.push(octets(0x82, f.as_bytes()));
    }
    tlv(
        0xA4,
        &concat(&[octets(0x04, attr.as_bytes()), tlv(0x30, &concat(&parts))]),
    )
}

fn eq(attr: &str, v: &str) -> Vec<u8> {
    tlv(
        0xA3,
        &concat(&[octets(0x04, attr.as_bytes()), octets(0x04, v.as_bytes())]),
    )
}

fn present(attr: &str) -> Vec<u8> {
    octets(0x87, attr.as_bytes())
}

fn search_req(
    id: i64,
    base: &str,
    scope: i64,
    size: i64,
    types_only: bool,
    filter: Vec<u8>,
    attrs: &[&str],
) -> Vec<u8> {
    let a: Vec<Vec<u8>> = attrs.iter().map(|x| octets(0x04, x.as_bytes())).collect();
    let op = tlv(
        0x63,
        &concat(&[
            octets(0x04, base.as_bytes()),
            enc_int(0x0A, scope),
            enc_int(0x0A, 0),
            enc_int(0x02, size),
            enc_int(0x02, 0),
            octets(0x01, &[if types_only { 0xff } else { 0 }]),
            filter,
            tlv(0x30, &concat(&a)),
        ]),
    );
    tlv(0x30, &concat(&[enc_int(0x02, id), op]))
}

#[derive(Debug)]
enum Msg {
    Result {
        op: u8,
        code: i64,
    },
    Entry {
        dn: String,
        attrs: Vec<(String, Vec<String>)>,
    },
    Other,
}

fn decode(out: &Outcome) -> Vec<Msg> {
    let (Outcome::Reply(r) | Outcome::Close(r)) = out;
    r.iter()
        .map(|m| {
            let (env, _) = parse(m).unwrap();
            let k = children(env.content).unwrap();
            let op = k[1];
            match op.id {
                0x64 => {
                    let f = children(op.content).unwrap();
                    let attrs = children(f[1].content)
                        .unwrap()
                        .iter()
                        .map(|a| {
                            let p = children(a.content).unwrap();
                            let vals = children(p[1].content)
                                .unwrap()
                                .iter()
                                .map(|v| String::from_utf8(v.content.to_vec()).unwrap())
                                .collect();
                            (String::from_utf8(p[0].content.to_vec()).unwrap(), vals)
                        })
                        .collect();
                    Msg::Entry {
                        dn: String::from_utf8(f[0].content.to_vec()).unwrap(),
                        attrs,
                    }
                }
                0x61 | 0x65 | 0x67 | 0x69 | 0x6B | 0x6D | 0x6F | 0x78 => {
                    let f = children(op.content).unwrap();
                    Msg::Result {
                        op: op.id,
                        code: int_value(f[0].content).unwrap(),
                    }
                }
                _ => Msg::Other,
            }
        })
        .collect()
}

fn code(out: &Outcome) -> i64 {
    match decode(out).last().unwrap() {
        Msg::Result { code, .. } => *code,
        m => panic!("{m:?}"),
    }
}

fn entries(out: &Outcome) -> Vec<(String, Vec<(String, Vec<String>)>)> {
    decode(out)
        .into_iter()
        .filter_map(|m| {
            if let Msg::Entry { dn, attrs } = m {
                Some((dn, attrs))
            } else {
                None
            }
        })
        .collect()
}

fn dns(out: &Outcome) -> Vec<String> {
    let mut v: Vec<String> = entries(out).into_iter().map(|e| e.0).collect();
    v.sort();
    v
}

fn session() -> Session {
    let (p, d) = setup();
    Session::new(p, d)
}

fn bound(user: &str, pw: &str) -> Session {
    let mut s = session();
    assert_eq!(
        code(&s.handle(&bind_req(1, &format!("uid={user},ou=users,{BASE}"), pw))),
        0
    );
    s
}

fn all() -> Vec<u8> {
    present("objectClass")
}

#[test]
fn bind_results() {
    let mut s = session();
    assert_eq!(
        code(&s.handle(&bind_req(
            1,
            &format!("uid=alice,ou=users,{BASE}"),
            "pw-alice-1234"
        ))),
        0
    );
    assert_eq!(
        code(&s.handle(&bind_req(
            2,
            &format!("UID=Alice, ou=Users, {BASE}"),
            "pw-alice-1234"
        ))),
        0,
        "DNs are case-insensitive"
    );
    assert_eq!(
        code(&s.handle(&bind_req(3, &format!("uid=alice,ou=users,{BASE}"), "wrong"))),
        49
    );
    assert_eq!(
        code(&s.handle(&bind_req(4, &format!("uid=nobody,ou=users,{BASE}"), "x"))),
        49
    );
    assert_eq!(
        code(&s.handle(&bind_req(
            5,
            &format!("uid=gone,ou=users,{BASE}"),
            "pw-alice-1234"
        ))),
        49,
        "disabled"
    );
    assert_eq!(code(&s.handle(&bind_req(6, "cn=other,dc=else", "x"))), 49);
    assert_eq!(code(&s.handle(&bind_req(7, "not a dn", "x"))), 34);
    assert_eq!(code(&s.handle(&bind_req(8, "", ""))), 0, "anonymous");
    assert_eq!(
        code(&s.handle(&bind_req(9, &format!("uid=alice,ou=users,{BASE}"), ""))),
        53,
        "unauthenticated bind refused"
    );
    // wrong-version bind
    let op = tlv(
        0x60,
        &concat(&[enc_int(0x02, 2), octets(0x04, b""), octets(0x80, b"")]),
    );
    assert_eq!(
        code(&s.handle(&tlv(0x30, &concat(&[enc_int(0x02, 10), op])))),
        2
    );
    // SASL
    let op = tlv(
        0x60,
        &concat(&[
            enc_int(0x02, 3),
            octets(0x04, b""),
            tlv(0xA3, &octets(0x04, b"PLAIN")),
        ]),
    );
    assert_eq!(
        code(&s.handle(&tlv(0x30, &concat(&[enc_int(0x02, 11), op])))),
        7
    );
}

#[test]
fn failed_bind_drops_previous_identity() {
    let mut s = bound("svc", "pw-svc-1234");
    assert!(code(&s.handle(&search_req(2, BASE, 2, 0, false, all(), &[]))) == 0);
    assert_eq!(
        code(&s.handle(&bind_req(3, &format!("uid=svc,ou=users,{BASE}"), "wrong"))),
        49
    );
    assert_eq!(
        code(&s.handle(&search_req(4, BASE, 2, 0, false, all(), &[]))),
        50,
        "now anonymous"
    );
}

#[test]
fn bind_lockout_is_shared_with_web_login() {
    let (p, d) = setup();
    let mut s = Session::new(p.clone(), d);
    for i in 0..12 {
        assert_eq!(
            code(&s.handle(&bind_req(i, &format!("uid=bob,ou=users,{BASE}"), "wrong"))),
            49
        );
    }
    // the right password is refused while locked, and the web login agrees
    assert_eq!(
        code(&s.handle(&bind_req(
            20,
            &format!("uid=bob,ou=users,{BASE}"),
            "pw-bob-1234"
        ))),
        49
    );
    assert!(p.authenticate("bob", "pw-bob-1234").is_err());
}

#[test]
fn anonymous_sees_only_root_dse() {
    let mut s = session();
    let r = s.handle(&search_req(1, "", 0, 0, false, all(), &[]));
    assert_eq!(code(&r), 0);
    let e = entries(&r);
    assert_eq!(e.len(), 1);
    let attrs: std::collections::HashMap<_, _> = e[0].1.iter().cloned().collect();
    assert_eq!(attrs["namingContexts"], vec![BASE]);
    assert_eq!(attrs["supportedLDAPVersion"], vec!["3"]);
    assert_eq!(
        code(&s.handle(&search_req(2, BASE, 2, 0, false, all(), &[]))),
        50
    );
    assert_eq!(
        code(&s.handle(&search_req(3, "", 2, 0, false, all(), &[]))),
        32,
        "root DSE is base scope only"
    );
}

#[test]
fn ordinary_user_sees_only_themselves() {
    let mut s = bound("alice", "pw-alice-1234");
    let r = s.handle(&search_req(2, BASE, 2, 0, false, all(), &[]));
    assert_eq!(code(&r), 0);
    assert_eq!(dns(&r), vec![format!("uid=alice,ou=users,{BASE}")]);
    // looking for others finds nothing
    let r = s.handle(&search_req(3, BASE, 2, 0, false, eq("uid", "bob"), &[]));
    assert!(entries(&r).is_empty());
    // groups are not visible, bases outside the allowed set do not exist
    let r = s.handle(&search_req(
        4,
        &format!("ou=groups,{BASE}"),
        2,
        0,
        false,
        all(),
        &[],
    ));
    assert_eq!(code(&r), 32);
    let r = s.handle(&search_req(
        5,
        &format!("uid=bob,ou=users,{BASE}"),
        0,
        0,
        false,
        all(),
        &[],
    ));
    assert_eq!(code(&r), 32);
    // own entry has memberOf, no password material
    let r = s.handle(&search_req(
        6,
        &format!("uid=alice,ou=users,{BASE}"),
        0,
        0,
        false,
        all(),
        &["*"],
    ));
    let e = entries(&r);
    let a: std::collections::HashMap<_, _> = e[0].1.iter().cloned().collect();
    assert_eq!(a["memberOf"], vec![format!("cn=staff,ou=groups,{BASE}")]);
    assert_eq!(a["mail"], vec!["alice@example.test"]);
    assert_eq!(a["sn"], vec!["Smith"]);
    assert!(!a.keys().any(|k| k.to_lowercase().contains("password")));
    assert!(
        !a.contains_key("entryUUID"),
        "operational attributes only on request"
    );
}

#[test]
fn reader_sees_everything_without_disabled_users() {
    let mut s = bound("svc", "pw-svc-1234");
    let r = s.handle(&search_req(2, BASE, 2, 0, false, all(), &[]));
    assert_eq!(code(&r), 0);
    let d = dns(&r);
    assert!(d.contains(&format!("uid=alice,ou=users,{BASE}")));
    assert!(d.contains(&format!("cn=staff,ou=groups,{BASE}")));
    assert!(d.contains(&BASE.to_string()));
    assert!(
        !d.iter().any(|x| x.contains("gone")),
        "disabled users are hidden"
    );
    // scopes
    let r = s.handle(&search_req(
        3,
        &format!("ou=users,{BASE}"),
        1,
        0,
        false,
        all(),
        &["uid"],
    ));
    assert_eq!(dns(&r).len(), 3);
    let r = s.handle(&search_req(4, BASE, 1, 0, false, all(), &["ou"]));
    assert_eq!(
        dns(&r),
        vec![format!("ou=groups,{BASE}"), format!("ou=users,{BASE}")]
    );
    let r = s.handle(&search_req(
        5,
        &format!("ou=users,{BASE}"),
        0,
        0,
        false,
        all(),
        &["ou"],
    ));
    assert_eq!(entries(&r).len(), 1);
}

#[test]
fn filters() {
    let mut s = bound("svc", "pw-svc-1234");
    let uid_of = |s: &mut Session, f: Vec<u8>| -> Vec<String> {
        let r = s.handle(&search_req(
            9,
            &format!("ou=users,{BASE}"),
            2,
            0,
            false,
            f,
            &["uid"],
        ));
        assert_eq!(code(&r), 0);
        let mut v: Vec<String> = entries(&r)
            .into_iter()
            .filter(|e| !e.1.is_empty())
            .map(|e| e.1[0].1[0].clone())
            .collect();
        v.sort();
        v
    };
    assert_eq!(uid_of(&mut s, eq("uid", "ALICE")), vec!["alice"]);
    assert_eq!(
        uid_of(&mut s, substr("uid", Some("a"), &[], None)),
        vec!["alice"]
    );
    assert_eq!(
        uid_of(&mut s, substr("mail", None, &["@example"], Some(".test"))),
        vec!["alice"]
    );
    assert_eq!(
        uid_of(&mut s, substr("uid", None, &["o"], None)),
        vec!["bob"]
    );
    assert_eq!(uid_of(&mut s, present("mail")), vec!["alice"]);
    assert_eq!(
        uid_of(&mut s, tlv(0xA2, &present("mail"))),
        vec!["bob", "svc"]
    );
    assert_eq!(
        uid_of(
            &mut s,
            tlv(
                0xA0,
                &concat(&[
                    eq("objectClass", "inetOrgPerson"),
                    tlv(0xA2, &eq("uid", "svc"))
                ])
            )
        ),
        vec!["alice", "bob"]
    );
    assert_eq!(
        uid_of(
            &mut s,
            tlv(0xA1, &concat(&[eq("uid", "alice"), eq("uid", "svc")]))
        ),
        vec!["alice", "svc"]
    );
    assert_eq!(
        uid_of(
            &mut s,
            eq("memberOf", &format!("cn=staff,ou=groups,{BASE}"))
        ),
        vec!["alice", "bob"]
    );
    assert_eq!(
        uid_of(
            &mut s,
            tlv(0xA5, &concat(&[octets(0x04, b"uid"), octets(0x04, b"b")]))
        ),
        vec!["bob", "svc"]
    );
    // extensible match is not supported and matches nothing, without error
    assert!(uid_of(&mut s, tlv(0xA9, &octets(0x82, b"uid"))).is_empty());
    // a group's members
    let r = s.handle(&search_req(
        10,
        &format!("ou=groups,{BASE}"),
        2,
        0,
        false,
        eq("cn", "staff"),
        &["member"],
    ));
    let e = entries(&r);
    assert_eq!(e[0].1[0].1.len(), 2);
}

#[test]
fn attribute_selection_and_types_only() {
    let mut s = bound("svc", "pw-svc-1234");
    let dn = format!("uid=alice,ou=users,{BASE}");
    let get = |s: &mut Session, attrs: &[&str], types_only: bool| -> Vec<(String, Vec<String>)> {
        entries(&s.handle(&search_req(2, &dn, 0, 0, types_only, all(), attrs)))
            .remove(0)
            .1
    };
    let names =
        |v: &Vec<(String, Vec<String>)>| -> Vec<String> { v.iter().map(|a| a.0.clone()).collect() };
    assert_eq!(names(&get(&mut s, &["mail"], false)), vec!["mail"]);
    assert_eq!(names(&get(&mut s, &["MAIL", "uid"], false)).len(), 2);
    assert!(names(&get(&mut s, &["+"], false)).contains(&"entryUUID".to_string()));
    assert!(!names(&get(&mut s, &[], false)).contains(&"entryUUID".to_string()));
    let t = get(&mut s, &["mail"], true);
    assert!(t[0].1.is_empty(), "types only: no values");
    let uuid = &get(&mut s, &["entryUUID"], false)[0].1[0];
    assert_eq!(uuid.len(), 36);
    assert_eq!(uuid, &get(&mut s, &["entryUUID"], false)[0].1[0], "stable");
}

#[test]
fn size_limit() {
    let mut s = bound("svc", "pw-svc-1234");
    let r = s.handle(&search_req(
        2,
        &format!("ou=users,{BASE}"),
        2,
        2,
        false,
        all(),
        &["uid"],
    ));
    assert_eq!(entries(&r).len(), 2);
    assert_eq!(code(&r), 4);
    // the subtree includes the ou=users entry itself: 4 entries in total
    let r = s.handle(&search_req(
        3,
        &format!("ou=users,{BASE}"),
        2,
        4,
        false,
        all(),
        &["uid"],
    ));
    assert_eq!(code(&r), 0);
    assert_eq!(entries(&r).len(), 4);
}

#[test]
fn writes_are_refused_and_answered_in_kind() {
    let mut s = bound("svc", "pw-svc-1234");
    for (req_id, resp_id) in [
        (0x66u8, 0x67u8),
        (0x68, 0x69),
        (0x4A, 0x6B),
        (0x6C, 0x6D),
        (0x6E, 0x6F),
    ] {
        let op = if req_id & 0x20 == 0 {
            tlv(req_id, b"uid=x")
        } else {
            tlv(req_id, &octets(0x04, b"uid=x"))
        };
        let r = s.handle(&tlv(0x30, &concat(&[enc_int(0x02, 5), op])));
        match &decode(&r)[0] {
            Msg::Result { op, code, .. } => {
                assert_eq!(*op, resp_id);
                assert_eq!(*code, 53);
            }
            m => panic!("{m:?}"),
        }
    }
}

#[test]
fn extended_and_controls() {
    let mut s = bound("alice", "pw-alice-1234");
    // who am I
    let op = tlv(0x77, &octets(0x80, b"1.3.6.1.4.1.4203.1.11.3"));
    let r = s.handle(&tlv(0x30, &concat(&[enc_int(0x02, 5), op])));
    let (Outcome::Reply(m) | Outcome::Close(m)) = &r;
    let text = String::from_utf8_lossy(&m[0]).to_string();
    assert!(text.contains(&format!("dn:uid=alice,ou=users,{BASE}")));
    // StartTLS is not available
    let op = tlv(0x77, &octets(0x80, b"1.3.6.1.4.1.1466.20037"));
    assert_eq!(
        code(&s.handle(&tlv(0x30, &concat(&[enc_int(0x02, 6), op])))),
        53
    );
    // critical control on search
    let ctl = tlv(
        0xA0,
        &tlv(
            0x30,
            &concat(&[octets(0x04, b"1.2.3.4"), octets(0x01, &[0xff])]),
        ),
    );
    let req = search_req(7, BASE, 2, 0, false, all(), &[]);
    let (env, _) = parse(&req).unwrap();
    let inner = env.content.to_vec();
    let with_ctl = tlv(0x30, &concat(&[inner, ctl]));
    assert_eq!(code(&s.handle(&with_ctl)), 12);
}

#[test]
fn unbind_closes_and_abandon_is_silent() {
    let mut s = session();
    let r = s.handle(&tlv(0x30, &concat(&[enc_int(0x02, 3), tlv(0x42, b"")])));
    assert!(matches!(r, Outcome::Close(ref v) if v.is_empty()));
    let r = s.handle(&tlv(0x30, &concat(&[enc_int(0x02, 4), enc_int(0x50, 3)])));
    assert!(matches!(r, Outcome::Reply(ref v) if v.is_empty()));
}

#[test]
fn malformed_input_gets_notice_of_disconnection() {
    for bad in [
        vec![0x30, 0x03, 0x04, 0x01, 0x00], // first field is not INTEGER
        tlv(0x30, &concat(&[enc_int(0x02, -5), tlv(0x42, b"")])), // negative message id
        tlv(0x30, &concat(&[enc_int(0x02, 1), tlv(0x7F - 0x1f, b"")])), // unknown operation
        tlv(0x30, &enc_int(0x02, 1)),       // no operation
    ] {
        let mut s = session();
        match s.handle(&bad) {
            Outcome::Close(v) => assert_eq!(v.len(), 1),
            Outcome::Reply(_) => panic!("expected close for {bad:?}"),
        }
    }
}

#[test]
fn filter_depth_is_bounded() {
    let mut f = present("uid");
    for _ in 0..40 {
        f = tlv(0xA2, &f);
    }
    let mut s = bound("svc", "pw-svc-1234");
    assert!(matches!(
        s.handle(&search_req(2, BASE, 2, 0, false, f, &[])),
        Outcome::Close(_)
    ));
}

#[test]
fn dn_parsing() {
    assert_eq!(
        parse_dn("uid=a,ou=b").unwrap(),
        vec![("uid".into(), "a".into()), ("ou".into(), "b".into())]
    );
    assert_eq!(
        parse_dn("UID = A , OU=B").unwrap()[0],
        ("uid".into(), "a".into())
    );
    assert_eq!(parse_dn("cn=a\\,b,dc=x").unwrap()[0].1, "a,b");
    assert_eq!(parse_dn("cn=\\41,dc=x").unwrap()[0].1, "a");
    assert!(parse_dn("cn=a+sn=b,dc=x").is_none(), "multi-valued RDN");
    assert!(parse_dn("cn=\"quoted\",dc=x").is_none());
    assert!(parse_dn("noequals").is_none());
    assert!(parse_dn("=x").is_none());
    assert!(parse_dn("cn=").is_none());
    assert!(parse_dn("cn=a\\").is_none());
    assert_eq!(parse_dn("").unwrap().len(), 0);
    assert_eq!(escape_rdn("a,b"), "a\\,b");
    assert_eq!(
        parse_dn(&format!("cn={},dc=x", escape_rdn("we=ird, +name"))).unwrap()[0].1,
        "we=ird, +name"
    );
}

#[test]
fn injection_in_names_cannot_forge_dns() {
    let (p, d) = setup();
    // a user name is validated, so a DN with commas cannot be created
    assert!(
        p.db.create_user("x", "evil,ou=users", "h", None, None, 0)
            .is_err()
    );
    assert!(p.db.create_user("x", "Upper", "h", None, None, 0).is_err());
    // a group name with special characters is escaped in its DN
    p.db.create_group("a,b=c", 0).unwrap();
    p.db.add_member("a,b=c", "svc").unwrap();
    let mut s = Session::new(p, d);
    assert_eq!(
        code(&s.handle(&bind_req(
            1,
            &format!("uid=svc,ou=users,{BASE}"),
            "pw-svc-1234"
        ))),
        0
    );
    let r = s.handle(&search_req(
        2,
        &format!("ou=groups,{BASE}"),
        1,
        0,
        false,
        eq("cn", "a,b=c"),
        &["cn"],
    ));
    assert_eq!(dns(&r), vec![format!("cn=a\\,b\\=c,ou=groups,{BASE}")]);
}

/// Random bytes and mutated valid requests must never panic.
#[test]
fn fuzz_session() {
    let (p, d) = setup();
    let seeds = [
        bind_req(1, &format!("uid=svc,ou=users,{BASE}"), "pw-svc-1234"),
        search_req(
            2,
            BASE,
            2,
            10,
            false,
            tlv(
                0xA0,
                &concat(&[eq("uid", "a"), substr("mail", Some("a"), &["b"], Some("c"))]),
            ),
            &["uid", "*"],
        ),
    ];
    let mut x: u64 = 0x1234_5678_9abc_def1;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let mut s = Session::new(p, d);
    // bind once so searches run the full code path
    let _ = s.handle(&seeds[0]);
    for i in 0..20_000 {
        let mut m = seeds[(next() % 2) as usize].clone();
        match next() % 4 {
            0 => {
                let n = (next() % 6) as usize;
                for _ in 0..n {
                    let i = (next() as usize) % m.len();
                    m[i] = next() as u8;
                }
            }
            1 => {
                let cut = (next() as usize) % m.len();
                m.truncate(cut);
            }
            2 => {
                let i = (next() as usize) % m.len();
                m.insert(i, next() as u8);
            }
            _ => {
                m = (0..(next() % 64)).map(|_| next() as u8).collect();
            }
        }
        if i % 200 == 0 {
            let _ = s.handle(&seeds[0]);
        } // stay bound in spite of mutations
        let _ = s.handle(&m);
    }
}
