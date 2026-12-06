use rusqlite::Connection;
use tebekey::store::Db;

fn old_file(name: &str, sql: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tebekey-upgrade-{}-{}",
        name,
        tebekey::util::random_token()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("tebekey.db");
    Connection::open(&path).unwrap().execute_batch(sql).unwrap();
    path
}

#[test]
fn schema_v1_data_opens_and_keeps_working() {
    let path = old_file("v1", include_str!("fixtures/v1.sql"));
    let db = Db::open(&path).unwrap();
    let u = db.user_by_name("alice").unwrap().unwrap();
    assert_eq!(u.id, "u1");
    assert!(!u.disabled);
    assert_eq!(u.email.as_deref(), Some("a@example.test"));
    let c = db.client("web").unwrap().unwrap();
    assert_eq!(c.redirect_uris, vec!["https://app.example.test/cb"]);
    assert!(c.post_logout_uris.is_empty());
    assert!(db.session("sess-hash", 5000).unwrap().is_some());
    assert_eq!(
        db.access_token("at-hash", 5000).unwrap().unwrap().user_id,
        "u1"
    );
    // new features work on the upgraded file
    db.create_group("dev", 0).unwrap();
    db.add_member("dev", "alice").unwrap();
    assert_eq!(db.groups_of("u1").unwrap(), vec!["dev"]);
    drop(db);
    // reopening an already upgraded file is a no-op
    let db = Db::open(&path).unwrap();
    assert_eq!(db.groups_of("u1").unwrap(), vec!["dev"]);
}

#[test]
fn failed_migration_leaves_file_unchanged() {
    // A v1 file with a conflicting table: migration 2 must fail as a whole.
    let path = old_file(
        "bad",
        &format!(
            "{}\nCREATE TABLE groups (x INTEGER);",
            include_str!("fixtures/v1.sql")
        ),
    );
    assert!(Db::open(&path).is_err());
    let c = Connection::open(&path).unwrap();
    let v: i64 = c
        .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, 1);
    let cols: i64 = c
        .query_row(
            "SELECT COUNT(*) FROM pragma_table_info('users') WHERE name = 'disabled'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(cols, 0);
}

#[test]
fn schema_v2_data_opens_and_gets_saml_tables() {
    let path = old_file("v2", include_str!("fixtures/v2.sql"));
    let db = Db::open(&path).unwrap();
    assert_eq!(db.groups_of("u1").unwrap(), vec!["staff"]);
    assert!(db.session("sess-hash", 5000).unwrap().is_some());
    let sp = tebekey::store::ServiceProvider {
        entity_id: "https://sp.test/m".into(),
        name: "SP".into(),
        acs_urls: vec!["https://sp.test/acs".into()],
        name_id: "persistent".into(),
        sign: "assertion".into(),
    };
    db.create_sp(&sp, 0).unwrap();
    assert_eq!(
        db.sp("https://sp.test/m").unwrap().unwrap().acs_urls,
        vec!["https://sp.test/acs"]
    );
    // the refresh token written by the old version is still honoured
    match db.use_refresh("rt-hash", 5000, &|_| true).unwrap() {
        tebekey::store::RefreshLookup::Ok(t) => assert_eq!(t.user_id, "u1"),
        _ => panic!("old refresh token must still work"),
    }
}

#[test]
fn schema_v1_data_reaches_the_latest_version() {
    let path = old_file("v1-latest", include_str!("fixtures/v1.sql"));
    drop(Db::open(&path).unwrap());
    let c = Connection::open(&path).unwrap();
    let v: i64 = c
        .query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(v, tebekey::store::SCHEMA_VERSION);
}

#[test]
fn backup_and_restore_roundtrip() {
    let path = old_file("bk", include_str!("fixtures/v2.sql"));
    let db = Db::open(&path).unwrap();
    db.create_group("added-after", 5).unwrap();
    let out = path.parent().unwrap().join("backup.db");
    db.backup_to(&out).unwrap();
    assert!(
        db.backup_to(&out).is_err(),
        "must not overwrite an existing backup"
    );
    // the live database keeps working and the copy is complete and independent
    db.create_group("later", 6).unwrap();
    assert_eq!(
        Db::verify_file(&out).unwrap(),
        tebekey::store::SCHEMA_VERSION
    );
    let copy = Db::open(&out).unwrap();
    let names: Vec<String> = copy
        .list_groups()
        .unwrap()
        .into_iter()
        .map(|g| g.0)
        .collect();
    assert_eq!(names, vec!["added-after", "staff"]);
    // garbage and newer files are refused
    let junk = path.parent().unwrap().join("junk.db");
    std::fs::write(&junk, b"this is not a database at all").unwrap();
    assert!(Db::verify_file(&junk).is_err());
    let newer = old_file(
        "newer",
        &format!(
            "{}\nINSERT INTO schema_version VALUES (99);",
            include_str!("fixtures/v1.sql")
        ),
    );
    assert!(Db::verify_file(&newer).is_err());
}

#[test]
fn schema_v3_data_opens_and_gets_totp_tables() {
    let path = old_file("v3", include_str!("fixtures/v3.sql"));
    let db = Db::open(&path).unwrap();
    let sp = db.sp("https://sp.old/m").unwrap().unwrap();
    assert_eq!((sp.name_id.as_str(), sp.sign.as_str()), ("email", "both"));
    assert_eq!(db.groups_of("u1").unwrap(), vec!["staff"]);
    // new in v4: a second factor for a user that existed before
    assert!(db.set_totp("alice", &[1u8; 20], 5).unwrap());
    assert!(db.totp_secret("u1").unwrap().is_some());
    assert!(db.use_totp_step("u1", 10).unwrap());
    assert!(!db.use_totp_step("u1", 10).unwrap());
}

#[test]
fn schema_v4_data_opens_and_gets_passkey_tables() {
    let path = old_file("v4", include_str!("fixtures/v4.sql"));
    let db = Db::open(&path).unwrap();
    // the second factor enrolled by the old version still works, replay counter included
    assert_eq!(db.totp_secret("u1").unwrap().unwrap(), vec![7u8; 20]);
    assert!(
        !db.use_totp_step("u1", 41).unwrap(),
        "the stored last step still blocks replays"
    );
    assert!(db.use_totp_step("u1", 42).unwrap());
    // new in v5
    db.add_passkey("cred1", "u1", &[4u8; 65], 0, "laptop", 5)
        .unwrap();
    assert_eq!(db.passkeys_of("u1").unwrap().len(), 1);
    db.create_challenge("ch", Some("u1"), "register", 100)
        .unwrap();
    assert_eq!(
        db.take_challenge("ch", "register", 50).unwrap(),
        Some(Some("u1".to_string()))
    );
    assert_eq!(db.take_challenge("ch", "register", 50).unwrap(), None);
}

#[test]
fn schema_v5_saml_key_moves_to_the_key_table() {
    let path = old_file("v5", include_str!("fixtures/v5.sql"));
    let db = Db::open(&path).unwrap();
    let keys = db.saml_keys().unwrap();
    assert_eq!(keys.len(), 1);
    let k = &keys[0];
    assert_eq!(
        (
            k.id,
            k.der.as_slice(),
            k.cert.as_slice(),
            k.created,
            k.active_from
        ),
        (
            1,
            &[1u8, 2, 3, 4, 5][..],
            &[0x0au8, 0x0b, 0x0c][..],
            1234,
            1234
        )
    );
    // the old table is gone and a second key can be added
    let c = Connection::open(&path).unwrap();
    let old: i64 = c
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE name = 'saml_signing'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(old, 0);
    assert_eq!(db.add_saml_key(&[9], &[8], 2000, 3000).unwrap(), 2);
    assert_eq!(db.saml_keys().unwrap().len(), 2);
    // passkeys from v5 are untouched
    db.add_passkey("c", "u1", &[4u8; 65], 0, "laptop", 5)
        .unwrap();
}

#[test]
fn schema_v6_data_opens_and_gets_the_audit_log() {
    let path = old_file("v6", include_str!("fixtures/v6.sql"));
    let db = Db::open(&path).unwrap();
    // both SAML keys survive, with their start times
    let keys = db.saml_keys().unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!((keys[1].id, keys[1].active_from), (2, 9000));
    // new in v7: the audit log
    db.audit_add(10, "test.event", "alice", "detail").unwrap();
    let (rows, total) = db.audit_page("", 10, 0).unwrap();
    assert_eq!((total, rows.len()), (1, 1));
    assert_eq!(rows[0].event, "test.event");
    // and the admin queries work on the upgraded file
    assert_eq!(db.counts(0).unwrap().users, 1);
    assert_eq!(db.users_page("ali", 10, 0).unwrap().1, 1);
}

#[test]
fn schema_v7_data_opens_and_gets_pending_totp() {
    let path = old_file("v7", include_str!("fixtures/v7.sql"));
    let db = Db::open(&path).unwrap();
    // the audit rows written by the old version are still there
    let (rows, total) = db.audit_page("login", 10, 0).unwrap();
    assert_eq!((total, rows[0].who.as_str()), (1, "alice"));
    // new in v8: a pending authenticator-app secret, which expires
    db.set_totp_pending("u1", &[3u8; 20], 100).unwrap();
    assert_eq!(db.totp_pending("u1", 50).unwrap().unwrap(), vec![3u8; 20]);
    assert!(db.totp_pending("u1", 100).unwrap().is_none());
}

#[test]
fn schema_v8_sessions_gain_an_address() {
    let path = old_file("v8", include_str!("fixtures/v8.sql"));
    let db = Db::open(&path).unwrap();
    // the pending secret written by the old version is still there
    assert_eq!(db.totp_pending("u1", 5).unwrap().unwrap(), vec![9u8; 20]);
    // the session the old version stored shows up without an address
    let sessions = db.sessions_of("u1", 5000).unwrap();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].ip, None);
    // new sessions record theirs
    db.insert_session_from("s2", "u1", 10, 99999, Some("203.0.113.1"))
        .unwrap();
    let all = db.sessions_of("u1", 5000).unwrap();
    assert!(all.iter().any(|s| s.ip.as_deref() == Some("203.0.113.1")));
    assert!(db.delete_session_of("u1", "s2").unwrap());
    assert!(!db.delete_session_of("someone-else", "sess-hash").unwrap());
}
