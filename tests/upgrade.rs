use rusqlite::Connection;
use wicket::store::Db;

fn old_file(name: &str, sql: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("wicket-upgrade-{}-{}", name, wicket::util::random_token()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("wicket.db");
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
    assert_eq!(db.access_token("at-hash", 5000).unwrap().unwrap().user_id, "u1");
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
    let path = old_file("bad", &format!("{}\nCREATE TABLE groups (x INTEGER);", include_str!("fixtures/v1.sql")));
    assert!(Db::open(&path).is_err());
    let c = Connection::open(&path).unwrap();
    let v: i64 = c.query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0)).unwrap();
    assert_eq!(v, 1);
    let cols: i64 = c.query_row("SELECT COUNT(*) FROM pragma_table_info('users') WHERE name = 'disabled'", [], |r| r.get(0)).unwrap();
    assert_eq!(cols, 0);
}

#[test]
fn schema_v2_data_opens_and_gets_saml_tables() {
    let path = old_file("v2", include_str!("fixtures/v2.sql"));
    let db = Db::open(&path).unwrap();
    assert_eq!(db.groups_of("u1").unwrap(), vec!["staff"]);
    assert!(db.session("sess-hash", 5000).unwrap().is_some());
    let sp = wicket::store::ServiceProvider { entity_id: "https://sp.test/m".into(), name: "SP".into(), acs_urls: vec!["https://sp.test/acs".into()], name_id: "persistent".into(), sign: "assertion".into() };
    db.create_sp(&sp, 0).unwrap();
    assert_eq!(db.sp("https://sp.test/m").unwrap().unwrap().acs_urls, vec!["https://sp.test/acs"]);
    // the refresh token written by the old version is still honoured
    match db.use_refresh("rt-hash", 5000, &|_| true).unwrap() {
        wicket::store::RefreshLookup::Ok(t) => assert_eq!(t.user_id, "u1"),
        _ => panic!("old refresh token must still work"),
    }
}

#[test]
fn schema_v1_data_reaches_the_latest_version() {
    let path = old_file("v1-latest", include_str!("fixtures/v1.sql"));
    drop(Db::open(&path).unwrap());
    let c = Connection::open(&path).unwrap();
    let v: i64 = c.query_row("SELECT MAX(version) FROM schema_version", [], |r| r.get(0)).unwrap();
    assert_eq!(v, 4);
}

#[test]
fn backup_and_restore_roundtrip() {
    let path = old_file("bk", include_str!("fixtures/v2.sql"));
    let db = Db::open(&path).unwrap();
    db.create_group("added-after", 5).unwrap();
    let out = path.parent().unwrap().join("backup.db");
    db.backup_to(&out).unwrap();
    assert!(db.backup_to(&out).is_err(), "must not overwrite an existing backup");
    // the live database keeps working and the copy is complete and independent
    db.create_group("later", 6).unwrap();
    assert_eq!(Db::verify_file(&out).unwrap(), 4);
    let copy = Db::open(&out).unwrap();
    let names: Vec<String> = copy.list_groups().unwrap().into_iter().map(|g| g.0).collect();
    assert_eq!(names, vec!["added-after", "staff"]);
    // garbage and newer files are refused
    let junk = path.parent().unwrap().join("junk.db");
    std::fs::write(&junk, b"this is not a database at all").unwrap();
    assert!(Db::verify_file(&junk).is_err());
    let newer = old_file("newer", &format!("{}\nINSERT INTO schema_version VALUES (99);", include_str!("fixtures/v1.sql")));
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
