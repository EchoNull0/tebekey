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
