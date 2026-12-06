use rusqlite::Connection;
use tebekey::auth::hash_password;
use tebekey::oidc::Provider;
use tebekey::store::Db;
use tebekey::vault::{MARKER, Vault};

fn tmp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tebekey-vault-{name}-{}",
        tebekey::util::random_token()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("tebekey.db")
}

fn raw(path: &std::path::Path, sql: &str) -> Vec<u8> {
    Connection::open(path)
        .unwrap()
        .query_row(sql, [], |r| r.get(0))
        .unwrap()
}

fn vault(n: u8) -> Vault {
    Vault::from_key(&[n; 32])
}

#[test]
fn secrets_are_encrypted_on_disk_and_everything_still_works() {
    let path = tmp("enc");
    let db = Db::open(&path).unwrap().with_vault(vault(1));
    db.create_user(
        "u1",
        "alice",
        &hash_password("pw-pw-pw-pw").unwrap(),
        None,
        None,
        0,
    )
    .unwrap();
    assert!(db.set_totp("alice", &[9u8; 20], 0).unwrap());
    let p = Provider::new(db, "https://id.example.test").unwrap();
    p.ensure_saml_identity().unwrap();
    drop(p);
    for sql in [
        "SELECT der FROM signing_keys",
        "SELECT der FROM saml_signing",
        "SELECT secret FROM user_totp",
    ] {
        let v = raw(&path, sql);
        assert!(v.starts_with(MARKER), "{sql} is sealed");
        assert_ne!(v.first(), Some(&0x30), "no DER in the clear");
    }
    assert!(
        !raw(&path, "SELECT secret FROM user_totp")
            .windows(20)
            .any(|w| w == [9u8; 20])
    );
    // a restart with the same key reads everything back
    let db = Db::open(&path).unwrap().with_vault(vault(1));
    assert_eq!(db.totp_secret("u1").unwrap().unwrap(), vec![9u8; 20]);
    let p = Provider::new(db, "https://id.example.test").unwrap();
    p.ensure_saml_identity().unwrap();
    // without the key, or with the wrong one, it refuses instead of misbehaving
    let err = Provider::new(Db::open(&path).unwrap(), "https://id.example.test")
        .err()
        .unwrap();
    assert!(err.contains("master key"), "{err}");
    let err = Provider::new(
        Db::open(&path).unwrap().with_vault(vault(2)),
        "https://id.example.test",
    )
    .err()
    .unwrap();
    assert!(err.contains("wrong master key"), "{err}");
}

#[test]
fn existing_plain_data_can_be_encrypted_in_place() {
    let path = tmp("mig");
    {
        let db = Db::open(&path).unwrap();
        db.create_user(
            "u1",
            "alice",
            &hash_password("pw-pw-pw-pw").unwrap(),
            None,
            None,
            0,
        )
        .unwrap();
        db.set_totp("alice", &[5u8; 20], 0).unwrap();
        let p = Provider::new(db, "https://id.example.test").unwrap();
        p.ensure_saml_identity().unwrap();
    }
    assert!(!raw(&path, "SELECT secret FROM user_totp").starts_with(MARKER));
    let jwks_before = {
        let p = Provider::new(Db::open(&path).unwrap(), "https://id.example.test").unwrap();
        let r = p.handle(&tebekey::oidc::Request {
            client_ip: None,
            method: "GET".into(),
            path: "/jwks.json".into(),
            query: String::new(),
            cookie: None,
            authorization: None,
            content_type: None,
            body: String::new(),
        });
        String::from_utf8(r.body).unwrap()
    };
    // a vault can read the plain rows ...
    let db = Db::open(&path).unwrap().with_vault(vault(3));
    assert_eq!(db.totp_secret("u1").unwrap().unwrap(), vec![5u8; 20]);
    // ... and converts them: signing key, SAML key, TOTP secret
    assert_eq!(db.encrypt_secrets().unwrap(), 3);
    assert_eq!(db.encrypt_secrets().unwrap(), 0, "repeating is harmless");
    drop(db);
    assert!(raw(&path, "SELECT secret FROM user_totp").starts_with(MARKER));
    // same keys after conversion: the published JWKS did not change
    let p = Provider::new(
        Db::open(&path).unwrap().with_vault(vault(3)),
        "https://id.example.test",
    )
    .unwrap();
    let r = p.handle(&tebekey::oidc::Request {
        client_ip: None,
        method: "GET".into(),
        path: "/jwks.json".into(),
        query: String::new(),
        cookie: None,
        authorization: None,
        content_type: None,
        body: String::new(),
    });
    assert_eq!(String::from_utf8(r.body).unwrap(), jwks_before);
}

#[test]
fn ciphertexts_cannot_be_moved_between_rows() {
    let path = tmp("swap");
    let db = Db::open(&path).unwrap().with_vault(vault(4));
    for (id, name) in [("u1", "alice"), ("u2", "bob")] {
        db.create_user(id, name, "h", None, None, 0).unwrap();
        db.set_totp(name, &[name.len() as u8; 20], 0).unwrap();
    }
    let (a, b) = (
        raw(&path, "SELECT secret FROM user_totp WHERE user_id = 'u1'"),
        raw(&path, "SELECT secret FROM user_totp WHERE user_id = 'u2'"),
    );
    let c = Connection::open(&path).unwrap();
    c.execute(
        "UPDATE user_totp SET secret = ?1 WHERE user_id = 'u1'",
        [&b],
    )
    .unwrap();
    c.execute(
        "UPDATE user_totp SET secret = ?1 WHERE user_id = 'u2'",
        [&a],
    )
    .unwrap();
    drop(c);
    assert!(
        db.totp_secret("u1").is_err(),
        "alice's row must not accept bob's ciphertext"
    );
    assert!(db.totp_secret("u2").is_err());
}

#[test]
fn backups_stay_encrypted() {
    let path = tmp("bk");
    let db = Db::open(&path).unwrap().with_vault(vault(6));
    db.create_user("u1", "alice", "h", None, None, 0).unwrap();
    db.set_totp("alice", &[2u8; 20], 0).unwrap();
    let out = path.parent().unwrap().join("backup.db");
    db.backup_to(&out).unwrap();
    assert!(raw(&out, "SELECT secret FROM user_totp").starts_with(MARKER));
    let copy = Db::open(&out).unwrap().with_vault(vault(6));
    assert_eq!(copy.totp_secret("u1").unwrap().unwrap(), vec![2u8; 20]);
}
