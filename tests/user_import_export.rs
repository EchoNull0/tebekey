//! `tebekey user export` / `user import` through the real binary.
use std::process::{Command, Output};

fn tk(dir: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tebekey"))
        .args(args)
        .arg("--data")
        .arg(dir)
        .output()
        .unwrap()
}

fn tmp(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("tebekey-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn import_then_export_round_trips_and_skips_existing() {
    let a = tmp("ie-a");
    let b = tmp("ie-b");
    let file = a.join("in.json");
    std::fs::write(
        &file,
        r#"{"users":[
            {"username":"alice","password":"correct horse","email":"alice@example.test","name":"Alice","groups":["staff","admins"]},
            {"username":"bob","password":"battery staple","disabled":true}
        ]}"#,
    )
    .unwrap();
    let out = tk(&a, &["user", "import", file.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("2 user(s) imported, 0 skipped"));

    let exp = tk(&a, &["user", "export"]);
    assert!(exp.status.success());
    let doc: serde_json::Value = serde_json::from_slice(&exp.stdout).unwrap();
    let users = doc["users"].as_array().unwrap();
    assert_eq!(users.len(), 2);
    let alice = users.iter().find(|u| u["username"] == "alice").unwrap();
    assert_eq!(alice["email"], "alice@example.test");
    assert_eq!(alice["groups"], serde_json::json!(["admins", "staff"]));
    assert!(
        alice["password_hash"]
            .as_str()
            .unwrap()
            .starts_with("$argon2")
    );
    let bob = users.iter().find(|u| u["username"] == "bob").unwrap();
    assert_eq!(bob["disabled"], true);

    // the export loads into a fresh data directory with the same hashes
    let f2 = b.join("export.json");
    std::fs::write(&f2, &exp.stdout).unwrap();
    let out = tk(&b, &["user", "import", f2.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let exp2 = tk(&b, &["user", "export"]);
    let doc2: serde_json::Value = serde_json::from_slice(&exp2.stdout).unwrap();
    let h = |d: &serde_json::Value, n: &str| {
        d["users"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["username"] == n)
            .unwrap()["password_hash"]
            .clone()
    };
    assert_eq!(h(&doc, "alice"), h(&doc2, "alice"));

    // importing again skips everybody
    let again = tk(&b, &["user", "import", f2.to_str().unwrap()]);
    assert!(String::from_utf8_lossy(&again.stdout).contains("0 user(s) imported, 2 skipped"));
}

#[test]
fn a_bad_entry_imports_nothing() {
    let d = tmp("ie-bad");
    let file = d.join("in.json");
    std::fs::write(
        &file,
        r#"{"users":[{"username":"carol","password":"pw pw pw"},{"username":"dave","password_hash":"$2b$12$notargon"}]}"#,
    )
    .unwrap();
    let out = tk(&d, &["user", "import", file.to_str().unwrap()]);
    assert!(!out.status.success());
    let list = tk(&d, &["user", "list"]);
    assert!(String::from_utf8_lossy(&list.stdout).trim().is_empty());
}
