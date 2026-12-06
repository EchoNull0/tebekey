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
            {"username":"alice","password":"correct horse","email":"alice@example.test","name":"Alice","groups":["staff","admins"],"attributes":{"department":["eng","ops"],"employeeNumber":["42"]}},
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
    assert_eq!(
        alice["attributes"]["department"],
        serde_json::json!(["eng", "ops"])
    );
    assert_eq!(
        alice["attributes"]["employeeNumber"],
        serde_json::json!(["42"])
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

#[test]
fn attr_command_and_name_rules() {
    let d = tmp("attr");
    let ok = |args: &[&str]| {
        let o = tk(&d, args);
        assert!(
            o.status.success(),
            "{:?}: {}",
            args,
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).to_string()
    };
    let f = d.join("in.json");
    std::fs::write(
        &f,
        r#"{"users":[{"username":"alice","password":"correct horse"}]}"#,
    )
    .unwrap();
    ok(&["user", "import", f.to_str().unwrap()]);
    ok(&["user", "attr", "set", "alice", "department", "eng", "ops"]);
    ok(&["user", "attr", "set", "alice", "department", "sales"]); // replaces
    assert_eq!(
        ok(&["user", "attr", "list", "alice"]).trim(),
        "department\tsales"
    );
    // reserved and malformed names are refused, as is an unknown user
    for bad in [
        ["uid", "x"],
        ["MAIL", "x"],
        ["memberOf", "x"],
        ["9lives", "x"],
        ["a b", "x"],
    ] {
        let o = tk(&d, &["user", "attr", "set", "alice", bad[0], bad[1]]);
        assert!(!o.status.success(), "{} must be refused", bad[0]);
    }
    assert!(
        !tk(&d, &["user", "attr", "set", "nobody", "department", "x"])
            .status
            .success()
    );
    ok(&["user", "attr", "unset", "alice", "department"]);
    assert_eq!(ok(&["user", "attr", "list", "alice"]).trim(), "");
}

#[test]
fn attribute_types_travel_with_the_export() {
    let a = tmp("ty-a");
    let b = tmp("ty-b");
    let file = a.join("in.json");
    std::fs::write(
        &file,
        r#"{"attribute_types":{"level":"int","admin":"bool"},"users":[
            {"username":"alice","password":"correct horse","attributes":{"level":["7"],"admin":["true"]}}
        ]}"#,
    )
    .unwrap();
    let out = tk(&a, &["user", "import", file.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let exp = tk(&a, &["user", "export"]);
    let doc: serde_json::Value = serde_json::from_slice(&exp.stdout).unwrap();
    assert_eq!(
        doc["attribute_types"],
        serde_json::json!({"level": "int", "admin": "bool"})
    );
    let f2 = b.join("export.json");
    std::fs::write(&f2, &exp.stdout).unwrap();
    assert!(
        tk(&b, &["user", "import", f2.to_str().unwrap()])
            .status
            .success()
    );
    let doc2: serde_json::Value =
        serde_json::from_slice(&tk(&b, &["user", "export"]).stdout).unwrap();
    assert_eq!(doc["attribute_types"], doc2["attribute_types"]);
    // a bad type is rejected before anything is written
    let bad = b.join("bad.json");
    std::fs::write(&bad, r#"{"attribute_types":{"x":"float"},"users":[]}"#).unwrap();
    assert!(
        !tk(&b, &["user", "import", bad.to_str().unwrap()])
            .status
            .success()
    );
}
