//! Failed passwords are counted per client address as well as per account.
use tebekey::auth::hash_password;
use tebekey::oidc::*;
use tebekey::store::Db;

fn setup() -> Provider {
    let db = Db::open_memory().unwrap();
    for name in ["alice", "bob"] {
        db.create_user(
            &format!("id-{name}"),
            name,
            &hash_password("correct horse").unwrap(),
            None,
            None,
            0,
        )
        .unwrap();
    }
    Provider::new(db, "https://id.example.test").unwrap()
}

/// One address sprays one wrong password across many accounts: no single
/// account reaches its own limit, the address does.
#[test]
fn spraying_many_accounts_from_one_address_is_stopped() {
    let p = setup();
    for i in 0..IP_MAX_FAILURES {
        let r = p.authenticate_from(&format!("user{i}"), "Summer2026!", Some("198.51.100.7"));
        assert!(matches!(r, Err(AuthFailure::Invalid)), "attempt {i}");
    }
    // now even a correct password from that address is refused...
    assert!(matches!(
        p.authenticate_from("alice", "correct horse", Some("198.51.100.7")),
        Err(AuthFailure::Locked)
    ));
    // ...and accounts were not locked by it: alice signs in from elsewhere
    assert!(
        p.authenticate_from("alice", "correct horse", Some("203.0.113.5"))
            .is_ok()
    );
    // without a known address nothing changes (LDAP tests, tools)
    assert!(p.authenticate("bob", "correct horse").is_ok());
    // the block ends with the window
    p.advance_clock(400);
    assert!(
        p.authenticate_from("alice", "correct horse", Some("198.51.100.7"))
            .is_ok()
    );
}

/// A successful sign-in must not wipe the address's count, or an attacker
/// with one valid account could reset it between guesses.
#[test]
fn success_does_not_reset_the_address_count() {
    let p = setup();
    for i in 0..IP_MAX_FAILURES - 1 {
        let _ = p.authenticate_from(&format!("user{i}"), "x", Some("198.51.100.8"));
        assert!(
            p.authenticate_from("bob", "correct horse", Some("198.51.100.8"))
                .is_ok()
        );
    }
    let _ = p.authenticate_from("nobody", "x", Some("198.51.100.8"));
    assert!(matches!(
        p.authenticate_from("bob", "correct horse", Some("198.51.100.8")),
        Err(AuthFailure::Locked)
    ));
}

/// A few typos behind a shared address (an office) do not lock it.
#[test]
fn a_few_typos_do_not_block_a_shared_address() {
    let p = setup();
    for _ in 0..5 {
        let _ = p.authenticate_from("alice", "wrong", Some("198.51.100.9"));
        let _ = p.authenticate_from("bob", "wrong", Some("198.51.100.9"));
    }
    assert!(
        p.authenticate_from("bob", "correct horse", Some("198.51.100.9"))
            .is_ok()
    );
    assert!(
        p.authenticate_from("alice", "correct horse", Some("198.51.100.9"))
            .is_ok()
    );
}
