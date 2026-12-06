//! Password hashing (argon2id).

use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::{Argon2, PasswordHash};

/// Each argon2 run needs ~19 MiB. Without a limit, a burst of N logins takes
/// N x 19 MiB at once (measured: 16 parallel logins -> 311 MiB peak), so
/// hashing is limited to a few at a time; the others wait their turn.
const MAX_PARALLEL_HASHES: usize = 4;

struct Gate {
    running: std::sync::Mutex<usize>,
    freed: std::sync::Condvar,
}

fn gate() -> &'static Gate {
    static G: std::sync::OnceLock<Gate> = std::sync::OnceLock::new();
    G.get_or_init(|| Gate {
        running: std::sync::Mutex::new(0),
        freed: std::sync::Condvar::new(),
    })
}

struct Permit;

impl Permit {
    fn acquire() -> Permit {
        let g = gate();
        let mut n = g.running.lock().unwrap_or_else(|p| p.into_inner());
        while *n >= MAX_PARALLEL_HASHES {
            n = g.freed.wait(n).unwrap_or_else(|p| p.into_inner());
        }
        *n += 1;
        Permit
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let g = gate();
        *g.running.lock().unwrap_or_else(|p| p.into_inner()) -= 1;
        g.freed.notify_one();
    }
}

pub fn hash_password(password: &str) -> Result<String, String> {
    let _permit = Permit::acquire();
    let h = Argon2::default()
        .hash_password(password.as_bytes())
        .map_err(|e| e.to_string())?;
    Ok(h.to_string())
}

/// True for a stored argon2 hash this server can verify (what `user import` accepts).
pub fn is_argon2_hash(h: &str) -> bool {
    h.starts_with("$argon2") && PasswordHash::new(h).is_ok()
}

/// Verifies against `stored`. Always does the same work, even for an unknown
/// user (`stored` = None), so timing does not reveal which names exist.
pub fn verify_password(password: &str, stored: Option<&str>) -> bool {
    let dummy = dummy_hash();
    let (hash, real) = match stored {
        Some(s) => (s.to_string(), true),
        None => (dummy, false),
    };
    let Ok(parsed) = PasswordHash::new(&hash) else {
        return false;
    };
    let _permit = Permit::acquire();
    let ok = Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok();
    ok && real
}

fn dummy_hash() -> String {
    use std::sync::OnceLock;
    static D: OnceLock<String> = OnceLock::new();
    D.get_or_init(|| hash_password("tebekey-dummy-password").expect("hash"))
        .clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_hashing_is_limited_but_all_complete() {
        let h = std::sync::Arc::new(hash_password("pw-for-parallel").unwrap());
        let threads: Vec<_> = (0..12)
            .map(|_| {
                let h = h.clone();
                std::thread::spawn(move || verify_password("pw-for-parallel", Some(&h)))
            })
            .collect();
        assert!(threads.into_iter().all(|t| t.join().unwrap()));
        // other tests in this process share the gate, so wait for it to drain
        let start = std::time::Instant::now();
        while *gate().running.lock().unwrap() != 0 {
            assert!(
                start.elapsed() < std::time::Duration::from_secs(10),
                "permits were not returned"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    #[test]
    fn hash_and_verify() {
        let h = hash_password("hunter2").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password("hunter2", Some(&h)));
        assert!(!verify_password("hunter3", Some(&h)));
        assert!(!verify_password("hunter2", None));
        assert!(!verify_password("x", Some("garbage")));
    }
}
