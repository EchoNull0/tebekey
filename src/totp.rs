//! TOTP (RFC 6238): HMAC-SHA1, 30 s steps, 6 digits. HMAC is written out
//! (RFC 2104) on top of the sha1 crate so the RFC test vectors can be checked.

use sha1::{Digest, Sha1};

pub const STEP_SECS: i64 = 30;
pub const DIGITS: u32 = 6;

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..20].copy_from_slice(&Sha1::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha1::new();
    inner.update(k.map(|b| b ^ 0x36));
    inner.update(msg);
    let inner = inner.finalize();
    let mut outer = Sha1::new();
    outer.update(k.map(|b| b ^ 0x5c));
    outer.update(inner);
    outer.finalize().into()
}

pub fn code_for_step(secret: &[u8], step: i64) -> String {
    let mac = hmac_sha1(secret, &(step as u64).to_be_bytes());
    let off = (mac[19] & 0x0f) as usize;
    let bin = u32::from_be_bytes([mac[off] & 0x7f, mac[off + 1], mac[off + 2], mac[off + 3]]);
    format!(
        "{:0width$}",
        bin % 10u32.pow(DIGITS),
        width = DIGITS as usize
    )
}

pub fn step_at(now: i64) -> i64 {
    now.div_euclid(STEP_SECS)
}

/// Returns the step the code belongs to if it is valid within +-1 step.
pub fn check(secret: &[u8], code: &str, now: i64) -> Option<i64> {
    let code = code.trim().replace(' ', "");
    if code.len() != DIGITS as usize || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let now_step = step_at(now);
    // all three are always computed, so timing does not reveal which one matched
    let mut found = None;
    for step in [now_step - 1, now_step, now_step + 1] {
        if crate::util::ct_eq(code_for_step(secret, step).as_bytes(), code.as_bytes()) {
            found = Some(step);
        }
    }
    found
}

pub fn base32(data: &[u8]) -> String {
    const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut out, mut buf, mut bits) = (String::new(), 0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            out.push(A[((buf >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(A[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn otpauth_uri(label_issuer: &str, account: &str, secret: &[u8]) -> String {
    use crate::util::percent_encode as pe;
    format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}",
        pe(label_issuer),
        pe(account),
        base32(secret),
        pe(label_issuer)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4226_hmac_vectors() {
        // RFC 2202 test case 1 and 2
        let mac = hmac_sha1(&[0x0b; 20], b"Hi There");
        assert_eq!(
            mac.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        let mac = hmac_sha1(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
        // key longer than the block size
        let mac = hmac_sha1(
            &[0xaa; 80],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        );
        assert_eq!(
            mac.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "aa4ae5e15272d00e95705637ce8a3b55ed402112"
        );
    }

    #[test]
    fn rfc4226_hotp_values() {
        // RFC 4226 appendix D, secret "12345678901234567890"
        let s = b"12345678901234567890";
        let want = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (i, w) in want.iter().enumerate() {
            assert_eq!(code_for_step(s, i as i64), *w);
        }
    }

    #[test]
    fn rfc6238_sha1_vectors() {
        // RFC 6238 appendix B (SHA-1, 8 digits there; the last 6 digits match ours)
        let s = b"12345678901234567890";
        for (t, code8) in [
            (59i64, "94287082"),
            (1111111109, "07081804"),
            (1111111111, "14050471"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
            (20000000000, "65353130"),
        ] {
            assert_eq!(code_for_step(s, step_at(t)), code8[2..], "t={t}");
        }
    }

    #[test]
    fn window_and_format() {
        let s = b"12345678901234567890";
        let now = 1111111109;
        let c = code_for_step(s, step_at(now));
        assert_eq!(check(s, &c, now), Some(step_at(now)));
        assert_eq!(
            check(s, &c, now + 30),
            Some(step_at(now)),
            "previous step still accepted"
        );
        assert_eq!(
            check(s, &c, now - 30),
            Some(step_at(now)),
            "next step accepted (clock skew)"
        );
        assert_eq!(check(s, &c, now + 95), None);
        assert_eq!(
            check(s, &format!(" {} {}", &c[..3], &c[3..]), now),
            Some(step_at(now)),
            "spaces allowed"
        );
        assert_eq!(check(s, "12345", now), None);
        assert_eq!(check(s, "abcdef", now), None);
        assert_eq!(check(s, "", now), None);
    }

    #[test]
    fn base32_rfc4648() {
        assert_eq!(base32(b""), "");
        assert_eq!(base32(b"f"), "MY");
        assert_eq!(base32(b"fo"), "MZXQ");
        assert_eq!(base32(b"foo"), "MZXW6");
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
    }
}
