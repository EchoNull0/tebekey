//! Strict, bounded BER (the subset LDAP needs): definite lengths, single-byte
//! tags, no recursion in the parser itself. Every function treats its input
//! as hostile and returns an error instead of panicking.

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum BerError {
    Truncated,
    Invalid(&'static str),
    TooLarge,
}

#[derive(Debug, Clone, Copy)]
pub struct Tlv<'a> {
    /// The identifier octet (class, constructed bit, tag number < 31).
    pub id: u8,
    pub content: &'a [u8],
}

impl Tlv<'_> {
    pub fn constructed(&self) -> bool {
        self.id & 0x20 != 0
    }
}

/// Reads the length octets at the start of `b`. Returns (length, octets used).
fn read_len(b: &[u8]) -> Result<(usize, usize), BerError> {
    let first = *b.first().ok_or(BerError::Truncated)?;
    if first < 0x80 {
        return Ok((first as usize, 1));
    }
    if first == 0x80 {
        return Err(BerError::Invalid("indefinite length"));
    }
    let n = (first & 0x7f) as usize;
    if n > 4 {
        return Err(BerError::TooLarge);
    }
    let bytes = b.get(1..1 + n).ok_or(BerError::Truncated)?;
    if bytes[0] == 0 {
        return Err(BerError::Invalid("non-minimal length"));
    }
    let len = bytes.iter().fold(0usize, |a, &x| (a << 8) | x as usize);
    if len < 0x80 {
        return Err(BerError::Invalid("non-minimal length"));
    }
    Ok((len, 1 + n))
}

/// Parses one TLV from the front of `input`; returns it and the rest.
pub fn parse(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), BerError> {
    let id = *input.first().ok_or(BerError::Truncated)?;
    if id & 0x1f == 0x1f {
        return Err(BerError::Invalid("high tag numbers are not used"));
    }
    let (len, used) = read_len(&input[1..])?;
    let start = 1 + used;
    let end = start.checked_add(len).ok_or(BerError::TooLarge)?;
    let content = input.get(start..end).ok_or(BerError::Truncated)?;
    Ok((Tlv { id, content }, &input[end..]))
}

/// Parses `input` as a sequence of TLVs with nothing left over.
pub fn children(input: &[u8]) -> Result<Vec<Tlv<'_>>, BerError> {
    let mut out = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        let (t, r) = parse(rest)?;
        out.push(t);
        rest = r;
        if out.len() > 4096 {
            return Err(BerError::TooLarge);
        }
    }
    Ok(out)
}

/// Total size of the message that starts `header`, if enough bytes are there
/// to tell. A message must be a SEQUENCE.
pub fn frame_len(header: &[u8]) -> Result<Option<usize>, BerError> {
    let Some(&id) = header.first() else {
        return Ok(None);
    };
    if id != 0x30 {
        return Err(BerError::Invalid("message is not a SEQUENCE"));
    }
    match read_len(&header[1..]) {
        Ok((len, used)) => Ok(Some(1 + used + len)),
        Err(BerError::Truncated) if header.len() < 6 => Ok(None),
        Err(e) => Err(e),
    }
}

pub fn int_value(content: &[u8]) -> Result<i64, BerError> {
    if content.is_empty() || content.len() > 8 {
        return Err(BerError::Invalid("integer size"));
    }
    if content.len() > 1
        && ((content[0] == 0 && content[1] & 0x80 == 0)
            || (content[0] == 0xff && content[1] & 0x80 != 0))
    {
        return Err(BerError::Invalid("non-minimal integer"));
    }
    let mut v: i64 = if content[0] & 0x80 != 0 { -1 } else { 0 };
    for &b in content {
        v = (v << 8) | b as i64;
    }
    Ok(v)
}

pub fn utf8(content: &[u8]) -> Result<&str, BerError> {
    std::str::from_utf8(content).map_err(|_| BerError::Invalid("not UTF-8"))
}

// ---- encoding ----

pub fn tlv(id: u8, content: &[u8]) -> Vec<u8> {
    let mut o = Vec::with_capacity(content.len() + 6);
    o.push(id);
    let n = content.len();
    if n < 0x80 {
        o.push(n as u8);
    } else {
        let bytes = n.to_be_bytes();
        let skip = bytes.iter().take_while(|&&b| b == 0).count();
        o.push(0x80 | (bytes.len() - skip) as u8);
        o.extend_from_slice(&bytes[skip..]);
    }
    o.extend_from_slice(content);
    o
}

pub fn enc_int(id: u8, v: i64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut start = 0;
    while start < 7
        && ((bytes[start] == 0 && bytes[start + 1] & 0x80 == 0)
            || (bytes[start] == 0xff && bytes[start + 1] & 0x80 != 0))
    {
        start += 1;
    }
    tlv(id, &bytes[start..])
}

pub fn octets(id: u8, s: &[u8]) -> Vec<u8> {
    tlv(id, s)
}

pub fn concat(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.iter().flatten().copied().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn int_roundtrip() {
        for v in [
            0,
            1,
            127,
            128,
            255,
            256,
            -1,
            -128,
            -129,
            65535,
            1 << 31,
            i64::MAX,
            i64::MIN,
        ] {
            let e = enc_int(0x02, v);
            let (t, rest) = parse(&e).unwrap();
            assert!(rest.is_empty());
            assert_eq!(int_value(t.content).unwrap(), v, "{v}");
        }
    }

    #[test]
    fn length_forms() {
        for n in [0usize, 1, 127, 128, 255, 256, 65535, 70000] {
            let e = tlv(0x04, &vec![7u8; n]);
            let (t, rest) = parse(&e).unwrap();
            assert!(rest.is_empty());
            assert_eq!(t.content.len(), n);
        }
    }

    #[test]
    fn rejects_malformed() {
        assert_eq!(parse(&[]).err(), Some(BerError::Truncated));
        assert!(parse(&[0x04, 0x80]).is_err()); // indefinite
        assert!(parse(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5]).is_err()); // non-minimal
        assert!(parse(&[0x04, 0x82, 0x00, 0x90]).is_err()); // leading zero length byte
        assert!(parse(&[0x04, 0x05, 1, 2]).is_err()); // truncated
        assert!(parse(&[0x1f, 0x01, 0x00]).is_err()); // high tag
        assert!(parse(&[0x04, 0x85, 1, 0, 0, 0, 0]).is_err()); // 5 length bytes
        assert!(int_value(&[]).is_err());
        assert!(int_value(&[0, 1]).is_err()); // non-minimal
        assert!(int_value(&[1; 9]).is_err());
    }

    #[test]
    fn frame_detection() {
        assert_eq!(frame_len(&[]), Ok(None));
        assert_eq!(frame_len(&[0x30]), Ok(None));
        assert_eq!(frame_len(&[0x30, 0x05]), Ok(Some(7)));
        assert_eq!(frame_len(&[0x30, 0x82, 0x01]), Ok(None));
        assert!(frame_len(&[0x04, 0x01]).is_err());
    }

    /// Random and mutated inputs must never panic or loop.
    #[test]
    fn fuzz_parser() {
        let mut x: u64 = 0x9E3779B97F4A7C15;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..200_000 {
            let len = (next() % 40) as usize;
            let buf: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            let _ = parse(&buf);
            let _ = children(&buf);
            let _ = frame_len(&buf);
        }
    }
}
