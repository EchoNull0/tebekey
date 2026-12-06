//! Minimal CBOR (RFC 8949) reader for WebAuthn: integers, byte and text
//! strings, arrays, maps, booleans and null. Definite lengths only; no tags,
//! no floats. Bounded depth and size; never panics on hostile input.

const MAX_DEPTH: usize = 8;
const MAX_ITEMS: u64 = 256;

#[derive(Debug, Clone, PartialEq)]
pub enum Cbor {
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
    Null,
}

impl Cbor {
    pub fn get(&self, key: &Cbor) -> Option<&Cbor> {
        match self {
            Cbor::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    pub fn get_text(&self, key: &str) -> Option<&Cbor> {
        self.get(&Cbor::Text(key.to_string()))
    }
    pub fn get_int(&self, key: i64) -> Option<&Cbor> {
        self.get(&Cbor::Int(key))
    }
    pub fn as_int(&self) -> Option<i64> {
        if let Cbor::Int(i) = self {
            Some(*i)
        } else {
            None
        }
    }
    pub fn as_bytes(&self) -> Option<&[u8]> {
        if let Cbor::Bytes(b) = self {
            Some(b)
        } else {
            None
        }
    }
    pub fn as_text(&self) -> Option<&str> {
        if let Cbor::Text(t) = self {
            Some(t)
        } else {
            None
        }
    }
}

/// Decodes one item from the front of `input`; returns it and the bytes consumed.
pub fn decode(input: &[u8]) -> Result<(Cbor, usize), &'static str> {
    let mut pos = 0;
    let v = item(input, &mut pos, 0)?;
    Ok((v, pos))
}

fn take<'a>(input: &'a [u8], pos: &mut usize, n: usize) -> Result<&'a [u8], &'static str> {
    let end = pos.checked_add(n).ok_or("length overflow")?;
    let s = input.get(*pos..end).ok_or("truncated")?;
    *pos = end;
    Ok(s)
}

fn item(input: &[u8], pos: &mut usize, depth: usize) -> Result<Cbor, &'static str> {
    if depth > MAX_DEPTH {
        return Err("nesting too deep");
    }
    let head = take(input, pos, 1)?[0];
    let (major, info) = (head >> 5, head & 0x1f);
    let arg: u64 = match info {
        0..=23 => info as u64,
        24 => take(input, pos, 1)?[0] as u64,
        25 => u16::from_be_bytes(take(input, pos, 2)?.try_into().unwrap()) as u64,
        26 => u32::from_be_bytes(take(input, pos, 4)?.try_into().unwrap()) as u64,
        27 => u64::from_be_bytes(take(input, pos, 8)?.try_into().unwrap()),
        _ => return Err("indefinite or reserved length"),
    };
    Ok(match major {
        0 => Cbor::Int(i64::try_from(arg).map_err(|_| "integer too large")?),
        1 => Cbor::Int(-1 - i64::try_from(arg).map_err(|_| "integer too large")?),
        2 => {
            Cbor::Bytes(take(input, pos, usize::try_from(arg).map_err(|_| "too large")?)?.to_vec())
        }
        3 => Cbor::Text(
            String::from_utf8(
                take(input, pos, usize::try_from(arg).map_err(|_| "too large")?)?.to_vec(),
            )
            .map_err(|_| "text is not UTF-8")?,
        ),
        4 => {
            if arg > MAX_ITEMS {
                return Err("array too long");
            }
            let mut v = Vec::new();
            for _ in 0..arg {
                v.push(item(input, pos, depth + 1)?);
            }
            Cbor::Array(v)
        }
        5 => {
            if arg > MAX_ITEMS {
                return Err("map too large");
            }
            let mut v = Vec::new();
            for _ in 0..arg {
                let k = item(input, pos, depth + 1)?;
                if v.iter().any(|(kk, _)| *kk == k) {
                    return Err("duplicate map key");
                }
                v.push((k, item(input, pos, depth + 1)?));
            }
            Cbor::Map(v)
        }
        6 => return Err("tags are not supported"),
        _ => match info {
            20 => Cbor::Bool(false),
            21 => Cbor::Bool(true),
            22 => Cbor::Null,
            _ => return Err("floats and other simple values are not supported"),
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(hex: &str) -> Result<Cbor, &'static str> {
        let b: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let (v, n) = decode(&b)?;
        assert_eq!(n, b.len(), "all input consumed");
        Ok(v)
    }

    #[test]
    fn rfc8949_appendix_a_examples() {
        assert_eq!(d("00"), Ok(Cbor::Int(0)));
        assert_eq!(d("17"), Ok(Cbor::Int(23)));
        assert_eq!(d("1818"), Ok(Cbor::Int(24)));
        assert_eq!(d("1903e8"), Ok(Cbor::Int(1000)));
        assert_eq!(d("1a000f4240"), Ok(Cbor::Int(1_000_000)));
        assert_eq!(d("20"), Ok(Cbor::Int(-1)));
        assert_eq!(d("3863"), Ok(Cbor::Int(-100)));
        assert_eq!(d("3903e7"), Ok(Cbor::Int(-1000)));
        assert_eq!(d("40"), Ok(Cbor::Bytes(vec![])));
        assert_eq!(d("4401020304"), Ok(Cbor::Bytes(vec![1, 2, 3, 4])));
        assert_eq!(d("6161"), Ok(Cbor::Text("a".into())));
        assert_eq!(d("6449455446"), Ok(Cbor::Text("IETF".into())));
        assert_eq!(
            d("83010203"),
            Ok(Cbor::Array(vec![Cbor::Int(1), Cbor::Int(2), Cbor::Int(3)]))
        );
        assert_eq!(
            d("a201020304"),
            Ok(Cbor::Map(vec![
                (Cbor::Int(1), Cbor::Int(2)),
                (Cbor::Int(3), Cbor::Int(4))
            ]))
        );
        assert_eq!(d("f4"), Ok(Cbor::Bool(false)));
        assert_eq!(d("f5"), Ok(Cbor::Bool(true)));
        assert_eq!(d("f6"), Ok(Cbor::Null));
        assert_eq!(
            d("a26161016162820203").unwrap().get_text("b").unwrap(),
            &Cbor::Array(vec![Cbor::Int(2), Cbor::Int(3)])
        );
    }

    #[test]
    fn refuses_what_we_do_not_support() {
        assert!(d("5fff").is_err()); // indefinite bytes
        assert!(d("9fff").is_err()); // indefinite array
        assert!(d("c074323031332d30332d32315432303a30343a30305a").is_err()); // tag
        assert!(d("fb3ff199999999999a").is_err()); // float
        assert!(d("f7").is_err()); // undefined
        assert!(d("1bffffffffffffffff").is_err()); // does not fit i64
        assert!(d("a2010102").is_err()); // truncated map value
        assert!(d("a201020102").is_err()); // duplicate key
        assert!(d("62c328").is_err()); // invalid UTF-8
        assert!(d("19").is_err()); // truncated head
        assert!(d("5a7fffffff00").is_err()); // length far beyond the input
        // nesting bomb
        let deep = "81".repeat(1000) + "00";
        assert!(d(&deep).is_err());
    }

    #[test]
    fn fuzz_never_panics() {
        let mut x: u64 = 0x2545F4914F6CDD1D;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..300_000 {
            let n = (next() % 48) as usize;
            let b: Vec<u8> = (0..n).map(|_| next() as u8).collect();
            let _ = decode(&b);
        }
    }
}
