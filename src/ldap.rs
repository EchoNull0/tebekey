//! Read-only LDAPv3 server (RFC 4511): bind, search, unbind, plus the
//! "who am I" extended operation. Everything else is refused.
//!
//! The directory is generated from the user and group tables:
//!   <base>                      suffix
//!   ou=users,<base>             uid=<name>,ou=users,<base>
//!   ou=groups,<base>            cn=<name>,ou=groups,<base>
//! Password hashes are never exposed. Ordinary users can read only their own
//! entry; members of the "reader" group can read everything.

use crate::ber::*;
use crate::oidc::{AuthFailure, Provider};
use crate::store::User;
use crate::util::sha256;
use std::collections::HashSet;
use std::sync::Arc;

pub const MAX_MESSAGE: usize = 256 * 1024;
const MAX_FILTER_DEPTH: usize = 16;
pub const MAX_SEARCH_ENTRIES: usize = 1000;

// result codes
const SUCCESS: i64 = 0;
const PROTOCOL_ERROR: i64 = 2;
const SIZE_LIMIT_EXCEEDED: i64 = 4;
const AUTH_METHOD_NOT_SUPPORTED: i64 = 7;
const UNAVAILABLE_CRITICAL_EXTENSION: i64 = 12;
const NO_SUCH_OBJECT: i64 = 32;
const INVALID_DN_SYNTAX: i64 = 34;
const INVALID_CREDENTIALS: i64 = 49;
const INSUFFICIENT_ACCESS: i64 = 50;
const UNWILLING_TO_PERFORM: i64 = 53;

// ---- DNs ----

/// Parses a DN into lower-cased (attribute, value) pairs. Multi-valued RDNs
/// and quoted values are refused.
pub fn parse_dn(s: &str) -> Option<Vec<(String, String)>> {
    let mut rdns = Vec::new();
    let (mut cur, mut chars) = (String::new(), s.chars().peekable());
    let mut parts: Vec<String> = Vec::new();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                cur.push('\\');
                cur.push(chars.next()?);
            }
            ',' | ';' => parts.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    if !s.trim().is_empty() {
        parts.push(cur);
    }
    for part in parts {
        let (attr, val) = part.split_once('=')?;
        let attr = attr.trim().to_lowercase();
        if attr.is_empty()
            || !attr
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.')
        {
            return None;
        }
        let val = unescape(val.trim())?;
        if val.is_empty() {
            return None;
        }
        rdns.push((attr, val.to_lowercase()));
    }
    Some(rdns)
}

fn unescape(v: &str) -> Option<String> {
    if v.starts_with('"') {
        return None; // quoted values are not supported
    }
    let b = v.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' {
            let n = *b.get(i + 1)?;
            if n.is_ascii_hexdigit() && b.get(i + 2).is_some_and(|c| c.is_ascii_hexdigit()) {
                out.push(u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).ok()?, 16).ok()?);
                i += 3;
            } else {
                out.push(n);
                i += 2;
            }
        } else if b[i] == b'+' {
            return None; // multi-valued RDN
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Escapes a value for use in a DN we generate.
pub fn escape_rdn(v: &str) -> String {
    let mut o = String::new();
    for (i, c) in v.chars().enumerate() {
        let last = i + 1 == v.chars().count();
        if matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=')
            || (i == 0 && (c == '#' || c == ' '))
            || (last && c == ' ')
        {
            o.push('\\');
        }
        o.push(c);
    }
    o
}

// ---- directory ----

#[derive(Debug, Clone)]
pub struct Entry {
    pub dn: String,
    pub attrs: Vec<(String, Vec<String>)>,
}

impl Entry {
    fn get(&self, name: &str) -> Option<&Vec<String>> {
        let n = name.split(';').next().unwrap_or("").to_lowercase();
        self.attrs
            .iter()
            .find(|(k, _)| k.to_lowercase() == n)
            .map(|(_, v)| v)
    }
}

const OPERATIONAL: &[&str] = &["entryuuid"];

fn uuid_for(kind: &str, id: &str) -> String {
    let h = sha256(format!("tebekey-entry:{kind}:{id}").as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&h[..16]);
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let x = |r: std::ops::Range<usize>| b[r].iter().map(|v| format!("{v:02x}")).collect::<String>();
    format!(
        "{}-{}-{}-{}-{}",
        x(0..4),
        x(4..6),
        x(6..8),
        x(8..10),
        x(10..16)
    )
}

pub struct Directory {
    pub base: String,
    base_parsed: Vec<(String, String)>,
    pub reader_group: String,
}

impl Directory {
    pub fn new(base: &str, reader_group: &str) -> Result<Directory, String> {
        let parsed = parse_dn(base)
            .filter(|p| !p.is_empty())
            .ok_or("invalid LDAP base DN (example: dc=example,dc=com)")?;
        Ok(Directory {
            base: base.trim().to_string(),
            base_parsed: parsed,
            reader_group: reader_group.to_string(),
        })
    }

    fn user_dn(&self, username: &str) -> String {
        format!("uid={},ou=users,{}", escape_rdn(username), self.base)
    }

    fn group_dn(&self, name: &str) -> String {
        format!("cn={},ou=groups,{}", escape_rdn(name), self.base)
    }

    /// Maps a bind DN to a username if it is uid=<name>,ou=users,<base>.
    pub fn username_from_dn(&self, dn: &str) -> Option<String> {
        let p = parse_dn(dn)?;
        if p.len() != self.base_parsed.len() + 2
            || p[2..] != self.base_parsed[..]
            || p[1] != ("ou".into(), "users".into())
            || p[0].0 != "uid"
        {
            return None;
        }
        Some(p[0].1.clone())
    }

    fn root_dse(&self) -> Entry {
        Entry {
            dn: String::new(),
            attrs: vec![
                ("objectClass".into(), vec!["top".into()]),
                ("namingContexts".into(), vec![self.base.clone()]),
                ("supportedLDAPVersion".into(), vec!["3".into()]),
                ("subschemaSubentry".into(), vec![]),
                ("vendorName".into(), vec!["Tebekey".into()]),
                (
                    "supportedExtension".into(),
                    vec!["1.3.6.1.4.1.4203.1.11.3".into()],
                ),
            ],
        }
    }

    fn suffix_entry(&self) -> Entry {
        let (a, v) = &self.base_parsed[0];
        let oc: &[&str] = if a == "dc" {
            &["top", "domain", "dcObject"]
        } else {
            &["top", "organization"]
        };
        let first = self
            .base
            .split(',')
            .next()
            .unwrap_or("")
            .split_once('=')
            .map(|x| x.1.trim().to_string())
            .unwrap_or(v.clone());
        Entry {
            dn: self.base.clone(),
            attrs: vec![
                (
                    "objectClass".into(),
                    oc.iter().map(|s| s.to_string()).collect(),
                ),
                (a.clone(), vec![first]),
            ],
        }
    }

    fn ou_entry(&self, ou: &str) -> Entry {
        Entry {
            dn: format!("ou={ou},{}", self.base),
            attrs: vec![
                (
                    "objectClass".into(),
                    vec!["top".into(), "organizationalUnit".into()],
                ),
                ("ou".into(), vec![ou.into()]),
            ],
        }
    }

    fn user_entry(&self, u: &User, groups: &[String], custom: &[(String, Vec<String>)]) -> Entry {
        let display = u.name.clone().unwrap_or_else(|| u.username.clone());
        let sn = display
            .split_whitespace()
            .last()
            .unwrap_or(&u.username)
            .to_string();
        let mut attrs: Vec<(String, Vec<String>)> = vec![
            (
                "objectClass".into(),
                ["top", "person", "organizationalPerson", "inetOrgPerson"]
                    .iter()
                    .map(|s| s.to_string())
                    .collect(),
            ),
            ("uid".into(), vec![u.username.clone()]),
            ("cn".into(), vec![display.clone()]),
            ("sn".into(), vec![sn]),
            ("displayName".into(), vec![display]),
            ("entryUUID".into(), vec![uuid_for("user", &u.id)]),
        ];
        if let Some(m) = &u.email {
            attrs.push(("mail".into(), vec![m.clone()]));
        }
        if !groups.is_empty() {
            attrs.push((
                "memberOf".into(),
                groups.iter().map(|g| self.group_dn(g)).collect(),
            ));
        }
        attrs.extend(custom.iter().cloned());
        Entry {
            dn: self.user_dn(&u.username),
            attrs,
        }
    }

    /// Entries a bound user may see, and whether that user is a reader.
    pub fn visible(&self, provider: &Provider, v: &User) -> (Vec<Entry>, bool) {
        let users = provider.db.list_users().unwrap_or_default();
        let groups = provider.db.list_groups().unwrap_or_default();
        let is_reader = groups
            .iter()
            .any(|(g, m)| *g == self.reader_group && m.contains(&v.id));
        let memberships = |uid: &str| -> Vec<String> {
            groups
                .iter()
                .filter(|(_, m)| m.iter().any(|x| x == uid))
                .map(|(g, _)| g.clone())
                .collect()
        };
        // custom attributes appear only if an administrator listed them for LDAP
        let release = provider.db.release_list("ldap", "ldap");
        let mut custom = provider.db.all_user_attrs().unwrap_or_default();
        let types = provider.db.attr_types();
        for list in custom.values_mut() {
            list.retain(|(n, _)| release.iter().any(|r| r == "*" || r == n));
            // LDAP's Boolean syntax is upper case
            for (n, vals) in list.iter_mut() {
                if types.get(n).map(String::as_str) == Some("bool") {
                    for v in vals.iter_mut() {
                        *v = v.to_uppercase();
                    }
                }
            }
        }
        let custom_of = |uid: &str| custom.get(uid).cloned().unwrap_or_default();
        let mut out = Vec::new();
        if is_reader {
            out.push(self.suffix_entry());
            out.push(self.ou_entry("users"));
            out.push(self.ou_entry("groups"));
            for u in users.iter().filter(|u| !u.disabled) {
                out.push(self.user_entry(u, &memberships(&u.id), &custom_of(&u.id)));
            }
            for (g, members) in &groups {
                let dns: Vec<String> = members
                    .iter()
                    .filter_map(|id| users.iter().find(|u| u.id == *id && !u.disabled))
                    .map(|u| self.user_dn(&u.username))
                    .collect();
                let mut attrs = vec![
                    (
                        "objectClass".into(),
                        vec!["top".to_string(), "groupOfNames".to_string()],
                    ),
                    ("cn".into(), vec![g.clone()]),
                    ("entryUUID".into(), vec![uuid_for("group", g)]),
                ];
                if !dns.is_empty() {
                    attrs.push(("member".into(), dns));
                }
                out.push(Entry {
                    dn: self.group_dn(g),
                    attrs,
                });
            }
        } else {
            out.push(self.user_entry(v, &memberships(&v.id), &custom_of(&v.id)));
        }
        (out, is_reader)
    }

    /// Distinguished names that exist as search bases for this viewer.
    fn base_exists(
        &self,
        base: &[(String, String)],
        entries: &[Entry],
        viewer_is_reader: bool,
    ) -> bool {
        if viewer_is_reader {
            return entries
                .iter()
                .any(|e| parse_dn(&e.dn).as_deref() == Some(base));
        }
        // Ordinary users: the suffix, the users container and themselves.
        base == self.base_parsed.as_slice()
            || (base.len() == self.base_parsed.len() + 1
                && base[1..] == self.base_parsed[..]
                && base[0] == ("ou".into(), "users".into()))
            || entries
                .iter()
                .any(|e| parse_dn(&e.dn).as_deref() == Some(base))
    }
}

// ---- filters ----

#[derive(Debug, Clone)]
pub enum Filter {
    And(Vec<Filter>),
    Or(Vec<Filter>),
    Not(Box<Filter>),
    Eq(String, String),
    Sub(String, Option<String>, Vec<String>, Option<String>),
    Ge(String, String),
    Le(String, String),
    Present(String),
    /// Extensible match and anything we do not implement: matches nothing.
    Unsupported,
}

pub fn parse_filter(t: Tlv<'_>, depth: usize) -> Result<Filter, BerError> {
    if depth > MAX_FILTER_DEPTH {
        return Err(BerError::Invalid("filter nesting too deep"));
    }
    let ava = |c: &[u8]| -> Result<(String, String), BerError> {
        let kids = children(c)?;
        if kids.len() != 2 {
            return Err(BerError::Invalid("assertion"));
        }
        Ok((
            utf8(kids[0].content)?.to_string(),
            utf8(kids[1].content)?.to_string(),
        ))
    };
    Ok(match t.id {
        0xA0 | 0xA1 => {
            let kids = children(t.content)?;
            if kids.is_empty() || kids.len() > 256 {
                return Err(BerError::Invalid("filter set size"));
            }
            let subs = kids
                .into_iter()
                .map(|k| parse_filter(k, depth + 1))
                .collect::<Result<Vec<_>, _>>()?;
            if t.id == 0xA0 {
                Filter::And(subs)
            } else {
                Filter::Or(subs)
            }
        }
        0xA2 => Filter::Not(Box::new(parse_filter(
            parse(t.content).and_then(|(k, rest)| {
                if rest.is_empty() {
                    Ok(k)
                } else {
                    Err(BerError::Invalid("not"))
                }
            })?,
            depth + 1,
        )?)),
        0xA3 | 0xA8 => {
            let (a, v) = ava(t.content)?;
            Filter::Eq(a, v)
        }
        0xA5 => {
            let (a, v) = ava(t.content)?;
            Filter::Ge(a, v)
        }
        0xA6 => {
            let (a, v) = ava(t.content)?;
            Filter::Le(a, v)
        }
        0xA4 => {
            let kids = children(t.content)?;
            if kids.len() != 2 {
                return Err(BerError::Invalid("substrings"));
            }
            let attr = utf8(kids[0].content)?.to_string();
            let (mut init, mut any, mut fin) = (None, vec![], None);
            for part in children(kids[1].content)? {
                let v = utf8(part.content)?.to_string();
                match part.id {
                    0x80 if init.is_none() && any.is_empty() && fin.is_none() => init = Some(v),
                    0x81 if fin.is_none() => any.push(v),
                    0x82 if fin.is_none() => fin = Some(v),
                    _ => return Err(BerError::Invalid("substring order")),
                }
            }
            Filter::Sub(attr, init, any, fin)
        }
        0x87 => Filter::Present(utf8(t.content)?.to_string()),
        0xA9 => Filter::Unsupported,
        _ => return Err(BerError::Invalid("unknown filter")),
    })
}

fn vals(e: &Entry, attr: &str) -> Vec<String> {
    e.get(attr)
        .map(|v| v.iter().map(|s| s.to_lowercase()).collect())
        .unwrap_or_default()
}

pub fn eval(f: &Filter, e: &Entry) -> bool {
    match f {
        Filter::And(v) => v.iter().all(|x| eval(x, e)),
        Filter::Or(v) => v.iter().any(|x| eval(x, e)),
        Filter::Not(x) => !eval(x, e),
        Filter::Eq(a, v) => vals(e, a).contains(&v.to_lowercase()),
        Filter::Ge(a, v) => vals(e, a)
            .iter()
            .any(|x| x.as_str() >= v.to_lowercase().as_str()),
        Filter::Le(a, v) => vals(e, a)
            .iter()
            .any(|x| x.as_str() <= v.to_lowercase().as_str()),
        Filter::Present(a) => !vals(e, a).is_empty(),
        Filter::Sub(a, init, any, fin) => vals(e, a).iter().any(|val| {
            let mut rest = val.as_str();
            if let Some(i) = init {
                let i = i.to_lowercase();
                if !rest.starts_with(&i) {
                    return false;
                }
                rest = &rest[i.len()..];
            }
            for part in any {
                let p = part.to_lowercase();
                match rest.find(&p) {
                    Some(pos) => rest = &rest[pos + p.len()..],
                    None => return false,
                }
            }
            fin.as_ref()
                .is_none_or(|f| rest.ends_with(&f.to_lowercase()))
        }),
        Filter::Unsupported => false,
    }
}

// ---- protocol session ----

pub struct Session {
    provider: Arc<Provider>,
    dir: Arc<Directory>,
    bound: Option<User>,
    peer: Option<String>,
}

pub enum Outcome {
    Reply(Vec<Vec<u8>>),
    /// Reply (if any) and close the connection.
    Close(Vec<Vec<u8>>),
}

fn result(op: u8, code: i64, diag: &str) -> Vec<u8> {
    tlv(
        op,
        &concat(&[
            enc_int(0x0A, code),
            octets(0x04, b""),
            octets(0x04, diag.as_bytes()),
        ]),
    )
}

fn message(id: i64, op: Vec<u8>) -> Vec<u8> {
    tlv(0x30, &concat(&[enc_int(0x02, id), op]))
}

impl Session {
    pub fn new(provider: Arc<Provider>, dir: Arc<Directory>) -> Session {
        Session {
            provider,
            dir,
            bound: None,
            peer: None,
        }
    }

    /// The rate-limit key of the connection's client address.
    pub fn with_peer(mut self, key: String) -> Session {
        self.peer = Some(key);
        self
    }

    /// Handles one complete message (a SEQUENCE).
    pub fn handle(&mut self, msg: &[u8]) -> Outcome {
        match self.handle_inner(msg) {
            Ok(o) => o,
            Err(_) => {
                // RFC 4511 4.1.1: notice of disconnection, then close.
                let notice = tlv(
                    0x78,
                    &concat(&[
                        enc_int(0x0A, PROTOCOL_ERROR),
                        octets(0x04, b""),
                        octets(0x04, b"malformed message"),
                        octets(0x8A, b"1.3.6.1.4.1.1466.20036"),
                    ]),
                );
                Outcome::Close(vec![message(0, notice)])
            }
        }
    }

    fn handle_inner(&mut self, msg: &[u8]) -> Result<Outcome, BerError> {
        let (env, rest) = parse(msg)?;
        if !rest.is_empty() || env.id != 0x30 {
            return Err(BerError::Invalid("envelope"));
        }
        let kids = children(env.content)?;
        if kids.len() < 2 || kids.len() > 3 || kids[0].id != 0x02 {
            return Err(BerError::Invalid("envelope fields"));
        }
        let id = int_value(kids[0].content)?;
        if !(0..=i32::MAX as i64).contains(&id) {
            return Err(BerError::Invalid("message id"));
        }
        let op = kids[1];
        let critical = match kids.get(2) {
            Some(c) if c.id == 0xA0 => children(c.content)?.iter().any(|ctl| {
                children(ctl.content)
                    .map(|f| f.iter().any(|x| x.id == 0x01 && x.content == [0xff]))
                    .unwrap_or(true)
            }),
            Some(_) => return Err(BerError::Invalid("controls")),
            None => false,
        };
        let reply =
            |ops: Vec<Vec<u8>>| Outcome::Reply(ops.into_iter().map(|o| message(id, o)).collect());
        Ok(match op.id {
            0x60 => reply(vec![self.bind(op)?]),
            0x42 => Outcome::Close(vec![]),
            0x50 => Outcome::Reply(vec![]), // abandon: nothing to answer
            0x63 => {
                if critical {
                    return Ok(reply(vec![result(
                        0x65,
                        UNAVAILABLE_CRITICAL_EXTENSION,
                        "critical controls are not supported",
                    )]));
                }
                reply(self.search(op)?)
            }
            0x77 => reply(vec![self.extended(op)?]),
            // modify, add, delete, modifyDN, compare: answer with the matching response type
            0x66 => reply(vec![result(
                0x67,
                UNWILLING_TO_PERFORM,
                "this directory is read-only",
            )]),
            0x68 => reply(vec![result(
                0x69,
                UNWILLING_TO_PERFORM,
                "this directory is read-only",
            )]),
            0x4A => reply(vec![result(
                0x6B,
                UNWILLING_TO_PERFORM,
                "this directory is read-only",
            )]),
            0x6C => reply(vec![result(
                0x6D,
                UNWILLING_TO_PERFORM,
                "this directory is read-only",
            )]),
            0x6E => reply(vec![result(
                0x6F,
                UNWILLING_TO_PERFORM,
                "compare is not supported",
            )]),
            _ => return Err(BerError::Invalid("unknown operation")),
        })
    }

    fn bind(&mut self, op: Tlv<'_>) -> Result<Vec<u8>, BerError> {
        let f = children(op.content)?;
        if f.len() != 3 || f[0].id != 0x02 {
            return Err(BerError::Invalid("bind request"));
        }
        // A failed or repeated bind always ends the previous authentication.
        self.bound = None;
        if int_value(f[0].content)? != 3 {
            return Ok(result(
                0x61,
                PROTOCOL_ERROR,
                "only LDAP version 3 is supported",
            ));
        }
        let name = utf8(f[1].content)?;
        match f[2].id {
            0x80 => {
                let password = f[2].content;
                if name.is_empty() && password.is_empty() {
                    return Ok(result(0x61, SUCCESS, "")); // anonymous
                }
                if password.is_empty() {
                    return Ok(result(
                        0x61,
                        UNWILLING_TO_PERFORM,
                        "unauthenticated bind is not allowed",
                    ));
                }
                let Some(username) = self.dir.username_from_dn(name) else {
                    if parse_dn(name).is_none() {
                        return Ok(result(0x61, INVALID_DN_SYNTAX, "invalid DN syntax"));
                    }
                    // run the same work as for a real user so timing does not tell
                    let _ = self.provider.authenticate_from(
                        "\u{0}unknown",
                        &String::from_utf8_lossy(password),
                        self.peer.as_deref(),
                    );
                    return Ok(result(0x61, INVALID_CREDENTIALS, "invalid credentials"));
                };
                match self.provider.authenticate_combined_from(
                    &username,
                    &String::from_utf8_lossy(password),
                    self.peer.as_deref(),
                ) {
                    Ok(u) => {
                        self.bound = Some(u);
                        Ok(result(0x61, SUCCESS, ""))
                    }
                    Err(AuthFailure::Invalid | AuthFailure::Locked | AuthFailure::NeedsCode(_)) => {
                        Ok(result(0x61, INVALID_CREDENTIALS, "invalid credentials"))
                    }
                }
            }
            0xA3 => Ok(result(
                0x61,
                AUTH_METHOD_NOT_SUPPORTED,
                "SASL is not supported",
            )),
            _ => Ok(result(
                0x61,
                PROTOCOL_ERROR,
                "unknown authentication choice",
            )),
        }
    }

    fn extended(&mut self, op: Tlv<'_>) -> Result<Vec<u8>, BerError> {
        let f = children(op.content)?;
        let oid = f
            .first()
            .filter(|x| x.id == 0x80)
            .ok_or(BerError::Invalid("extended request"))?;
        if utf8(oid.content)? == "1.3.6.1.4.1.4203.1.11.3" {
            let authz = match &self.bound {
                Some(u) => format!("dn:{}", self.dir.user_dn(&u.username)),
                None => String::new(),
            };
            return Ok(tlv(
                0x78,
                &concat(&[
                    enc_int(0x0A, SUCCESS),
                    octets(0x04, b""),
                    octets(0x04, b""),
                    octets(0x8B, authz.as_bytes()),
                ]),
            ));
        }
        Ok(result(
            0x78,
            UNWILLING_TO_PERFORM,
            "extended operation not supported (no StartTLS: use a trusted network)",
        ))
    }

    fn search(&mut self, op: Tlv<'_>) -> Result<Vec<Vec<u8>>, BerError> {
        let f = children(op.content)?;
        if f.len() != 8 {
            return Err(BerError::Invalid("search request"));
        }
        let base_s = utf8(f[0].content)?;
        let scope = int_value(f[1].content)?;
        let size_limit = int_value(f[3].content)?;
        let types_only = f[5].content == [0xff];
        let filter = parse_filter(f[6], 0)?;
        let requested: Vec<String> = children(f[7].content)?
            .iter()
            .map(|a| utf8(a.content).map(|s| s.to_string()))
            .collect::<Result<_, _>>()?;
        if !(0..=2).contains(&scope) || size_limit < 0 {
            return Err(BerError::Invalid("search parameters"));
        }
        let done = |code, diag: &str| vec![result(0x65, code, diag)];

        // Root DSE is readable by anyone.
        if base_s.is_empty() {
            if scope != 0 {
                return Ok(done(NO_SUCH_OBJECT, "only base scope on the root DSE"));
            }
            let e = self.dir.root_dse();
            let mut out = Vec::new();
            if eval(&filter, &e) {
                out.push(self.entry_message(&e, &requested, types_only));
            }
            out.push(result(0x65, SUCCESS, ""));
            return Ok(out);
        }
        let Some(viewer) = self.bound.clone() else {
            return Ok(done(INSUFFICIENT_ACCESS, "bind first"));
        };
        let Some(base) = parse_dn(base_s) else {
            return Ok(done(INVALID_DN_SYNTAX, "invalid DN syntax"));
        };
        let (entries, is_reader) = self.dir.visible(&self.provider, &viewer);
        if !self.dir.base_exists(&base, &entries, is_reader) {
            return Ok(done(NO_SUCH_OBJECT, "no such object"));
        }
        let limit = if size_limit == 0 {
            MAX_SEARCH_ENTRIES
        } else {
            (size_limit as usize).min(MAX_SEARCH_ENTRIES)
        };
        let mut out = Vec::new();
        let mut count = 0;
        let mut exceeded = false;
        for e in &entries {
            let Some(dn) = parse_dn(&e.dn) else { continue };
            let in_scope = match scope {
                0 => dn == base,
                1 => dn.len() == base.len() + 1 && dn[1..] == base[..],
                _ => dn.len() >= base.len() && dn[dn.len() - base.len()..] == base[..],
            };
            if !in_scope || !eval(&filter, e) {
                continue;
            }
            if count >= limit {
                exceeded = true;
                break;
            }
            count += 1;
            out.push(self.entry_message(e, &requested, types_only));
        }
        out.push(result(
            0x65,
            if exceeded {
                SIZE_LIMIT_EXCEEDED
            } else {
                SUCCESS
            },
            "",
        ));
        Ok(out)
    }

    fn entry_message(&self, e: &Entry, requested: &[String], types_only: bool) -> Vec<u8> {
        let all_user = requested.is_empty() || requested.iter().any(|r| r == "*");
        let operational = requested.iter().any(|r| r == "+");
        let wanted: HashSet<String> = requested.iter().map(|r| r.to_lowercase()).collect();
        let mut attrs = Vec::new();
        for (name, values) in &e.attrs {
            let lname = name.to_lowercase();
            let is_op = OPERATIONAL.contains(&lname.as_str());
            let include = wanted.contains(&lname) || (all_user && !is_op) || (operational && is_op);
            if !include || values.is_empty() {
                continue;
            }
            let vs: Vec<Vec<u8>> = if types_only {
                vec![]
            } else {
                values.iter().map(|v| octets(0x04, v.as_bytes())).collect()
            };
            attrs.push(tlv(
                0x30,
                &concat(&[octets(0x04, name.as_bytes()), tlv(0x31, &concat(&vs))]),
            ));
        }
        tlv(
            0x64,
            &concat(&[octets(0x04, e.dn.as_bytes()), tlv(0x30, &concat(&attrs))]),
        )
    }
}

// ---- TCP server ----

use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

const MAX_CONNECTIONS: usize = 256;
const IDLE_TIMEOUT: Duration = Duration::from_secs(300);
const FIRST_MESSAGE_TIMEOUT: Duration = Duration::from_secs(30);

/// TLS for LDAPS (implicit TLS on the listener) from PEM files.
pub fn tls_acceptor(cert: &str, key: &str) -> Result<tokio_rustls::TlsAcceptor, String> {
    use rustls_pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let certs = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("cannot read {cert}: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{cert}: {e}"))?;
    if certs.is_empty() {
        return Err(format!("{cert}: no certificate found"));
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("cannot read {key}: {e}"))?;
    let cfg = tokio_rustls::rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("certificate and key do not fit: {e}"))?;
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(cfg)))
}

pub async fn serve(
    listener: TcpListener,
    provider: Arc<Provider>,
    dir: Arc<Directory>,
    tls: Option<tokio_rustls::TlsAcceptor>,
) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut shutdown = Box::pin(tokio::signal::ctrl_c());
    loop {
        let (stream, peer) = tokio::select! {
            r = listener.accept() => match r { Ok(x) => x, Err(_) => continue },
            _ = &mut shutdown => return,
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue; // full: drop the connection
        };
        let (provider, dir) = (provider.clone(), dir.clone());
        let tls = tls.clone();
        tokio::spawn(async move {
            let session = Session::new(provider, dir).with_peer(crate::server::rate_key(peer.ip()));
            match tls {
                None => connection(stream, session).await,
                Some(acceptor) => {
                    // a client that never finishes the handshake must not hold a slot
                    if let Ok(Ok(stream)) =
                        tokio::time::timeout(FIRST_MESSAGE_TIMEOUT, acceptor.accept(stream)).await
                    {
                        connection(stream, session).await;
                    }
                }
            }
            drop(permit);
        });
    }
}

async fn connection<S: AsyncReadExt + AsyncWriteExt + Unpin>(mut stream: S, mut session: Session) {
    let mut buf: Vec<u8> = Vec::new();
    let mut first = true;
    let mut chunk = [0u8; 8192];
    loop {
        // complete message in the buffer?
        let total = match frame_len(&buf) {
            Ok(t) => t,
            Err(_) => {
                let _ = stream.write_all(&session_notice()).await;
                return;
            }
        };
        match total {
            Some(n) if n > MAX_MESSAGE => {
                let _ = stream.write_all(&session_notice()).await;
                return;
            }
            Some(n) if buf.len() >= n => {
                let msg: Vec<u8> = buf.drain(..n).collect();
                first = false;
                let joined = tokio::task::spawn_blocking(move || {
                    let o = session.handle(&msg);
                    (session, o)
                })
                .await;
                let Ok((s, outcome)) = joined else { return };
                session = s;
                let (replies, close) = match outcome {
                    Outcome::Reply(r) => (r, false),
                    Outcome::Close(r) => (r, true),
                };
                for r in replies {
                    if stream.write_all(&r).await.is_err() {
                        return;
                    }
                }
                if close {
                    return;
                }
                continue;
            }
            _ => {}
        }
        let limit = if first {
            FIRST_MESSAGE_TIMEOUT
        } else {
            IDLE_TIMEOUT
        };
        match tokio::time::timeout(limit, stream.read(&mut chunk)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

fn session_notice() -> Vec<u8> {
    message(
        0,
        tlv(
            0x78,
            &concat(&[
                enc_int(0x0A, PROTOCOL_ERROR),
                octets(0x04, b""),
                octets(0x04, b"malformed message"),
                octets(0x8A, b"1.3.6.1.4.1.1466.20036"),
            ]),
        ),
    )
}
