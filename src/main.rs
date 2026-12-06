use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::Arc;
use tebekey::oidc::Provider;
use tebekey::store::{Client, Db};
use tebekey::util::*;
use tebekey::{auth, server};

/// Audit rows kept in the database (the stderr log is not trimmed by us).
const AUDIT_KEEP: i64 = 100_000;

const USAGE: &str = "usage:
  tebekey serve --issuer URL [--data DIR] [--listen ADDR] [--trusted-proxies IP,IP]
        [--admin-group NAME | --no-admin-ui] [--metrics-token-file FILE] [--access-ttl 1h] [--session-ttl 8h] [--refresh-ttl 30d] [--refresh-max-age 90d] [--ldap-listen ADDR --ldap-base DN [--ldap-readers GROUP] [--ldap-tls-cert PEM --ldap-tls-key PEM]]
  tebekey user add USERNAME [--email E] [--name N]    (password is read from stdin)
  tebekey user passwd USERNAME      (new password from stdin; ends the user's sessions and tokens)
  tebekey user disable|enable USERNAME
  tebekey user totp enable|disable USERNAME   (enable prints the secret and otpauth:// URI once; LDAP then needs password+code)
  tebekey user attr type NAME [string|int|bool]   (value type of an attribute; int and bool become JSON numbers/booleans in OIDC and xs:integer/xs:boolean in SAML)
  tebekey user attr set USERNAME NAME VALUE [VALUE...] | unset USERNAME NAME | list USERNAME   (custom attributes, released over SAML and LDAP)
  tebekey user list
  tebekey user export               (JSON on stdout: users with password hashes, e-mail, name, disabled flag and groups; not TOTP or passkeys)
  tebekey user import FILE          (the same JSON; per user `password` or an argon2 `password_hash`; existing names are skipped)
  tebekey group add NAME
  tebekey group member add|remove GROUP USERNAME
  tebekey client add ID --redirect URI [--redirect URI...] [--post-logout URI...] [--name N] [--public]
  tebekey client list
  tebekey saml sp add ENTITY_ID --acs URL [--acs URL...] | --metadata FILE   [--name N] [--name-id persistent|email|username] [--sign assertion|response|both]
  tebekey saml key list|rotate [--delay 3d]|prune --issuer URL   (SAML signing key rotation: the new certificate is published at once and signs after the delay)
  tebekey saml sp attrs ENTITY_ID [NAME... | *]   (custom attributes this service provider receives; none by default)
  tebekey client attrs CLIENT_ID [NAME...]        (custom attributes put in this client's ID token and userinfo, with scope profile)
  tebekey ldap attrs [NAME... | *]                 (custom attributes visible over LDAP; none by default)
  tebekey saml sp list              (the IdP metadata is served at <issuer>/saml/metadata)
  tebekey backup FILE               (consistent copy, safe while the server runs; refuses to overwrite)
  tebekey restore FILE [--force]    (stop the server first; checks the file; keeps the old data as tebekey.db.before-restore)
  tebekey master-key generate       (prints a new key; keep it OUTSIDE the data directory and its backups)
  tebekey encrypt-secrets           (encrypts signing keys and TOTP secrets already stored in the clear; needs the master key)
  tebekey key rotate                (new signing key; published now, signs after 10 minutes)
master key (optional, recommended): --master-key-file PATH (mode 600) or env TEBEKEY_MASTER_KEY, for every command
token lifetimes (shown with their defaults): access 1h, web session 8h, refresh token 30d idle, refresh chain 90d from sign-in
defaults: --data ./tebekey-data   --listen 127.0.0.1:8080   --ldap-readers ldap-readers
LDAP is read-only. Without --ldap-tls-cert/--ldap-tls-key the listener is plain text (bind it to loopback or a trusted network); with them it speaks LDAPS (TLS from the first byte; no StartTLS).";

fn die(msg: &str) -> ! {
    eprintln!("tebekey: {msg}");
    std::process::exit(2)
}

struct Opts {
    positional: Vec<String>,
    named: Vec<(String, Option<String>)>,
}

impl Opts {
    fn parse(args: &[String], flags: &[&str]) -> Opts {
        let (mut positional, mut named) = (vec![], vec![]);
        let mut i = 0;
        while i < args.len() {
            if let Some(n) = args[i].strip_prefix("--") {
                if flags.contains(&n) {
                    named.push((n.to_string(), None));
                } else {
                    i += 1;
                    let v = args
                        .get(i)
                        .filter(|v| !v.starts_with("--"))
                        .unwrap_or_else(|| die(&format!("--{n} needs a value")));
                    named.push((n.to_string(), Some(v.clone())));
                }
            } else {
                positional.push(args[i].clone());
            }
            i += 1;
        }
        Opts { positional, named }
    }
    fn get(&self, n: &str) -> Option<&str> {
        self.named
            .iter()
            .find(|(k, _)| k == n)
            .and_then(|(_, v)| v.as_deref())
    }
    fn all(&self, n: &str) -> Vec<String> {
        self.named
            .iter()
            .filter(|(k, _)| k == n)
            .filter_map(|(_, v)| v.clone())
            .collect()
    }
    fn flag(&self, n: &str) -> bool {
        self.named.iter().any(|(k, _)| k == n)
    }
}

fn master_key(o: &Opts) -> Option<tebekey::vault::Vault> {
    let text = match o.get("master-key-file") {
        Some(f) => {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(f)
                .unwrap_or_else(|e| die(&format!("cannot read {f}: {e}")))
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                die(&format!(
                    "{f} is readable by other users (mode {:o}); run: chmod 600 {f}",
                    mode & 0o777
                ));
            }
            std::fs::read_to_string(f).unwrap_or_else(|e| die(&format!("cannot read {f}: {e}")))
        }
        None => std::env::var("TEBEKEY_MASTER_KEY").ok()?,
    };
    Some(tebekey::vault::Vault::from_encoded(&text).unwrap_or_else(|e| die(&e)))
}

fn open_db(o: &Opts) -> Db {
    let dir = PathBuf::from(o.get("data").unwrap_or("./tebekey-data"));
    std::fs::create_dir_all(&dir)
        .unwrap_or_else(|e| die(&format!("cannot create {}: {e}", dir.display())));
    let db = Db::open(&dir.join("tebekey.db")).unwrap_or_else(|e| die(&e));
    match master_key(o) {
        Some(v) => db.with_vault(v),
        None => db,
    }
}

fn read_password() -> String {
    let mut pw = String::new();
    std::io::stdin().lock().read_line(&mut pw).ok();
    let pw = pw.trim_end_matches(['\n', '\r']).to_string();
    if pw.chars().count() < 8 {
        die("password must be at least 8 characters (read from stdin)");
    }
    pw
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else { die(USAGE) };
    let rest = &args[1..];
    match cmd.as_str() {
        "serve" => {
            let o = Opts::parse(rest, &["no-admin-ui"]);
            let issuer = o
                .get("issuer")
                .unwrap_or_else(|| die("--issuer is required (the public URL clients use)"));
            let db = open_db(&o);
            let mut provider = Provider::new(db, issuer).unwrap_or_else(|e| die(&e));
            if let Some(list) = o.get("trusted-proxies") {
                provider.trusted_proxies = list
                    .split(',')
                    .map(|s| {
                        s.trim().parse().unwrap_or_else(|_| {
                            die(&format!("--trusted-proxies: {s:?} is not an IP address"))
                        })
                    })
                    .collect();
            }
            for (opt, slot) in [
                ("access-ttl", &mut provider.lifetimes.access),
                ("session-ttl", &mut provider.lifetimes.session),
                ("refresh-ttl", &mut provider.lifetimes.refresh),
                ("refresh-max-age", &mut provider.lifetimes.refresh_max_age),
            ] {
                if let Some(v) = o.get(opt) {
                    *slot = parse_duration(v).unwrap_or_else(|e| die(&format!("--{opt}: {e}")));
                }
            }
            if let Some(f) = o.get("metrics-token-file") {
                let t = std::fs::read_to_string(f)
                    .unwrap_or_else(|e| die(&format!("cannot read {f}: {e}")));
                let t = t.trim().to_string();
                if t.len() < 16 {
                    die("--metrics-token-file: the token must be at least 16 characters");
                }
                provider.metrics_token = Some(t);
            }
            if o.flag("no-admin-ui") {
                provider.admin_group = None;
            } else if let Some(g) = o.get("admin-group") {
                if !tebekey::store::valid_username(g) {
                    die("--admin-group: use lower-case letters, digits and . _ - @");
                }
                provider.admin_group = Some(g.to_string());
            }
            provider.lifetimes.validate().unwrap_or_else(|e| die(&e));
            let provider = Arc::new(provider);
            #[cfg(feature = "saml")]
            if !provider.db.list_sps().unwrap_or_default().is_empty() {
                provider.ensure_saml_identity().unwrap_or_else(|e| die(&e));
            }
            let addr = o.get("listen").unwrap_or("127.0.0.1:8080").to_string();
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async {
                let l = tokio::net::TcpListener::bind(&addr)
                    .await
                    .unwrap_or_else(|e| die(&format!("cannot listen on {addr}: {e}")));
                eprintln!("tebekey: issuer {issuer}, listening on {addr}");
                let p = provider.clone();
                let p2 = provider.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                        let p = p2.clone();
                        let _ = tokio::task::spawn_blocking(move || p.reload_keys()).await;
                    }
                });
                tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(std::time::Duration::from_secs(600)).await;
                        let p = p.clone();
                        let _ = tokio::task::spawn_blocking(move || {
                            let _ = p.db.purge_expired(p.now());
                            let _ = p.db.audit_trim(AUDIT_KEEP);
                        })
                        .await;
                    }
                });
                #[cfg(feature = "ldap")]
                if let Some(laddr) = o.get("ldap-listen") {
                    let base = o.get("ldap-base").unwrap_or_else(|| {
                        die("--ldap-listen needs --ldap-base (example: dc=example,dc=com)")
                    });
                    let dir = Arc::new(
                        tebekey::ldap::Directory::new(
                            base,
                            o.get("ldap-readers").unwrap_or("ldap-readers"),
                        )
                        .unwrap_or_else(|e| die(&e)),
                    );
                    let ll = tokio::net::TcpListener::bind(laddr)
                        .await
                        .unwrap_or_else(|e| die(&format!("cannot listen on {laddr}: {e}")));
                    let tls = match (o.get("ldap-tls-cert"), o.get("ldap-tls-key")) {
                        (Some(c), Some(k)) => {
                            Some(tebekey::ldap::tls_acceptor(c, k).unwrap_or_else(|e| die(&e)))
                        }
                        (None, None) => None,
                        _ => die("--ldap-tls-cert and --ldap-tls-key go together"),
                    };
                    eprintln!(
                        "tebekey: LDAP{} (read-only) on {laddr}, base {base}",
                        if tls.is_some() { "S (TLS)" } else { "" }
                    );
                    tokio::spawn(tebekey::ldap::serve(ll, provider.clone(), dir, tls));
                }
                server::serve(l, provider).await;
            });
        }
        "user" => {
            let sub = rest
                .first()
                .map(String::as_str)
                .unwrap_or_else(|| die(USAGE));
            let o = Opts::parse(&rest[1..], &[]);
            let name = o.positional.first();
            let need = || name.unwrap_or_else(|| die(USAGE));
            match sub {
                "add" => {
                    let name = need();
                    let hash = auth::hash_password(&read_password()).unwrap_or_else(|e| die(&e));
                    let id = random_token()[..22].to_string();
                    open_db(&o)
                        .create_user(&id, name, &hash, o.get("email"), o.get("name"), now())
                        .unwrap_or_else(|e| die(&e));
                    println!("user {name} created (sub {id})");
                }
                "passwd" => {
                    let hash = auth::hash_password(&read_password()).unwrap_or_else(|e| die(&e));
                    if !open_db(&o)
                        .set_password(need(), &hash)
                        .unwrap_or_else(|e| die(&e))
                    {
                        die("no such user");
                    }
                    println!("password changed; sessions and tokens of {} ended", need());
                }
                "disable" | "enable" => {
                    if !open_db(&o)
                        .set_disabled(need(), sub == "disable")
                        .unwrap_or_else(|e| die(&e))
                    {
                        die("no such user");
                    }
                    println!("user {} {}d", need(), sub);
                }
                "totp" => {
                    let action = o
                        .positional
                        .first()
                        .map(String::as_str)
                        .unwrap_or_else(|| die(USAGE));
                    let user = o.positional.get(1).unwrap_or_else(|| die(USAGE));
                    let db = open_db(&o);
                    match action {
                        "enable" => {
                            let mut secret = random_bytes::<20>();
                            while secret.starts_with(tebekey::vault::MARKER) {
                                secret = random_bytes::<20>(); // never look like an encrypted value
                            }
                            if !db
                                .set_totp(user, &secret, now())
                                .unwrap_or_else(|e| die(&e))
                            {
                                die("no such user");
                            }
                            println!(
                                "TOTP enabled for {user}. Add it to an authenticator app now; the secret is not shown again."
                            );
                            println!("secret: {}", tebekey::totp::base32(&secret));
                            println!(
                                "uri:    {}",
                                tebekey::totp::otpauth_uri("Tebekey", user, &secret)
                            );
                        }
                        "disable" => {
                            if !db.remove_totp(user).unwrap_or_else(|e| die(&e)) {
                                die("TOTP was not enabled for that user");
                            }
                            println!("TOTP disabled for {user}");
                        }
                        _ => die(USAGE),
                    }
                }
                "attr" => {
                    let action = o
                        .positional
                        .first()
                        .map(String::as_str)
                        .unwrap_or_else(|| die(USAGE));
                    if action == "type" {
                        let name = o.positional.get(1).unwrap_or_else(|| die(USAGE));
                        let db = open_db(&o);
                        match o.positional.get(2) {
                            Some(ty) => {
                                db.set_attr_type(name, ty).unwrap_or_else(|e| die(&e));
                                println!("{name}: type {ty}");
                            }
                            None => println!("{name}: type {}", db.attr_type(name)),
                        }
                        return;
                    }
                    let user = o.positional.get(1).unwrap_or_else(|| die(USAGE));
                    let db = open_db(&o);
                    match action {
                        "set" => {
                            let attr = o.positional.get(2).unwrap_or_else(|| die(USAGE));
                            let values: Vec<String> = o.positional[3..].to_vec();
                            if !db
                                .set_user_attr(user, attr, &values)
                                .unwrap_or_else(|e| die(&e))
                            {
                                die("no such user");
                            }
                            println!("{user}: {attr} = {}", values.join(", "));
                        }
                        "unset" => {
                            let attr = o.positional.get(2).unwrap_or_else(|| die(USAGE));
                            if !db.unset_user_attr(user, attr).unwrap_or_else(|e| die(&e)) {
                                die("that user has no such attribute");
                            }
                            println!("{user}: {attr} removed");
                        }
                        "list" => {
                            let u = db
                                .list_users()
                                .unwrap_or_else(|e| die(&e))
                                .into_iter()
                                .find(|u| u.username == *user)
                                .unwrap_or_else(|| die("no such user"));
                            for (n, v) in db.user_attrs(&u.id).unwrap_or_else(|e| die(&e)) {
                                println!("{n}\t{}", v.join(", "));
                            }
                        }
                        _ => die(USAGE),
                    }
                }
                "export" => {
                    let db = open_db(&o);
                    let users = db.list_users().unwrap_or_else(|e| die(&e));
                    let groups = db.list_groups().unwrap_or_else(|e| die(&e));
                    let list: Vec<serde_json::Value> = users
                        .iter()
                        .map(|u| {
                            let g: Vec<&str> = groups
                                .iter()
                                .filter(|(_, ids)| ids.contains(&u.id))
                                .map(|(n, _)| n.as_str())
                                .collect();
                            serde_json::json!({
                                "username": u.username, "password_hash": u.password_hash,
                                "email": u.email, "name": u.name, "disabled": u.disabled, "groups": g,
                            })
                        })
                        .collect();
                    let all: Vec<&str> = groups.iter().map(|(n, _)| n.as_str()).collect();
                    let attrs = db.all_user_attrs().unwrap_or_else(|e| die(&e));
                    let list: Vec<serde_json::Value> = list
                        .into_iter()
                        .zip(users.iter())
                        .map(|(mut v, u)| {
                            let m: serde_json::Map<String, serde_json::Value> = attrs
                                .get(&u.id)
                                .into_iter()
                                .flatten()
                                .map(|(n, vals)| (n.clone(), serde_json::json!(vals)))
                                .collect();
                            if !m.is_empty() {
                                v["attributes"] = serde_json::Value::Object(m);
                            }
                            v
                        })
                        .collect();
                    println!(
                        "{}",
                        serde_json::to_string_pretty(
                            &serde_json::json!({"users": list, "groups": all})
                        )
                        .unwrap()
                    );
                }
                "import" => {
                    let file = need();
                    let text = std::fs::read_to_string(file)
                        .unwrap_or_else(|e| die(&format!("cannot read {file}: {e}")));
                    let doc: serde_json::Value = serde_json::from_str(&text)
                        .unwrap_or_else(|e| die(&format!("{file}: not JSON: {e}")));
                    let users = doc
                        .get("users")
                        .and_then(|v| v.as_array())
                        .unwrap_or_else(|| die("expected {\"users\": [...]}"));
                    // check everything first so a typo does not leave a half-done import
                    let mut plan = vec![];
                    for (i, u) in users.iter().enumerate() {
                        let str_of = |k: &str| u.get(k).and_then(|v| v.as_str());
                        let Some(name) = str_of("username") else {
                            die(&format!("user #{i}: username is missing"))
                        };
                        let hash = match (str_of("password"), str_of("password_hash")) {
                            (Some(p), None) if !p.is_empty() => {
                                auth::hash_password(p).unwrap_or_else(|e| die(&e))
                            }
                            (None, Some(h)) if auth::is_argon2_hash(h) => h.to_string(),
                            _ => die(&format!(
                                "{name}: give exactly one of `password` or `password_hash` (an argon2 hash; other schemes cannot be verified)"
                            )),
                        };
                        let groups: Vec<String> = u
                            .get("groups")
                            .and_then(|v| v.as_array())
                            .map(|a| {
                                a.iter()
                                    .filter_map(|g| g.as_str().map(String::from))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let mut attrs: Vec<(String, Vec<String>)> = vec![];
                        if let Some(m) = u.get("attributes").and_then(|v| v.as_object()) {
                            for (an, av) in m {
                                let vals: Vec<String> = av
                                    .as_array()
                                    .map(|a| {
                                        a.iter()
                                            .filter_map(|x| x.as_str().map(String::from))
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                if !tebekey::store::valid_attr_name(an) || vals.is_empty() {
                                    die(&format!(
                                        "{name}: bad attribute {an:?} (a name that is not reserved, and a list of strings)"
                                    ));
                                }
                                attrs.push((an.clone(), vals));
                            }
                        }
                        plan.push((
                            name.to_string(),
                            hash,
                            str_of("email").map(String::from),
                            str_of("name").map(String::from),
                            u.get("disabled").and_then(|v| v.as_bool()).unwrap_or(false),
                            groups,
                            attrs,
                        ));
                    }
                    let db = open_db(&o);
                    let (mut added, mut skipped) = (0, 0);
                    for (name, hash, email, full, disabled, groups, attrs) in plan {
                        let id = random_token()[..22].to_string();
                        if db
                            .create_user(
                                &id,
                                &name,
                                &hash,
                                email.as_deref(),
                                full.as_deref(),
                                now(),
                            )
                            .is_err()
                        {
                            eprintln!("skipped {name}: already exists or invalid");
                            skipped += 1;
                            continue;
                        }
                        if disabled {
                            let _ = db.set_disabled(&name, true);
                        }
                        for g in groups {
                            if !db.group_exists(&g).unwrap_or(false) {
                                let _ = db.create_group(&g, now());
                            }
                            db.add_member(&g, &name).unwrap_or_else(|e| die(&e));
                        }
                        for (an, av) in attrs {
                            db.set_user_attr(&name, &an, &av)
                                .unwrap_or_else(|e| die(&e));
                        }
                        added += 1;
                    }
                    println!("{added} user(s) imported, {skipped} skipped");
                }
                "list" => {
                    for u in open_db(&o).list_users().unwrap_or_else(|e| die(&e)) {
                        println!(
                            "{}\t{}\t{}{}",
                            u.username,
                            u.id,
                            u.email.unwrap_or_default(),
                            if u.disabled { "\t(disabled)" } else { "" }
                        );
                    }
                }
                _ => die(USAGE),
            }
        }
        "group" => {
            let sub = rest
                .first()
                .map(String::as_str)
                .unwrap_or_else(|| die(USAGE));
            match sub {
                "add" => {
                    let o = Opts::parse(&rest[1..], &[]);
                    let g = o.positional.first().unwrap_or_else(|| die(USAGE));
                    open_db(&o)
                        .create_group(g, now())
                        .unwrap_or_else(|e| die(&e));
                    println!("group {g} created");
                }
                "member" => {
                    let action = rest
                        .get(1)
                        .map(String::as_str)
                        .unwrap_or_else(|| die(USAGE));
                    let o = Opts::parse(rest.get(2..).unwrap_or(&[]), &[]);
                    let (Some(g), Some(u)) = (o.positional.first(), o.positional.get(1)) else {
                        die(USAGE)
                    };
                    let db = open_db(&o);
                    match action {
                        "add" => db.add_member(g, u).unwrap_or_else(|e| die(&e)),
                        "remove" => {
                            if !db.remove_member(g, u).unwrap_or_else(|e| die(&e)) {
                                die("not a member");
                            }
                        }
                        _ => die(USAGE),
                    }
                    println!("ok");
                }
                _ => die(USAGE),
            }
        }
        #[cfg(feature = "saml")]
        "saml" if rest.first().map(String::as_str) == Some("key") => {
            let sub = rest
                .get(1)
                .map(String::as_str)
                .unwrap_or_else(|| die(USAGE));
            let o = Opts::parse(rest.get(2..).unwrap_or(&[]), &[]);
            let issuer = o
                .get("issuer")
                .unwrap_or_else(|| die("--issuer is required (the same URL the server uses)"));
            let p = Provider::new(open_db(&o), issuer).unwrap_or_else(|e| die(&e));
            match sub {
                "list" => {
                    p.ensure_saml_identity().unwrap_or_else(|e| die(&e));
                    for l in p.saml_key_report().unwrap_or_else(|e| die(&e)) {
                        println!("{l}");
                    }
                }
                "rotate" => {
                    let delay = o
                        .get("delay")
                        .map(|v| {
                            parse_duration(v).unwrap_or_else(|e| die(&format!("--delay: {e}")))
                        })
                        .unwrap_or(3 * 86_400);
                    let id = p.rotate_saml_key(delay).unwrap_or_else(|e| die(&e));
                    println!(
                        "new SAML key {id}: published in the metadata now, signs after {delay} s. Service providers must load the new metadata (or certificate) before then. Run `saml key prune` afterwards."
                    );
                }
                "prune" => {
                    let n = p.prune_saml_keys().unwrap_or_else(|e| die(&e));
                    println!("removed {n} superseded key(s)");
                }
                _ => die(USAGE),
            }
        }
        #[cfg(feature = "saml")]
        "saml" if rest.first().map(String::as_str) == Some("sp") => {
            let sub = rest
                .get(1)
                .map(String::as_str)
                .unwrap_or_else(|| die(USAGE));
            let o = Opts::parse(rest.get(2..).unwrap_or(&[]), &[]);
            match sub {
                "add" => {
                    let (entity, acs) = match o.get("metadata") {
                        Some(f) => {
                            let xml = std::fs::read_to_string(f)
                                .unwrap_or_else(|e| die(&format!("cannot read {f}: {e}")));
                            tebekey::saml::parse_sp_metadata(&xml)
                                .unwrap_or_else(|e| die(&format!("metadata: {e}")))
                        }
                        None => (
                            o.positional.first().unwrap_or_else(|| die(USAGE)).clone(),
                            o.all("acs"),
                        ),
                    };
                    if acs.is_empty() {
                        die("at least one --acs URL (or --metadata) is required");
                    }
                    if let Some(bad) = acs.iter().find(|u| !tebekey::util::valid_redirect(u)) {
                        die(&format!(
                            "invalid ACS URL {bad:?} (absolute, no fragment, https unless loopback)"
                        ));
                    }
                    let name_id = o.get("name-id").unwrap_or("persistent");
                    let sign = o.get("sign").unwrap_or("assertion");
                    if !["persistent", "email", "username"].contains(&name_id)
                        || !["assertion", "response", "both"].contains(&sign)
                    {
                        die(
                            "--name-id: persistent|email|username, --sign: assertion|response|both",
                        );
                    }
                    let sp = tebekey::store::ServiceProvider {
                        entity_id: entity.clone(),
                        name: o.get("name").unwrap_or(&entity).to_string(),
                        acs_urls: acs,
                        name_id: name_id.into(),
                        sign: sign.into(),
                    };
                    let db = open_db(&o);
                    db.create_sp(&sp, now()).unwrap_or_else(|e| die(&e));
                    if let Some(f) = o.get("metadata")
                        && let Ok(xml) = std::fs::read_to_string(f)
                        && let Ok(Some((url, certs))) = tebekey::saml::parse_sp_slo(&xml)
                    {
                        db.set_sp_slo(&entity, &url, &certs)
                            .unwrap_or_else(|e| die(&e));
                        println!("single logout enabled: {url}");
                    }
                    println!(
                        "service provider {entity} added; give it the IdP metadata from <issuer>/saml/metadata"
                    );
                }
                "attrs" => {
                    let entity = o.positional.first().unwrap_or_else(|| die(USAGE));
                    let db = open_db(&o);
                    if db.sp(entity).unwrap_or_else(|e| die(&e)).is_none() {
                        die("no such service provider");
                    }
                    let names: Vec<String> = o.positional[1..].to_vec();
                    db.set_release_list("saml", entity, &names)
                        .unwrap_or_else(|e| die(&e));
                    println!(
                        "{entity} receives: {}",
                        if names.is_empty() {
                            "no custom attributes".into()
                        } else {
                            names.join(", ")
                        }
                    );
                }
                "list" => {
                    for e in open_db(&o).list_sps().unwrap_or_else(|e| die(&e)) {
                        println!("{e}");
                    }
                }
                _ => die(USAGE),
            }
        }
        "master-key" if rest.first().map(String::as_str) == Some("generate") => {
            println!("{}", tebekey::vault::Vault::generate_encoded());
            eprintln!(
                "Store this key in a file with mode 600 outside the data directory, then run `tebekey encrypt-secrets --master-key-file FILE` once."
            );
        }
        "encrypt-secrets" => {
            let o = Opts::parse(rest, &[]);
            if master_key(&o).is_none() {
                die("give the master key with --master-key-file PATH or TEBEKEY_MASTER_KEY");
            }
            let n = open_db(&o).encrypt_secrets().unwrap_or_else(|e| die(&e));
            println!("{n} secret(s) encrypted; every later command needs the same master key");
        }
        "backup" => {
            let o = Opts::parse(rest, &[]);
            let f = o.positional.first().unwrap_or_else(|| die(USAGE));
            open_db(&o)
                .backup_to(std::path::Path::new(f))
                .unwrap_or_else(|e| die(&e));
            println!("backup written to {f}");
        }
        "restore" => {
            let o = Opts::parse(rest, &["force"]);
            let f = o.positional.first().unwrap_or_else(|| die(USAGE));
            let v = Db::verify_file(std::path::Path::new(f))
                .unwrap_or_else(|e| die(&format!("{f}: {e}")));
            let dir = PathBuf::from(o.get("data").unwrap_or("./tebekey-data"));
            std::fs::create_dir_all(&dir).unwrap_or_else(|e| die(&e.to_string()));
            let live = dir.join("tebekey.db");
            if live.exists() {
                if !o.flag("force") {
                    die(
                        "data already exists in the data directory; add --force to replace it (the old file is kept)",
                    );
                }
                let keep = dir.join("tebekey.db.before-restore");
                std::fs::rename(&live, &keep)
                    .unwrap_or_else(|e| die(&format!("cannot keep the old data: {e}")));
                for ext in ["-wal", "-shm"] {
                    let _ = std::fs::remove_file(dir.join(format!("tebekey.db{ext}")));
                }
            }
            std::fs::copy(f, &live).unwrap_or_else(|e| die(&format!("cannot copy: {e}")));
            // opening runs any pending migrations, proving the restored file is usable
            Db::open(&live).unwrap_or_else(|e| die(&format!("restored file does not open: {e}")));
            println!("restored from {f} (schema {v})");
        }
        "key" if rest.first().map(String::as_str) == Some("rotate") => {
            let o = Opts::parse(&rest[1..], &[]);
            let kid = Provider::rotate_key(&open_db(&o)).unwrap_or_else(|e| die(&e));
            println!(
                "new signing key {kid}; a running server picks it up within a minute and starts signing with it after 10 minutes"
            );
        }
        "client" if rest.first().map(String::as_str) == Some("list") => {
            for c in open_db(&Opts::parse(&rest[1..], &[]))
                .list_clients()
                .unwrap_or_else(|e| die(&e))
            {
                println!("{c}");
            }
        }
        "ldap" if rest.first().map(String::as_str) == Some("attrs") => {
            let o = Opts::parse(&rest[1..], &[]);
            let db = open_db(&o);
            let names: Vec<String> = o.positional.clone();
            db.set_release_list("ldap", "ldap", &names)
                .unwrap_or_else(|e| die(&e));
            println!(
                "LDAP shows: {}",
                if names.is_empty() {
                    "no custom attributes".into()
                } else {
                    names.join(", ")
                }
            );
        }
        "client" if rest.first().map(String::as_str) == Some("attrs") => {
            let o = Opts::parse(&rest[1..], &[]);
            let id = o.positional.first().unwrap_or_else(|| die(USAGE));
            let db = open_db(&o);
            if db.client(id).unwrap_or_else(|e| die(&e)).is_none() {
                die("no such client");
            }
            let names: Vec<String> = o.positional[1..].to_vec();
            db.set_release_list("oidc", id, &names)
                .unwrap_or_else(|e| die(&e));
            println!(
                "{id} receives: {}",
                if names.is_empty() {
                    "no custom attributes".into()
                } else {
                    names.join(", ")
                }
            );
        }
        "client" if rest.first().map(String::as_str) == Some("add") => {
            let o = Opts::parse(&rest[1..], &["public"]);
            let id = o.positional.first().unwrap_or_else(|| die(USAGE)).clone();
            let uris = o.all("redirect");
            if uris.is_empty() {
                die("at least one --redirect is required");
            }
            let logout_uris = o.all("post-logout");
            if let Some(bad) = uris
                .iter()
                .chain(&logout_uris)
                .find(|u| !tebekey::util::valid_redirect(u))
            {
                die(&format!(
                    "invalid redirect URI {bad:?} (absolute, no fragment, https unless loopback)"
                ));
            }
            let secret = (!o.flag("public")).then(random_token);
            let c = Client {
                client_id: id.clone(),
                secret_hash: secret.as_deref().map(token_hash),
                name: o.get("name").unwrap_or(&id).to_string(),
                redirect_uris: uris,
                post_logout_uris: logout_uris,
            };
            open_db(&o)
                .create_client(&c, now())
                .unwrap_or_else(|e| die(&e));
            println!("client {id} created");
            match secret {
                Some(s) => println!("client_secret: {s}   (shown once)"),
                None => println!("public client: PKCE required, no secret"),
            }
            let _ = std::io::stdout().flush();
        }
        _ => die(USAGE),
    }
}
