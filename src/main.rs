use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::Arc;
use wicket::oidc::Provider;
use wicket::store::{Client, Db};
use wicket::util::*;
use wicket::{auth, server};

const USAGE: &str = "usage:
  wicket serve --issuer URL [--data DIR] [--listen ADDR]
  wicket user add USERNAME [--email E] [--name N]    (password is read from stdin)
  wicket client add ID --redirect URI [--redirect URI...] [--name N] [--public]
defaults: --data ./wicket-data   --listen 127.0.0.1:8080";

fn die(msg: &str) -> ! {
    eprintln!("wicket: {msg}");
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
                    let v = args.get(i).filter(|v| !v.starts_with("--")).unwrap_or_else(|| die(&format!("--{n} needs a value")));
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
        self.named.iter().find(|(k, _)| k == n).and_then(|(_, v)| v.as_deref())
    }
    fn all(&self, n: &str) -> Vec<String> {
        self.named.iter().filter(|(k, _)| k == n).filter_map(|(_, v)| v.clone()).collect()
    }
    fn flag(&self, n: &str) -> bool {
        self.named.iter().any(|(k, _)| k == n)
    }
}

fn open_db(o: &Opts) -> Db {
    let dir = PathBuf::from(o.get("data").unwrap_or("./wicket-data"));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| die(&format!("cannot create {}: {e}", dir.display())));
    Db::open(&dir.join("wicket.db")).unwrap_or_else(|e| die(&e))
}

/// Redirect URIs: absolute, no fragment; plain http only for loopback.
fn valid_redirect(u: &str) -> bool {
    let Some((scheme, rest)) = u.split_once("://") else { return false };
    if u.contains('#') || rest.is_empty() || rest.starts_with('/') || u.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    match scheme {
        "https" => true,
        "http" => {
            let host = rest.split(['/', '?', ':']).next().unwrap_or("");
            host == "localhost" || host == "127.0.0.1" || rest.starts_with("[::1]")
        }
        s => s.contains('.') && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '+')), // native app: reverse-domain scheme
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else { die(USAGE) };
    let rest = &args[1..];
    match cmd.as_str() {
        "serve" => {
            let o = Opts::parse(rest, &[]);
            let issuer = o.get("issuer").unwrap_or_else(|| die("--issuer is required (the public URL clients use)"));
            let db = open_db(&o);
            let provider = Arc::new(Provider::new(db, issuer).unwrap_or_else(|e| die(&e)));
            let addr = o.get("listen").unwrap_or("127.0.0.1:8080").to_string();
            let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
            rt.block_on(async {
                let l = tokio::net::TcpListener::bind(&addr).await.unwrap_or_else(|e| die(&format!("cannot listen on {addr}: {e}")));
                eprintln!("wicket: issuer {issuer}, listening on {addr}");
                let p = provider.clone();
                tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(std::time::Duration::from_secs(600)).await;
                        let p = p.clone();
                        let _ = tokio::task::spawn_blocking(move || p.db.purge_expired(p.now())).await;
                    }
                });
                server::serve(l, provider).await;
            });
        }
        "user" if rest.first().map(String::as_str) == Some("add") => {
            let o = Opts::parse(&rest[1..], &[]);
            let name = o.positional.first().unwrap_or_else(|| die(USAGE));
            let mut pw = String::new();
            std::io::stdin().lock().read_line(&mut pw).ok();
            let pw = pw.trim_end_matches(['\n', '\r']);
            if pw.chars().count() < 8 {
                die("password must be at least 8 characters (read from stdin)");
            }
            let hash = auth::hash_password(pw).unwrap_or_else(|e| die(&e));
            let id = random_token()[..22].to_string();
            open_db(&o).create_user(&id, name, &hash, o.get("email"), o.get("name"), now()).unwrap_or_else(|e| die(&e));
            println!("user {name} created (sub {id})");
        }
        "client" if rest.first().map(String::as_str) == Some("add") => {
            let o = Opts::parse(&rest[1..], &["public"]);
            let id = o.positional.first().unwrap_or_else(|| die(USAGE)).clone();
            let uris = o.all("redirect");
            if uris.is_empty() {
                die("at least one --redirect is required");
            }
            if let Some(bad) = uris.iter().find(|u| !valid_redirect(u)) {
                die(&format!("invalid redirect URI {bad:?} (absolute, no fragment, https unless loopback)"));
            }
            let secret = (!o.flag("public")).then(random_token);
            let c = Client {
                client_id: id.clone(),
                secret_hash: secret.as_deref().map(token_hash),
                name: o.get("name").unwrap_or(&id).to_string(),
                redirect_uris: uris,
            };
            open_db(&o).create_client(&c, now()).unwrap_or_else(|e| die(&e));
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
