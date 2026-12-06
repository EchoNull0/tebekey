//! Web administration under /admin, rendered on the server without scripts.
//!
//! Who may use it: members of the admin group (`--admin-group`, default
//! "admins"), signed in with the same login as everyone else, including a
//! second factor or passkey if they have one. Every change is a POST that
//! carries a CSRF token (double submit with the `wk_csrf` cookie) and is
//! written to the audit log with the administrator's name.

use crate::oidc::{LoginStep, Provider, Request, Response, code_form, cookie_value, login_form};
use crate::store::{Client, ServiceProvider, User, valid_username};
use crate::util::*;

const PAGE_SIZE: i64 = 25;

/// A change needs a sign-in (password, code or passkey) at most this long ago.
pub const REAUTH_WINDOW: i64 = 900;

type Form = Vec<(String, String)>;

fn get<'a>(f: &'a Form, k: &str) -> &'a str {
    f.iter()
        .find(|(n, _)| n == k)
        .map_or("", |(_, v)| v.as_str())
}

fn h(s: &str) -> String {
    html_escape(s)
}

/// The query string as a form (it carries which object is being looked at).
fn query(req: &Request) -> Form {
    parse_form(&req.query).unwrap_or_default()
}

fn lines(s: &str) -> Vec<String> {
    s.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect()
}

/// Names separated by spaces, commas or lines.
fn split_names(s: &str) -> Vec<String> {
    s.split(|c: char| c.is_whitespace() || c == ',')
        .filter(|n| !n.is_empty())
        .map(str::to_string)
        .collect()
}

fn opt(s: &str) -> Option<&str> {
    let t = s.trim();
    (!t.is_empty()).then_some(t)
}

fn valid_client_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn valid_email(e: &str) -> bool {
    e.len() <= 254 && e.contains('@') && !e.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Where a handler sends the browser next, with a notice.
enum Done {
    Notice(String, String), // path, message
    Problem(String, String),
    Page(Response),
}

impl Provider {
    pub(crate) fn admin(&self, req: &Request) -> Response {
        let Some(group) = self.admin_group.as_deref() else {
            return Response::new(404, "text/plain", "not found");
        };
        let path = req.path.strip_prefix("/admin").unwrap_or("");
        let now = self.now();
        if path == "/login" && req.method == "POST" {
            return self.admin_login(req);
        }
        // who is this?
        let admin = self
            .current_session(req, now)
            .and_then(|s| self.db.user_by_id(&s.user_id).ok().flatten())
            .filter(|u| !u.disabled);
        let csrf_cookie = cookie_value(req.cookie.as_deref(), "wk_csrf").unwrap_or_default();
        let Some(admin) = admin else {
            let csrf = if csrf_cookie.is_empty() {
                random_token()
            } else {
                csrf_cookie
            };
            return login_form("/admin/login", &[], "the administration", &csrf, None)
                .with_header("set-cookie", self.cookie("wk_csrf", &csrf, 600));
        };
        if !self.db.is_member(group, &admin.id).unwrap_or(false) {
            self.audit("admin.denied", &admin.username, &req.path);
            return Response::html(
                403,
                page(
                    "Not allowed",
                    &format!(
                        "<h1>Not allowed</h1><p>{} is not an administrator.</p>",
                        h(&admin.username)
                    ),
                ),
            );
        }
        let csrf = if csrf_cookie.is_empty() {
            random_token()
        } else {
            csrf_cookie.clone()
        };
        let r = if req.method == "POST" {
            let Some(form) = parse_form(&req.body) else {
                return Response::new(400, "text/plain", "malformed form");
            };
            if csrf_cookie.is_empty()
                || !ct_eq(csrf_cookie.as_bytes(), get(&form, "csrf").as_bytes())
            {
                return Response::html(
                    403,
                    page(
                        "Expired",
                        "<h1>The page expired</h1><p>Go back, reload it and try again.</p>",
                    ),
                );
            }
            // Changes need a recent sign-in: after REAUTH_WINDOW the password is asked
            // again, once, and the change the administrator was making then goes through.
            let mut form = form;
            let mut path = path.to_string();
            if path == "/reauth" {
                let original = get(&form, "_path").to_string();
                if original.is_empty() || original == "/reauth" {
                    return Response::redirect(303, "/admin");
                }
                if !self.reauthenticate(&admin, get(&form, "reauth_password")) {
                    self.audit("admin.reauth_failed", &admin.username, "");
                    let fields: Form = form
                        .iter()
                        .filter(|(k, _)| !matches!(k.as_str(), "reauth_password" | "_path"))
                        .cloned()
                        .collect();
                    return reauth_page(&original, &fields, Some("The password is wrong."));
                }
                if let Some(tok) = cookie_value(req.cookie.as_deref(), "wk_session") {
                    let _ = self.db.touch_session_auth(&token_hash(&tok), now);
                }
                form.retain(|(k, _)| !matches!(k.as_str(), "reauth_password" | "_path"));
                path = original;
            } else {
                let auth_time = self.current_session(req, now).map_or(0, |s| s.auth_time);
                if now - auth_time > REAUTH_WINDOW {
                    return reauth_page(&path, &form, None);
                }
            }
            let path = path.as_str();
            match self.admin_post(&admin, path, &form) {
                Done::Notice(to, msg) => Response::redirect(
                    303,
                    &format!("{to}{}msg={}", sep(&to), percent_encode(&msg)),
                ),
                Done::Problem(to, msg) => Response::redirect(
                    303,
                    &format!("{to}{}err={}", sep(&to), percent_encode(&msg)),
                ),
                Done::Page(r) => r,
            }
        } else if req.method == "GET" {
            self.admin_get(&admin, path, &query(req), &csrf)
        } else {
            Response::new(405, "text/plain", "method not allowed")
        };
        if csrf_cookie.is_empty() {
            r.with_header("set-cookie", self.cookie("wk_csrf", &csrf, 8 * 3600))
        } else {
            r
        }
    }

    fn admin_login(&self, req: &Request) -> Response {
        let Some(form) = parse_form(&req.body) else {
            return Response::new(400, "text/plain", "malformed form");
        };
        let field = |n: &str| get(&form, n).to_string();
        let cookie_csrf = cookie_value(req.cookie.as_deref(), "wk_csrf").unwrap_or_default();
        if cookie_csrf.is_empty() || !ct_eq(cookie_csrf.as_bytes(), field("csrf").as_bytes()) {
            return Response::redirect(303, "/admin");
        }
        let new_csrf = random_token();
        let cookie = |s: &Self| s.cookie("wk_csrf", &new_csrf, 600);
        let user = match self.process_login(&field, req.client_ip.as_deref()) {
            LoginStep::Done(u) => u,
            LoginStep::Retry(m) => {
                return login_form(
                    "/admin/login",
                    &[],
                    "the administration",
                    &new_csrf,
                    Some(&m),
                )
                .with_header("set-cookie", cookie(self));
            }
            LoginStep::NeedCode { token, msg } => {
                return code_form(
                    "/admin/login",
                    &[],
                    "the administration",
                    &new_csrf,
                    &token,
                    msg.as_deref(),
                )
                .with_header("set-cookie", cookie(self));
            }
        };
        let now = self.now();
        let token = random_token();
        if self
            .db
            .insert_session_from(
                &token_hash(&token),
                &user.id,
                now,
                now + self.lifetimes.session,
                req.client_ip.as_deref(),
            )
            .is_err()
        {
            return Response::new(500, "text/plain", "server error");
        }
        Response::redirect(303, "/admin")
            .with_header(
                "set-cookie",
                self.cookie("wk_session", &token, self.lifetimes.session),
            )
            .with_header("set-cookie", self.cookie("wk_csrf", "", 0))
    }

    // ---- pages ----

    fn layout(
        &self,
        admin: &User,
        active: &str,
        title: &str,
        q: &Form,
        inner: &str,
        csrf: &str,
    ) -> Response {
        let _ = csrf;
        let nav: String = [
            ("", "Overview"),
            ("users", "Users"),
            ("groups", "Groups"),
            ("clients", "Applications"),
            ("saml", "SAML"),
            ("keys", "Keys"),
            ("audit", "Audit log"),
            ("settings", "Settings"),
        ]
        .iter()
        .map(|(p, label)| {
            let cls = if *p == active { " class=\"on\"" } else { "" };
            format!(
                "<a{cls} href=\"/admin{}{p}\">{label}</a>",
                if p.is_empty() { "" } else { "/" }
            )
        })
        .collect();
        let flash = format!(
            "{}{}",
            opt(get(q, "msg")).map_or(String::new(), |m| format!("<p class=\"ok\">{}</p>", h(m))),
            opt(get(q, "err")).map_or(String::new(), |m| format!("<p class=\"err\">{}</p>", h(m))),
        );
        let body = format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
             <title>{t} - Tebekey admin</title><style>{CSS}</style></head><body>\
             <header><b>Tebekey</b><nav>{nav}</nav><span>{who}</span></header>\
             <main><h1>{t}</h1>{flash}{inner}</main></body></html>",
            t = h(title),
            who = h(&admin.username),
        );
        Response::html(200, body)
    }

    fn admin_get(&self, admin: &User, path: &str, q: &Form, csrf: &str) -> Response {
        let now = self.now();
        let lay = |active: &str, title: &str, inner: String| {
            self.layout(admin, active, title, q, &inner, csrf)
        };
        let not_found = || {
            self.layout(
                admin,
                "",
                "Not found",
                q,
                "<p>There is nothing here.</p>",
                csrf,
            )
            .with_status(404)
        };
        match path {
            "" | "/" => {
                let c = self.db.counts(now).unwrap_or_default();
                let inner = format!(
                    "<div class=\"cards\">{}</div><p>Signed-in sessions are those that have not expired; they end when the user signs out, the password changes or the account is disabled.</p>",
                    [
                        (
                            "Users",
                            format!("{} ({} disabled)", c.users, c.disabled),
                            "users"
                        ),
                        ("Groups", c.groups.to_string(), "groups"),
                        ("Applications", c.clients.to_string(), "clients"),
                        ("SAML providers", c.service_providers.to_string(), "saml"),
                        ("Live sessions", c.live_sessions.to_string(), "users"),
                        (
                            "Users with an authenticator app",
                            c.with_totp.to_string(),
                            "users"
                        ),
                        ("Passkeys", c.passkeys.to_string(), "users"),
                    ]
                    .iter()
                    .map(|(l, v, to)| format!(
                        "<a class=\"card\" href=\"/admin/{to}\"><span>{l}</span><b>{}</b></a>",
                        h(v)
                    ))
                    .collect::<String>()
                );
                lay("", "Overview", inner)
            }
            "/users" => lay("users", "Users", self.users_page(q, csrf)),
            "/users/view" => match self.user_detail(admin, get(q, "u"), csrf) {
                Some(inner) => lay("users", &format!("User {}", get(q, "u")), inner),
                None => not_found(),
            },
            "/groups" => lay("groups", "Groups", self.groups_page(csrf)),
            "/groups/view" => match self.group_detail(get(q, "g"), csrf) {
                Some(inner) => lay("groups", &format!("Group {}", get(q, "g")), inner),
                None => not_found(),
            },
            "/clients" => lay(
                "clients",
                "Applications (OpenID Connect)",
                self.clients_page(csrf),
            ),
            "/clients/view" => match self.client_detail(get(q, "id"), csrf) {
                Some(inner) => lay("clients", &format!("Application {}", get(q, "id")), inner),
                None => not_found(),
            },
            "/saml" => lay("saml", "SAML", self.saml_page(csrf)),
            "/saml/view" => match self.sp_detail(get(q, "id"), csrf) {
                Some(inner) => lay("saml", "SAML service provider", inner),
                None => not_found(),
            },
            "/keys" => lay("keys", "Signing keys", self.keys_page(csrf)),
            "/audit" => lay("audit", "Audit log", self.audit_view(q)),
            "/settings" => lay("settings", "Settings", self.settings_page()),
            _ => not_found(),
        }
    }

    fn users_page(&self, q: &Form, csrf: &str) -> String {
        let query = get(q, "q");
        let page_no = get(q, "page").parse::<i64>().unwrap_or(0).max(0);
        let (users, total) = self
            .db
            .users_page(query, PAGE_SIZE, page_no * PAGE_SIZE)
            .unwrap_or_default();
        let rows: String = users
            .iter()
            .map(|u| {
                format!(
                    "<tr><td><a href=\"/admin/users/view?u={}\">{}</a></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    percent_encode(&u.username),
                    h(&u.username),
                    h(u.name.as_deref().unwrap_or("")),
                    h(u.email.as_deref().unwrap_or("")),
                    if u.disabled { "<span class=\"tag\">disabled</span>" } else { "" },
                )
            })
            .collect();
        format!(
            "<form method=\"get\" action=\"/admin/users\" class=\"row\"><input name=\"q\" value=\"{}\" placeholder=\"Search name, e-mail or display name\"><button>Search</button></form>\
             <table><tr><th>User</th><th>Name</th><th>E-mail</th><th></th></tr>{rows}</table>{}\
             <h2>New user</h2>{}\
             <h2>Export and import</h2><p class=\"meta\">The export is a JSON file with every user, group memberships, custom attributes and <b>password hashes</b>: keep it private. An import skips users that already exist; it can hold passwords (<code>password</code>) or argon2 hashes (<code>password_hash</code>). Pasted text is limited to about 8 KB here; use <code>tebekey user import FILE</code> for more.</p>{}{}\
             <h2>Custom attributes visible over LDAP</h2><p class=\"meta\">One name per line, or <code>*</code> for all. None by default. LDAP has no per-client filter: a user sees these on their own entry, readers see them on everyone's.</p>{}",
            h(query),
            pager(
                "/admin/users",
                &format!("q={}", percent_encode(query)),
                page_no,
                total,
                PAGE_SIZE
            ),
            form(
                "/admin/users/create",
                csrf,
                "<label>User name<input name=\"username\" required></label>\
                 <label>Display name<input name=\"name\"></label>\
                 <label>E-mail<input name=\"email\" type=\"email\"></label>\
                 <label>Initial password<input name=\"password\" type=\"password\" autocomplete=\"new-password\" required></label>",
                "Create user",
                false,
            ),
            form("/admin/users/export", csrf, "", "Download export", false),
            form(
                "/admin/users/import",
                csrf,
                "<label>Users JSON<textarea name=\"json\" rows=\"6\" placeholder='{\"users\": [{\"username\": \"carol\", \"password\": \"...\"}]}'></textarea></label>",
                "Import",
                false,
            ),
            form(
                "/admin/ldap/release",
                csrf,
                &format!(
                    "<label>Attribute names<textarea name=\"names\" rows=\"2\">{}</textarea></label>",
                    h(&self.db.release_list("ldap", "ldap").join("\n"))
                ),
                "Save",
                false,
            ),
        )
    }

    fn user_detail(&self, admin: &User, name: &str, csrf: &str) -> Option<String> {
        let u = self.db.user_by_name(name).ok().flatten()?;
        let id = format!(
            "<input type=\"hidden\" name=\"u\" value=\"{}\">",
            h(&u.username)
        );
        let groups = self.db.groups_of(&u.id).unwrap_or_default();
        let all_groups: Vec<String> = self
            .db
            .list_groups()
            .unwrap_or_default()
            .into_iter()
            .map(|(g, _)| g)
            .collect();
        let passkeys = self.db.passkeys_of(&u.id).unwrap_or_default();
        let totp = self.db.has_totp(&u.id).unwrap_or(false);
        let sessions = self.db.live_sessions_of(&u.id, self.now()).unwrap_or(0);
        let is_self = u.id == admin.id;
        let member_rows: String = groups
            .iter()
            .map(|g| {
                format!(
                    "<li><a href=\"/admin/groups/view?g={}\">{}</a> {}</li>",
                    percent_encode(g),
                    h(g),
                    form(
                        "/admin/users/group-remove",
                        csrf,
                        &format!("{id}<input type=\"hidden\" name=\"g\" value=\"{}\">", h(g)),
                        "Remove",
                        true,
                    )
                )
            })
            .collect();
        let addable: String = all_groups
            .iter()
            .filter(|g| !groups.contains(g))
            .map(|g| format!("<option>{}</option>", h(g)))
            .collect();
        let passkey_rows: String = passkeys
            .iter()
            .map(|k| {
                format!(
                    "<li>{} {}</li>",
                    h(&k.name),
                    form(
                        "/admin/users/passkey-delete",
                        csrf,
                        &format!(
                            "{id}<input type=\"hidden\" name=\"k\" value=\"{}\">",
                            h(&k.id)
                        ),
                        "Remove",
                        true,
                    )
                )
            })
            .collect();
        let attr_rows: String = self
            .db
            .user_attrs(&u.id)
            .unwrap_or_default()
            .iter()
            .map(|(n, v)| {
                format!(
                    "<li><b>{}</b>: {} {}</li>",
                    h(n),
                    h(&v.join(", ")),
                    form(
                        "/admin/users/attr-unset",
                        csrf,
                        &format!(
                            "{id}<input type=\"hidden\" name=\"attr\" value=\"{}\">",
                            h(n)
                        ),
                        "Remove",
                        true,
                    )
                )
            })
            .collect();
        let now = self.now();
        let session_rows: String = self
            .db
            .sessions_of(&u.id, now)
            .unwrap_or_default()
            .iter()
            .map(|s| {
                format!(
                    "<li>Signed in {} from {}, valid until {} {}</li>",
                    iso8601(s.auth_time),
                    h(s.ip.as_deref().unwrap_or("an unknown address")),
                    iso8601(s.expires),
                    form(
                        "/admin/users/session-revoke",
                        csrf,
                        &format!(
                            "{id}<input type=\"hidden\" name=\"sid\" value=\"{}\">",
                            h(&s.id)
                        ),
                        "End",
                        true,
                    )
                )
            })
            .collect();
        let app_rows: String = self
            .db
            .connected_apps(&u.id, now)
            .unwrap_or_default()
            .iter()
            .map(|(family, client, expires)| {
                format!(
                    "<li>{} (renews until {}) {}</li>",
                    h(client),
                    iso8601(*expires),
                    form(
                        "/admin/users/app-revoke",
                        csrf,
                        &format!(
                            "{id}<input type=\"hidden\" name=\"family\" value=\"{}\">",
                            h(family)
                        ),
                        "Disconnect",
                        true,
                    )
                )
            })
            .collect();
        let account = format!(
            "{}{}",
            if is_self {
                "<p>This is your own account: you cannot disable or delete it here.</p>".to_string()
            } else if u.disabled {
                form(
                    "/admin/users/enable",
                    csrf,
                    &id,
                    "Enable the account",
                    false,
                )
            } else {
                form(
                    "/admin/users/disable",
                    csrf,
                    &id,
                    "Disable the account",
                    true,
                )
            },
            if is_self {
                String::new()
            } else {
                form(
                    "/admin/users/delete",
                    csrf,
                    &format!(
                        "{id}<label>Type the user name to confirm<input name=\"confirm\" required></label>"
                    ),
                    "Delete the account for good",
                    true,
                )
            }
        );
        Some(format!(
            "<p>Subject (<code>sub</code>): <code>{sub}</code>. {state} Live web sessions: {sessions}.</p>\
             <h2>Profile</h2>{profile}\
             <h2>Password</h2>{pw}\
             <h2>Second factor</h2><p>Authenticator app: <b>{totp_state}</b>. Passkeys: {npk}.</p>{totp_forms}<ul>{passkey_rows}</ul>\
             <h2>Groups</h2><ul>{member_rows}</ul>{add_group}\
             <h2>Custom attributes</h2><p class=\"meta\">Released only where a service provider or application lists them.</p><ul>{attr_rows}</ul>{attr_form}\
             <h2>Sessions</h2><ul>{session_rows}</ul><h2>Connected applications</h2><ul>{app_rows}</ul>\
             <p>Ends every web session and token of this user.</p>{revoke}\
             <h2>Account</h2>{account}",
            sub = h(&u.id),
            state = if u.disabled {
                "<b>Disabled.</b>"
            } else {
                "Enabled."
            },
            profile = form(
                "/admin/users/update",
                csrf,
                &format!(
                    "{id}<label>Display name<input name=\"name\" value=\"{}\"></label><label>E-mail<input name=\"email\" type=\"email\" value=\"{}\"></label>",
                    h(u.name.as_deref().unwrap_or("")),
                    h(u.email.as_deref().unwrap_or("")),
                ),
                "Save",
                false,
            ),
            pw = form(
                "/admin/users/password",
                csrf,
                &format!(
                    "{id}<label>New password<input name=\"password\" type=\"password\" autocomplete=\"new-password\" required></label>"
                ),
                "Set password (ends their sessions)",
                false,
            ),
            totp_state = if totp { "on" } else { "off" },
            npk = passkeys.len(),
            totp_forms = if totp {
                form(
                    "/admin/users/totp-off",
                    csrf,
                    &id,
                    "Remove the authenticator app",
                    true,
                )
            } else {
                form(
                    "/admin/users/totp-on",
                    csrf,
                    &id,
                    "Enrol an authenticator app (shows the secret once)",
                    false,
                )
            },
            add_group = if addable.is_empty() {
                String::new()
            } else {
                form(
                    "/admin/users/group-add",
                    csrf,
                    &format!("{id}<select name=\"g\">{addable}</select>"),
                    "Add to group",
                    false,
                )
            },
            revoke = form("/admin/users/revoke", csrf, &id, "End all sessions", true),
            attr_rows = attr_rows,
            attr_form = form(
                "/admin/users/attr-set",
                csrf,
                &format!(
                    "{id}<label>Name<input name=\"attr\" required></label>\
                     <label>Values (one per line; replaces the old values)<textarea name=\"values\" rows=\"2\" required></textarea></label>"
                ),
                "Set attribute",
                false,
            ),
            account = account,
        ))
    }

    fn groups_page(&self, csrf: &str) -> String {
        let groups = self.db.list_groups().unwrap_or_default();
        let rows: String = groups
            .iter()
            .map(|(g, members)| {
                format!(
                    "<tr><td><a href=\"/admin/groups/view?g={}\">{}</a></td><td>{}</td></tr>",
                    percent_encode(g),
                    h(g),
                    members.len()
                )
            })
            .collect();
        format!(
            "<table><tr><th>Group</th><th>Members</th></tr>{rows}</table><h2>New group</h2>{}",
            form(
                "/admin/groups/create",
                csrf,
                "<label>Name<input name=\"name\" required></label>",
                "Create group",
                false,
            )
        )
    }

    fn group_detail(&self, name: &str, csrf: &str) -> Option<String> {
        if !self.db.group_exists(name).unwrap_or(false) {
            return None;
        }
        let members = self.db.members_of(name).unwrap_or_default();
        let id = format!("<input type=\"hidden\" name=\"g\" value=\"{}\">", h(name));
        let rows: String = members
            .iter()
            .map(|m| {
                format!(
                    "<li><a href=\"/admin/users/view?u={}\">{}</a> {}</li>",
                    percent_encode(m),
                    h(m),
                    form(
                        "/admin/groups/remove",
                        csrf,
                        &format!("{id}<input type=\"hidden\" name=\"u\" value=\"{}\">", h(m)),
                        "Remove",
                        true,
                    )
                )
            })
            .collect();
        let admin_note = if self.admin_group.as_deref() == Some(name) {
            "<p>Members of this group can use this administration.</p>"
        } else {
            ""
        };
        Some(format!(
            "{admin_note}<h2>Members ({})</h2><ul>{rows}</ul>{}<h2>Delete</h2>{}",
            members.len(),
            form(
                "/admin/groups/add",
                csrf,
                &format!("{id}<label>User name<input name=\"u\" required></label>"),
                "Add member",
                false,
            ),
            if self.admin_group.as_deref() == Some(name) {
                "<p>The administrators' group cannot be deleted here.</p>".to_string()
            } else {
                form("/admin/groups/delete", csrf, &id, "Delete the group", true)
            },
        ))
    }

    fn clients_page(&self, csrf: &str) -> String {
        let clients = self.db.clients_all().unwrap_or_default();
        let rows: String = clients
            .iter()
            .map(|c| {
                format!(
                    "<tr><td><a href=\"/admin/clients/view?id={}\">{}</a></td><td>{}</td><td>{}</td></tr>",
                    percent_encode(&c.client_id),
                    h(&c.client_id),
                    h(&c.name),
                    if c.secret_hash.is_some() { "confidential" } else { "public (PKCE)" },
                )
            })
            .collect();
        format!(
            "<table><tr><th>Client ID</th><th>Name</th><th>Type</th></tr>{rows}</table><h2>New application</h2>{}",
            form(
                "/admin/clients/create",
                csrf,
                "<label>Client ID<input name=\"id\" required></label>\
                 <label>Name<input name=\"name\"></label>\
                 <label>Redirect URIs (one per line)<textarea name=\"redirect\" rows=\"3\" required></textarea></label>\
                 <label>Post-logout redirect URIs (one per line)<textarea name=\"logout\" rows=\"2\"></textarea></label>\
                 <label><input type=\"checkbox\" name=\"public\" value=\"1\"> Public client (browser or mobile app: no secret, PKCE required)</label>",
                "Create application",
                false,
            )
        )
    }

    fn client_detail(&self, id: &str, csrf: &str) -> Option<String> {
        let c = self.db.client(id).ok().flatten()?;
        let hid = format!(
            "<input type=\"hidden\" name=\"id\" value=\"{}\">",
            h(&c.client_id)
        );
        Some(format!(
            "<p>Type: <b>{}</b>. Discovery: <code>{}/.well-known/openid-configuration</code></p>{}{}{}<h2>Delete</h2>{}",
            if c.secret_hash.is_some() {
                "confidential (has a secret)"
            } else {
                "public (PKCE required)"
            },
            h(&self.issuer),
            form(
                "/admin/clients/update",
                csrf,
                &format!(
                    "{hid}<label>Name<input name=\"name\" value=\"{}\"></label>\
                     <label>Redirect URIs (one per line)<textarea name=\"redirect\" rows=\"3\" required>{}</textarea></label>\
                     <label>Post-logout redirect URIs (one per line)<textarea name=\"logout\" rows=\"2\">{}</textarea></label>",
                    h(&c.name),
                    h(&c.redirect_uris.join("\n")),
                    h(&c.post_logout_uris.join("\n")),
                ),
                "Save",
                false,
            ),
            {
                let cur = self.db.release_list("oidc", &c.client_id).join("\n");
                format!(
                    "<h2>Custom attributes in tokens</h2><p class=\"meta\">Put in the ID token and userinfo as claims of the same name when the scope <code>profile</code> is granted. Standard claim names are refused.</p>{}",
                    form(
                        "/admin/clients/release",
                        csrf,
                        &format!(
                            "{hid}<label>Attribute names (one per line)<textarea name=\"names\" rows=\"2\">{}</textarea></label>",
                            h(&cur)
                        ),
                        "Save",
                        false,
                    )
                )
            },
            if c.secret_hash.is_some() {
                format!(
                    "<h2>Secret</h2><p>A new secret replaces the old one at once and ends this application's refresh tokens.</p>{}",
                    form(
                        "/admin/clients/rotate",
                        csrf,
                        &hid,
                        "Generate a new secret",
                        true
                    )
                )
            } else {
                String::new()
            },
            form(
                "/admin/clients/delete",
                csrf,
                &hid,
                "Delete the application",
                true
            ),
        ))
    }

    fn saml_page(&self, csrf: &str) -> String {
        #[cfg(feature = "saml")]
        {
            let sps = self.db.sps_all().unwrap_or_default();
            let rows: String = sps
                .iter()
                .map(|s| {
                    format!(
                        "<tr><td><a href=\"/admin/saml/view?id={}\">{}</a></td><td>{}</td><td>{}</td></tr>",
                        percent_encode(&s.entity_id),
                        h(&s.entity_id),
                        h(&s.name),
                        h(&s.sign),
                    )
                })
                .collect();
            let keys = self.saml_key_report().unwrap_or_default().join("<br>");
            format!(
                "<p>IdP metadata for service providers: <a href=\"{iss}/saml/metadata\">{iss}/saml/metadata</a></p>\
                 <table><tr><th>Entity ID</th><th>Name</th><th>Signs</th></tr>{rows}</table>\
                 <h2>Add a service provider</h2>{add}\
                 <h2>Signing certificates</h2><p>{keys}</p>{keyforms}",
                iss = h(&self.issuer),
                add = form(
                    "/admin/saml/create",
                    csrf,
                    "<label>Metadata XML (paste it, or fill in the fields below)<textarea name=\"metadata\" rows=\"4\"></textarea></label>\
                     <label>Entity ID<input name=\"entity\"></label>\
                     <label>Assertion consumer service URLs (one per line)<textarea name=\"acs\" rows=\"2\"></textarea></label>\
                     <label>Name<input name=\"name\"></label>\
                     <label>Name ID<select name=\"name_id\"><option>persistent</option><option>email</option><option>username</option></select></label>\
                     <label>Signature<select name=\"sign\"><option>assertion</option><option>response</option><option>both</option></select></label>",
                    "Add service provider",
                    false,
                ),
                keyforms = form(
                    "/admin/saml/key-rotate",
                    csrf,
                    "<label>Start signing after (days)<input name=\"days\" value=\"3\" inputmode=\"numeric\"></label>",
                    "Add a new signing certificate",
                    false,
                ) + &form(
                    "/admin/saml/key-prune",
                    csrf,
                    "",
                    "Remove superseded certificates",
                    true
                ),
            )
        }
        #[cfg(not(feature = "saml"))]
        {
            let _ = csrf;
            "<p>This build has no SAML support.</p>".to_string()
        }
    }

    fn sp_detail(&self, id: &str, csrf: &str) -> Option<String> {
        let s = self.db.sp(id).ok().flatten()?;
        let hid = format!(
            "<input type=\"hidden\" name=\"id\" value=\"{}\">",
            h(&s.entity_id)
        );
        let opts = |cur: &str, all: &[&str]| -> String {
            all.iter()
                .map(|o| {
                    format!(
                        "<option{}>{o}</option>",
                        if *o == cur { " selected" } else { "" }
                    )
                })
                .collect()
        };
        Some(format!(
            "<p>Entity ID: <code>{}</code></p><p>Single logout: {}</p>{}<h2>Custom attributes released</h2><p class=\"meta\">One name per line, or <code>*</code> for all. None by default.</p>{}<h2>Delete</h2>{}",
            h(&s.entity_id),
            match self.db.sp_slo(&s.entity_id).ok().flatten() {
                Some((url, certs)) => format!(
                    "<b>on</b> (signed requests to <code>{}</code>, {} certificate(s) from its metadata)",
                    h(&crate::saml::slo_endpoint(&self.issuer)),
                    certs.len()
                ) + &format!("; answers go to <code>{}</code>", h(&url)),
                None => "off (import metadata with a redirect-binding logout service and a signing certificate to enable)".to_string(),
            },
            form(
                "/admin/saml/update",
                csrf,
                &format!(
                    "{hid}<label>Name<input name=\"name\" value=\"{}\"></label>\
                     <label>Assertion consumer service URLs (one per line)<textarea name=\"acs\" rows=\"3\" required>{}</textarea></label>\
                     <label>Name ID<select name=\"name_id\">{}</select></label>\
                     <label>Signature<select name=\"sign\">{}</select></label>",
                    h(&s.name),
                    h(&s.acs_urls.join("\n")),
                    opts(&s.name_id, &["persistent", "email", "username"]),
                    opts(&s.sign, &["assertion", "response", "both"]),
                ),
                "Save",
                false,
            ),
            form(
                "/admin/saml/release",
                csrf,
                &format!(
                    "{hid}<label>Attribute names<textarea name=\"names\" rows=\"3\">{}</textarea></label>",
                    h(&self.db.release_list("saml", &s.entity_id).join("\n"))
                ),
                "Save",
                false,
            ),
            form(
                "/admin/saml/delete",
                csrf,
                &hid,
                "Delete the service provider",
                true
            ),
        ))
    }

    fn keys_page(&self, csrf: &str) -> String {
        let now = self.now();
        let keys = self.db.keys().unwrap_or_default(); // newest first
        let signing = keys
            .iter()
            .find(|(_, _, created)| created + crate::oidc::KEY_PUBLISH_DELAY <= now)
            .or(keys.last())
            .map(|(kid, _, _)| kid.clone());
        let rows: String = keys
            .iter()
            .map(|(kid, _, created)| {
                format!(
                    "<tr><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                    h(kid),
                    iso8601(*created),
                    if Some(kid) == signing.as_ref() {
                        "signing"
                    } else {
                        "published"
                    },
                )
            })
            .collect();
        format!(
            "<h2>OpenID Connect (JWKS)</h2><table><tr><th>Key ID</th><th>Created</th><th>State</th></tr>{rows}</table>\
             <p>A new key is published at once and starts signing after {} minutes. Old keys stay published so tokens issued before the change still verify.</p>{}",
            crate::oidc::KEY_PUBLISH_DELAY / 60,
            form(
                "/admin/keys/rotate",
                csrf,
                "",
                "Rotate the signing key",
                true
            ),
        )
    }

    fn audit_view(&self, q: &Form) -> String {
        let filter = get(q, "q");
        let page_no = get(q, "page").parse::<i64>().unwrap_or(0).max(0);
        let (rows, total) = self
            .db
            .audit_page(filter, PAGE_SIZE * 2, page_no * PAGE_SIZE * 2)
            .unwrap_or_default();
        let body: String = rows
            .iter()
            .map(|r| {
                format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    iso8601(r.ts),
                    h(&r.event),
                    h(&r.who),
                    h(&r.detail)
                )
            })
            .collect();
        format!(
            "<form method=\"get\" action=\"/admin/audit\" class=\"row\"><input name=\"q\" value=\"{}\" placeholder=\"Event prefix (login, admin) or user\"><button>Filter</button></form>\
             <table><tr><th>Time (UTC)</th><th>Event</th><th>User</th><th>Detail</th></tr>{body}</table>{}",
            h(filter),
            pager(
                "/admin/audit",
                &format!("q={}", percent_encode(filter)),
                page_no,
                total,
                PAGE_SIZE * 2
            ),
        )
    }

    fn settings_page(&self) -> String {
        let l = &self.lifetimes;
        let dur = |s: i64| {
            if s % 86_400 == 0 {
                format!("{} days", s / 86_400)
            } else if s % 3600 == 0 {
                format!("{} hours", s / 3600)
            } else {
                format!("{} minutes", s / 60)
            }
        };
        format!(
            "<p>These are set when the server starts (command-line options); changing them here is not possible.</p>\
             <table>\
             <tr><th>Issuer</th><td>{}</td></tr>\
             <tr><th>Access and ID token lifetime</th><td>{}</td></tr>\
             <tr><th>Web session lifetime</th><td>{}</td></tr>\
             <tr><th>Refresh token idle lifetime</th><td>{}</td></tr>\
             <tr><th>Refresh chain maximum age</th><td>{}</td></tr>\
             <tr><th>Administrators' group</th><td>{}</td></tr>\
             <tr><th>Trusted proxies</th><td>{}</td></tr>\
             <tr><th>Secrets encrypted at rest</th><td>{}</td></tr>\
             <tr><th>Schema version</th><td>{}</td></tr>\
             </table>",
            h(&self.issuer),
            dur(l.access),
            dur(l.session),
            dur(l.refresh),
            dur(l.refresh_max_age),
            h(self.admin_group.as_deref().unwrap_or("")),
            if self.trusted_proxies.is_empty() {
                "none".to_string()
            } else {
                h(&self
                    .trusted_proxies
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", "))
            },
            if self.db.has_vault() { "yes" } else { "no" },
            crate::store::SCHEMA_VERSION,
        )
    }

    // ---- actions ----

    fn admin_post(&self, admin: &User, path: &str, f: &Form) -> Done {
        let who = admin.username.as_str();
        let u = get(f, "u").to_string();
        let user_page = |name: &str| format!("/admin/users/view?u={}", percent_encode(name));
        let back_users = "/admin/users".to_string();
        let ok = |to: String, msg: &str| Done::Notice(to, msg.into());
        let bad = |to: String, msg: &str| Done::Problem(to, msg.into());
        let db = &self.db;
        let log = |event: &str, detail: &str| self.audit(event, who, detail);
        let g = get(f, "g").to_string();
        let group_page = |name: &str| format!("/admin/groups/view?g={}", percent_encode(name));
        let id = get(f, "id").to_string();
        let client_page = |c: &str| format!("/admin/clients/view?id={}", percent_encode(c));
        match path {
            // -- users --
            "/users/create" => {
                let name = get(f, "username").trim().to_string();
                if !valid_username(&name) {
                    return bad(
                        back_users,
                        "User names are lower-case letters, digits and . _ - @, up to 64 characters.",
                    );
                }
                let email = opt(get(f, "email"));
                if email.is_some_and(|e| !valid_email(e)) {
                    return bad(back_users, "That e-mail address does not look right.");
                }
                let hash = match crate::auth::hash_password(get(f, "password")) {
                    Ok(h) if get(f, "password").chars().count() >= MIN_PASSWORD => h,
                    _ => {
                        return bad(
                            back_users,
                            &format!("The password must be at least {MIN_PASSWORD} characters."),
                        );
                    }
                };
                let sub = random_token()[..22].to_string();
                match db.create_user(&sub, &name, &hash, email, opt(get(f, "name")), self.now()) {
                    Ok(()) => {
                        log("admin.user.create", &format!("user={name}"));
                        ok(user_page(&name), "User created.")
                    }
                    Err(e) => bad(back_users, &e),
                }
            }
            "/users/update" => {
                let email = opt(get(f, "email"));
                if email.is_some_and(|e| !valid_email(e)) {
                    return bad(user_page(&u), "That e-mail address does not look right.");
                }
                match db.update_user(&u, email, opt(get(f, "name"))) {
                    Ok(true) => {
                        log("admin.user.update", &format!("user={u}"));
                        ok(user_page(&u), "Saved.")
                    }
                    _ => bad(back_users, "No such user."),
                }
            }
            "/users/password" => {
                let pw = get(f, "password");
                if pw.chars().count() < MIN_PASSWORD {
                    return bad(
                        user_page(&u),
                        &format!("The password must be at least {MIN_PASSWORD} characters."),
                    );
                }
                let Ok(hash) = crate::auth::hash_password(pw) else {
                    return bad(user_page(&u), "Could not hash the password.");
                };
                match db.set_password(&u, &hash) {
                    Ok(true) => {
                        log("admin.user.password", &format!("user={u}"));
                        ok(
                            user_page(&u),
                            "Password set; the user's sessions and tokens ended.",
                        )
                    }
                    _ => bad(back_users, "No such user."),
                }
            }
            "/users/disable" | "/users/enable" => {
                if u == admin.username {
                    return bad(user_page(&u), "You cannot disable your own account.");
                }
                let disable = path.ends_with("disable");
                match db.set_disabled(&u, disable) {
                    Ok(true) => {
                        log(
                            if disable {
                                "admin.user.disable"
                            } else {
                                "admin.user.enable"
                            },
                            &format!("user={u}"),
                        );
                        ok(
                            user_page(&u),
                            if disable {
                                "Account disabled."
                            } else {
                                "Account enabled."
                            },
                        )
                    }
                    _ => bad(back_users, "No such user."),
                }
            }
            "/users/revoke" => match db.revoke_user(&u) {
                Ok(()) => {
                    log("admin.user.revoke", &format!("user={u}"));
                    ok(user_page(&u), "All sessions and tokens ended.")
                }
                Err(_) => bad(back_users, "No such user."),
            },
            "/users/session-revoke" => {
                let Some(user) = db.user_by_name(&u).ok().flatten() else {
                    return bad(back_users, "No such user.");
                };
                match db.delete_session_of(&user.id, get(f, "sid")) {
                    Ok(true) => {
                        log("admin.user.session_ended", &format!("user={u}"));
                        ok(user_page(&u), "Session ended.")
                    }
                    _ => bad(user_page(&u), "That session is already gone."),
                }
            }
            "/users/app-revoke" => {
                let Some(user) = db.user_by_name(&u).ok().flatten() else {
                    return bad(back_users, "No such user.");
                };
                match db.revoke_family_of(&user.id, get(f, "family")) {
                    Ok(true) => {
                        log("admin.user.app_disconnected", &format!("user={u}"));
                        ok(user_page(&u), "Application disconnected.")
                    }
                    _ => bad(user_page(&u), "Already disconnected."),
                }
            }
            "/users/totp-on" => {
                let mut secret = random_bytes::<20>();
                while secret.starts_with(crate::vault::MARKER) {
                    secret = random_bytes::<20>();
                }
                match db.set_totp(&u, &secret, self.now()) {
                    Ok(true) => {
                        log("admin.user.totp_on", &format!("user={u}"));
                        Done::Page(Response::html(
                            200,
                            page(
                                "Authenticator app",
                                &format!(
                                    "<h1>Authenticator app for {}</h1><p>Give this to the user now; it is not shown again.</p>\
                                     <p>Secret: <code>{}</code></p><p>URI: <code style=\"word-break:break-all\">{}</code></p>\
                                     <p><a href=\"{}\">Back to the user</a></p>",
                                    h(&u),
                                    crate::totp::base32(&secret),
                                    h(&crate::totp::otpauth_uri("Tebekey", &u, &secret)),
                                    user_page(&u),
                                ),
                            ),
                        ))
                    }
                    _ => bad(back_users, "No such user."),
                }
            }
            "/users/totp-off" => match db.remove_totp(&u) {
                Ok(true) => {
                    log("admin.user.totp_off", &format!("user={u}"));
                    ok(user_page(&u), "Authenticator app removed.")
                }
                _ => bad(user_page(&u), "There was no authenticator app."),
            },
            "/users/passkey-delete" => {
                let Some(user) = db.user_by_name(&u).ok().flatten() else {
                    return bad(back_users, "No such user.");
                };
                match db.delete_passkey(&user.id, get(f, "k")) {
                    Ok(true) => {
                        log("admin.user.passkey_removed", &format!("user={u}"));
                        ok(user_page(&u), "Passkey removed.")
                    }
                    _ => bad(user_page(&u), "No such passkey."),
                }
            }
            "/users/attr-set" => {
                match db.set_user_attr(&u, get(f, "attr").trim(), &lines(get(f, "values"))) {
                    Ok(true) => {
                        log(
                            "admin.user.attr_set",
                            &format!("user={u} attr={}", get(f, "attr").trim()),
                        );
                        ok(user_page(&u), "Attribute saved.")
                    }
                    Ok(false) => bad(back_users, "No such user."),
                    Err(e) => bad(user_page(&u), &e),
                }
            }
            "/users/attr-unset" => match db.unset_user_attr(&u, get(f, "attr")) {
                Ok(true) => {
                    log(
                        "admin.user.attr_unset",
                        &format!("user={u} attr={}", get(f, "attr")),
                    );
                    ok(user_page(&u), "Attribute removed.")
                }
                _ => bad(user_page(&u), "No such attribute."),
            },
            "/users/group-add" => match db.add_member(&g, &u) {
                Ok(()) => {
                    log("admin.group.member_add", &format!("group={g} user={u}"));
                    ok(user_page(&u), "Added to the group.")
                }
                Err(e) => bad(user_page(&u), &e),
            },
            "/users/group-remove" => self.remove_member(admin, &g, &u, user_page(&u)),
            "/users/delete" => {
                if u == admin.username {
                    return bad(user_page(&u), "You cannot delete your own account.");
                }
                if get(f, "confirm").trim() != u {
                    return bad(
                        user_page(&u),
                        "The confirmation did not match the user name.",
                    );
                }
                match db.delete_user(&u) {
                    Ok(true) => {
                        log("admin.user.delete", &format!("user={u}"));
                        ok(back_users, "User deleted.")
                    }
                    _ => bad(back_users, "No such user."),
                }
            }
            "/users/export" => match crate::userio::export_users(db) {
                Ok(doc) => {
                    log("admin.user.export", "");
                    let body = serde_json::to_string_pretty(&doc).unwrap_or_default();
                    Done::Page(Response::new(200, "application/json", body).with_header(
                        "content-disposition",
                        "attachment; filename=\"tebekey-users.json\"".into(),
                    ))
                }
                Err(e) => bad(back_users, &e),
            },
            "/users/import" => {
                let doc: serde_json::Value = match serde_json::from_str(get(f, "json")) {
                    Ok(d) => d,
                    Err(e) => return bad(back_users, &format!("That is not JSON: {e}")),
                };
                match crate::userio::import_users(db, &doc) {
                    Ok(r) => {
                        log(
                            "admin.user.import",
                            &format!("added={} skipped={}", r.added, r.skipped.len()),
                        );
                        let mut msg =
                            format!("{} user(s) imported, {} skipped.", r.added, r.skipped.len());
                        if !r.skipped.is_empty() {
                            let shown: Vec<&str> =
                                r.skipped.iter().take(5).map(String::as_str).collect();
                            msg.push_str(&format!(" Skipped {}", shown.join("; ")));
                        }
                        ok(back_users, &msg)
                    }
                    Err(e) => bad(back_users, &e),
                }
            }
            // -- groups --
            "/groups/create" => {
                let name = get(f, "name").trim().to_string();
                if !valid_username(&name) {
                    return bad(
                        "/admin/groups".into(),
                        "Group names use lower-case letters, digits and . _ - @.",
                    );
                }
                match db.create_group(&name, self.now()) {
                    Ok(()) => {
                        log("admin.group.create", &format!("group={name}"));
                        ok(group_page(&name), "Group created.")
                    }
                    Err(e) => bad("/admin/groups".into(), &e),
                }
            }
            "/groups/add" => match db.add_member(&g, &u) {
                Ok(()) => {
                    log("admin.group.member_add", &format!("group={g} user={u}"));
                    ok(group_page(&g), "Member added.")
                }
                Err(e) => bad(group_page(&g), &e),
            },
            "/groups/remove" => self.remove_member(admin, &g, &u, group_page(&g)),
            "/groups/delete" => {
                if self.admin_group.as_deref() == Some(g.as_str()) {
                    return bad(
                        group_page(&g),
                        "The administrators' group cannot be deleted here.",
                    );
                }
                match db.delete_group(&g) {
                    Ok(true) => {
                        log("admin.group.delete", &format!("group={g}"));
                        ok("/admin/groups".into(), "Group deleted.")
                    }
                    _ => bad("/admin/groups".into(), "No such group."),
                }
            }
            // -- OIDC clients --
            "/clients/create" => {
                let back = "/admin/clients".to_string();
                if !valid_client_id(&id) {
                    return bad(back, "Client IDs are 1-64 letters, digits and . _ -");
                }
                let (redirect, logout) = (lines(get(f, "redirect")), lines(get(f, "logout")));
                if redirect.is_empty() {
                    return bad(back, "At least one redirect URI is required.");
                }
                if let Some(x) = redirect.iter().chain(&logout).find(|u| !valid_redirect(u)) {
                    return bad(
                        back,
                        &format!(
                            "Invalid URI {x}: it must be absolute, without a fragment, and https unless it is loopback."
                        ),
                    );
                }
                let public = get(f, "public") == "1";
                let secret = (!public).then(random_token);
                let c = Client {
                    client_id: id.clone(),
                    secret_hash: secret.as_deref().map(token_hash),
                    name: opt(get(f, "name")).unwrap_or(&id).to_string(),
                    redirect_uris: redirect,
                    post_logout_uris: logout,
                };
                match db.create_client(&c, self.now()) {
                    Ok(()) => {
                        log("admin.client.create", &format!("client={id}"));
                        Done::Page(secret_page(&id, secret.as_deref(), &client_page(&id)))
                    }
                    Err(e) => bad(back, &e),
                }
            }
            "/clients/update" => {
                let (redirect, logout) = (lines(get(f, "redirect")), lines(get(f, "logout")));
                if redirect.is_empty() {
                    return bad(client_page(&id), "At least one redirect URI is required.");
                }
                if let Some(x) = redirect.iter().chain(&logout).find(|u| !valid_redirect(u)) {
                    return bad(client_page(&id), &format!("Invalid URI {x}."));
                }
                match db.update_client(&id, opt(get(f, "name")).unwrap_or(&id), &redirect, &logout)
                {
                    Ok(true) => {
                        log("admin.client.update", &format!("client={id}"));
                        ok(client_page(&id), "Saved.")
                    }
                    _ => bad("/admin/clients".into(), "No such application."),
                }
            }
            "/ldap/release" => {
                let names = split_names(get(f, "names"));
                match db.set_release_list("ldap", "ldap", &names) {
                    Ok(()) => {
                        log("admin.ldap.attrs", &format!("attrs={}", names.join(",")));
                        ok("/admin/users".into(), "Saved.")
                    }
                    Err(e) => bad("/admin/users".into(), &e),
                }
            }
            "/clients/release" => {
                let names = split_names(get(f, "names"));
                match db.set_release_list("oidc", &id, &names) {
                    Ok(()) => {
                        log(
                            "admin.client.attrs",
                            &format!("client={id} attrs={}", names.join(",")),
                        );
                        ok(client_page(&id), "Saved.")
                    }
                    Err(e) => bad(client_page(&id), &e),
                }
            }
            "/clients/rotate" => {
                let secret = random_token();
                match db.set_client_secret(&id, &token_hash(&secret)) {
                    Ok(true) => {
                        log("admin.client.secret_rotated", &format!("client={id}"));
                        Done::Page(secret_page(&id, Some(&secret), &client_page(&id)))
                    }
                    _ => bad(
                        client_page(&id),
                        "That application has no secret (it is a public client).",
                    ),
                }
            }
            "/clients/delete" => match db.delete_client(&id) {
                Ok(true) => {
                    log("admin.client.delete", &format!("client={id}"));
                    ok("/admin/clients".into(), "Application deleted.")
                }
                _ => bad("/admin/clients".into(), "No such application."),
            },
            // -- keys --
            "/keys/rotate" => match Provider::rotate_key(db) {
                Ok(kid) => {
                    let _ = self.reload_keys();
                    log("admin.key.rotate", &format!("kid={kid}"));
                    ok("/admin/keys".into(), "New signing key added.")
                }
                Err(e) => bad("/admin/keys".into(), &e),
            },
            #[cfg(feature = "saml")]
            p if p.starts_with("/saml/") => self.admin_saml_post(admin, p, f),
            _ => Done::Problem("/admin".into(), "Unknown action.".into()),
        }
    }

    /// Removing a member; an administrator cannot remove themselves from the
    /// administrators' group (the last admin would lock everyone out).
    fn remove_member(&self, admin: &User, group: &str, user: &str, back: String) -> Done {
        if self.admin_group.as_deref() == Some(group) && user == admin.username {
            return Done::Problem(
                back,
                "You cannot remove yourself from the administrators' group.".into(),
            );
        }
        match self.db.remove_member(group, user) {
            Ok(true) => {
                self.audit(
                    "admin.group.member_remove",
                    &admin.username,
                    &format!("group={group} user={user}"),
                );
                Done::Notice(back, "Removed from the group.".into())
            }
            _ => Done::Problem(back, "They were not a member.".into()),
        }
    }

    #[cfg(feature = "saml")]
    fn admin_saml_post(&self, admin: &User, path: &str, f: &Form) -> Done {
        let who = admin.username.as_str();
        let back = "/admin/saml".to_string();
        let id = get(f, "id").to_string();
        let sp_page = |e: &str| format!("/admin/saml/view?id={}", percent_encode(e));
        let check = |acs: &[String], name_id: &str, sign: &str| -> Result<(), String> {
            if acs.is_empty() {
                return Err("At least one assertion consumer service URL is required.".into());
            }
            if let Some(x) = acs.iter().find(|u| !valid_redirect(u)) {
                return Err(format!(
                    "Invalid URL {x}: it must be absolute, without a fragment, and https unless it is loopback."
                ));
            }
            if !["persistent", "email", "username"].contains(&name_id)
                || !["assertion", "response", "both"].contains(&sign)
            {
                return Err("Unknown name ID or signature setting.".into());
            }
            Ok(())
        };
        match path {
            "/saml/create" => {
                let (entity, acs) = match opt(get(f, "metadata")) {
                    Some(xml) => match crate::saml::parse_sp_metadata(xml) {
                        Ok(x) => x,
                        Err(e) => return Done::Problem(back, format!("Metadata: {e}")),
                    },
                    None => (get(f, "entity").trim().to_string(), lines(get(f, "acs"))),
                };
                if entity.is_empty() || entity.len() > 512 || entity.chars().any(|c| c.is_control())
                {
                    return Done::Problem(back, "An entity ID is required.".into());
                }
                let (name_id, sign) = (get(f, "name_id"), get(f, "sign"));
                if let Err(e) = check(&acs, name_id, sign) {
                    return Done::Problem(back, e);
                }
                let sp = ServiceProvider {
                    entity_id: entity.clone(),
                    name: opt(get(f, "name")).unwrap_or(&entity).to_string(),
                    acs_urls: acs,
                    name_id: name_id.into(),
                    sign: sign.into(),
                };
                if let Err(e) = self.ensure_saml_identity() {
                    return Done::Problem(back, e);
                }
                match self.db.create_sp(&sp, self.now()) {
                    Ok(()) => {
                        if let Some(xml) = opt(get(f, "metadata"))
                            && let Ok(Some((url, certs))) = crate::saml::parse_sp_slo(xml)
                        {
                            let _ = self.db.set_sp_slo(&entity, &url, &certs);
                        }
                        self.audit("admin.saml.sp_create", who, &format!("entity={entity}"));
                        Done::Notice(sp_page(&entity), "Service provider added.".into())
                    }
                    Err(e) => Done::Problem(back, e),
                }
            }
            "/saml/release" => {
                let names = split_names(get(f, "names"));
                match self.db.set_release_list("saml", &id, &names) {
                    Ok(()) => {
                        self.audit(
                            "admin.saml.attrs",
                            who,
                            &format!("entity={id} attrs={}", names.join(",")),
                        );
                        Done::Notice(sp_page(&id), "Saved.".into())
                    }
                    Err(e) => Done::Problem(sp_page(&id), e),
                }
            }
            "/saml/update" => {
                let acs = lines(get(f, "acs"));
                let (name_id, sign) = (get(f, "name_id"), get(f, "sign"));
                if let Err(e) = check(&acs, name_id, sign) {
                    return Done::Problem(sp_page(&id), e);
                }
                let sp = ServiceProvider {
                    entity_id: id.clone(),
                    name: opt(get(f, "name")).unwrap_or(&id).to_string(),
                    acs_urls: acs,
                    name_id: name_id.into(),
                    sign: sign.into(),
                };
                match self.db.update_sp(&sp) {
                    Ok(true) => {
                        self.audit("admin.saml.sp_update", who, &format!("entity={id}"));
                        Done::Notice(sp_page(&id), "Saved.".into())
                    }
                    _ => Done::Problem(back, "No such service provider.".into()),
                }
            }
            "/saml/delete" => match self.db.delete_sp(&id) {
                Ok(true) => {
                    self.audit("admin.saml.sp_delete", who, &format!("entity={id}"));
                    Done::Notice(back, "Service provider deleted.".into())
                }
                _ => Done::Problem(back, "No such service provider.".into()),
            },
            "/saml/key-rotate" => {
                let days = get(f, "days")
                    .trim()
                    .parse::<i64>()
                    .ok()
                    .filter(|d| (0..=365).contains(d));
                let Some(days) = days else {
                    return Done::Problem(back, "Days must be a number from 0 to 365.".into());
                };
                match self.rotate_saml_key(days * 86_400) {
                    Ok(k) => {
                        self.audit(
                            "admin.saml.key_rotate",
                            who,
                            &format!("key={k} days={days}"),
                        );
                        Done::Notice(
                            back,
                            format!("New certificate published; it signs after {days} day(s)."),
                        )
                    }
                    Err(e) => Done::Problem(back, e),
                }
            }
            "/saml/key-prune" => match self.prune_saml_keys() {
                Ok(n) => {
                    self.audit("admin.saml.key_prune", who, &format!("removed={n}"));
                    Done::Notice(back, format!("Removed {n} superseded certificate(s)."))
                }
                Err(e) => Done::Problem(back, e),
            },
            _ => Done::Problem("/admin".into(), "Unknown action.".into()),
        }
    }
}

/// Shortest password an administrator may set from the UI.
const MIN_PASSWORD: usize = 10;

/// "Confirm your password" with the pending change carried along as hidden fields.
fn reauth_page(path: &str, fields: &Form, error: Option<&str>) -> Response {
    let hidden: String = fields
        .iter()
        .map(|(k, v)| {
            format!(
                "<input type=\"hidden\" name=\"{}\" value=\"{}\">",
                h(k),
                h(v)
            )
        })
        .collect();
    let err = error.map_or(String::new(), |m| format!("<p class=\"err\">{}</p>", h(m)));
    Response::html(
        200,
        page(
            "Confirm",
            &format!(
                "<h1>Confirm your password</h1><p>You signed in a while ago. Enter your password to make this change.</p>{err}\
                 <form method=\"post\" action=\"/admin/reauth\">{hidden}<input type=\"hidden\" name=\"_path\" value=\"{}\">\
                 <input name=\"reauth_password\" type=\"password\" placeholder=\"Password\" autocomplete=\"current-password\" autofocus required>\
                 <button type=\"submit\">Confirm and continue</button></form><p><a href=\"/admin\">Cancel</a></p>",
                h(path)
            ),
        ),
    )
}

fn sep(path: &str) -> char {
    if path.contains('?') { '&' } else { '?' }
}

fn secret_page(id: &str, secret: Option<&str>, back: &str) -> Response {
    let body = match secret {
        Some(s) => format!(
            "<h1>Application {}</h1><p>The client secret is shown once. Store it now.</p><p><code>{}</code></p>",
            h(id),
            h(s)
        ),
        None => format!(
            "<h1>Application {}</h1><p>Public client: PKCE is required and there is no secret.</p>",
            h(id)
        ),
    };
    Response::html(
        200,
        page(
            "Application",
            &format!(
                "{body}<p><a href=\"{}\">Back to the application</a></p>",
                h(back)
            ),
        ),
    )
}

fn page(title: &str, inner: &str) -> String {
    crate::oidc::page(title, inner)
}

/// A one-button POST form.
fn form(action: &str, csrf: &str, fields: &str, button: &str, danger: bool) -> String {
    format!(
        "<form method=\"post\" action=\"{}\"><input type=\"hidden\" name=\"csrf\" value=\"{}\">{fields}<button{}>{}</button></form>",
        h(action),
        h(csrf),
        if danger { " class=\"danger\"" } else { "" },
        h(button)
    )
}

fn pager(base: &str, extra: &str, page_no: i64, total: i64, size: i64) -> String {
    let pages = (total + size - 1) / size;
    if pages <= 1 {
        return format!("<p class=\"meta\">{total} in total</p>");
    }
    let link = |p: i64, label: &str| format!("<a href=\"{base}?{extra}&amp;page={p}\">{label}</a>");
    format!(
        "<p class=\"meta\">{total} in total. Page {} of {pages}. {} {}</p>",
        page_no + 1,
        if page_no > 0 {
            link(page_no - 1, "Previous")
        } else {
            String::new()
        },
        if page_no + 1 < pages {
            link(page_no + 1, "Next")
        } else {
            String::new()
        },
    )
}

const CSS: &str = "body{font-family:system-ui,sans-serif;margin:0;color:#1b1b1f;background:#f6f6f8}\
header{display:flex;gap:1rem;align-items:center;background:#1b2a41;color:#fff;padding:.6rem 1rem;flex-wrap:wrap}\
header nav{display:flex;gap:.2rem;flex:1;flex-wrap:wrap}header a{color:#cfd8e6;text-decoration:none;padding:.3rem .6rem;border-radius:.3rem}\
header a.on,header a:hover{background:#34496b;color:#fff}main{max-width:62rem;margin:1rem auto;padding:0 1rem}\
table{border-collapse:collapse;width:100%;background:#fff}th,td{border-bottom:1px solid #e2e2e8;padding:.4rem .6rem;text-align:left;vertical-align:top;word-break:break-word}\
form{margin:.4rem 0}label{display:block;margin:.4rem 0;font-size:.9rem}input,select,textarea{display:block;width:100%;max-width:34rem;box-sizing:border-box;padding:.45rem;margin-top:.15rem;font:inherit}\
input[type=checkbox]{display:inline;width:auto}button{padding:.45rem .9rem;font:inherit;cursor:pointer}button.danger{color:#fff;background:#b00020;border:1px solid #8a0019}\
.row{display:flex;gap:.5rem}.row input{max-width:26rem}.row button{margin-top:.15rem}.ok{background:#e6f4ea;padding:.5rem .7rem;border-radius:.3rem}\
.err{color:#b00020;background:#fdecea;padding:.5rem .7rem;border-radius:.3rem}.tag{background:#eee;border-radius:.3rem;padding:.1rem .4rem;font-size:.8rem}\
.cards{display:flex;gap:.7rem;flex-wrap:wrap}.card{background:#fff;border:1px solid #e2e2e8;border-radius:.4rem;padding:.7rem 1rem;text-decoration:none;color:inherit;min-width:9rem}\
.card span{display:block;font-size:.85rem;color:#555}.card b{font-size:1.3rem}.meta{color:#555;font-size:.9rem}code{background:#eef;padding:.05rem .25rem;border-radius:.2rem}\
ul{padding-left:1.2rem}li form{display:inline}li button{padding:.1rem .5rem;font-size:.85rem}";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(lines(" a \n\n b\r\n"), vec!["a", "b"]);
        assert!(valid_client_id("my-app_1.x"));
        assert!(!valid_client_id("bad id"));
        assert!(!valid_client_id(""));
        assert!(valid_email("a@b.test"));
        assert!(!valid_email("no-at"));
        assert_eq!(sep("/a"), '?');
        assert_eq!(sep("/a?u=1"), '&');
    }
}
