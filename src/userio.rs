//! `user export` / `user import` as a library, shared by the command line and the web administration.

use crate::auth;
use crate::store::{Db, valid_attr_name};
use crate::util::{now, random_token};
use serde_json::{Value, json};

/// Every user with password hash, groups and custom attributes: `{"users": [...]}`.
pub fn export_users(db: &Db) -> Result<Value, String> {
    let users = db.list_users()?;
    let groups = db.list_groups()?;
    let attrs = db.all_user_attrs()?;
    let list: Vec<Value> = users
        .iter()
        .map(|u| {
            let g: Vec<&str> = groups
                .iter()
                .filter(|(_, ids)| ids.contains(&u.id))
                .map(|(n, _)| n.as_str())
                .collect();
            let mut v = json!({
                "username": u.username, "password_hash": u.password_hash,
                "email": u.email, "name": u.name, "disabled": u.disabled, "groups": g,
            });
            let m: serde_json::Map<String, Value> = attrs
                .get(&u.id)
                .into_iter()
                .flatten()
                .map(|(n, vals)| (n.clone(), json!(vals)))
                .collect();
            if !m.is_empty() {
                v["attributes"] = Value::Object(m);
            }
            v
        })
        .collect();
    let all: Vec<&str> = groups.iter().map(|(n, _)| n.as_str()).collect();
    let types: serde_json::Map<String, Value> = db
        .attr_types()
        .into_iter()
        .map(|(n, t)| (n, json!(t)))
        .collect();
    let mut doc = json!({ "users": list, "groups": all });
    if !types.is_empty() {
        doc["attribute_types"] = Value::Object(types);
    }
    Ok(doc)
}

pub struct ImportReport {
    pub added: usize,
    /// "name: reason" for users that were not imported
    pub skipped: Vec<String>,
}

type Planned = (
    String,
    String,
    Option<String>,
    Option<String>,
    bool,
    Vec<String>,
    Vec<(String, Vec<String>)>,
);

/// Imports `{"users": [...]}`. Everything is checked first, so a typo does not leave a
/// half-done import; users that already exist are skipped.
pub fn import_users(db: &Db, doc: &Value) -> Result<ImportReport, String> {
    let users = doc
        .get("users")
        .and_then(|v| v.as_array())
        .ok_or("expected {\"users\": [...]}")?;
    let mut types: Vec<(String, String)> = vec![];
    if let Some(m) = doc.get("attribute_types").and_then(|v| v.as_object()) {
        for (n, t) in m {
            match t.as_str() {
                Some(t @ ("int" | "bool")) if valid_attr_name(n) => {
                    types.push((n.clone(), t.to_string()))
                }
                _ => return Err(format!("bad attribute type for {n:?} (int or bool)")),
            }
        }
    }
    let mut plan: Vec<Planned> = vec![];
    for (i, u) in users.iter().enumerate() {
        let str_of = |k: &str| u.get(k).and_then(|v| v.as_str());
        let Some(name) = str_of("username") else {
            return Err(format!("user #{i}: username is missing"));
        };
        let hash = match (str_of("password"), str_of("password_hash")) {
            (Some(p), None) if !p.is_empty() => auth::hash_password(p)?,
            (None, Some(h)) if auth::is_argon2_hash(h) => h.to_string(),
            _ => {
                return Err(format!(
                    "{name}: give exactly one of `password` or `password_hash` (an argon2 hash; other schemes cannot be verified)"
                ));
            }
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
                if !valid_attr_name(an) || vals.is_empty() {
                    return Err(format!(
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
    let mut report = ImportReport {
        added: 0,
        skipped: vec![],
    };
    for (n, t) in &types {
        if db.attr_type(n) != *t {
            db.set_attr_type(n, t)?;
        }
    }
    for (name, hash, email, full, disabled, groups, attrs) in plan {
        let id = random_token()[..22].to_string();
        if db
            .create_user(&id, &name, &hash, email.as_deref(), full.as_deref(), now())
            .is_err()
        {
            report
                .skipped
                .push(format!("{name}: already exists or invalid"));
            continue;
        }
        if disabled {
            let _ = db.set_disabled(&name, true);
        }
        for g in groups {
            if !db.group_exists(&g).unwrap_or(false) {
                let _ = db.create_group(&g, now());
            }
            db.add_member(&g, &name)?;
        }
        for (an, av) in attrs {
            db.set_user_attr(&name, &an, &av)?;
        }
        report.added += 1;
    }
    Ok(report)
}
