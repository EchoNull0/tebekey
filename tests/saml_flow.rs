use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use tebekey::auth::hash_password;
use tebekey::oidc::*;
use tebekey::saml::*;
use tebekey::store::{Db, ServiceProvider};
use tebekey::util::*;

const ISS: &str = "https://id.example.test";
const SP: &str = "https://sp.example.test/metadata";
const ACS: &str = "https://sp.example.test/acs";
const NS_P: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const NS_A: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";

fn setup_with(sign: &str, name_id: &str) -> Provider {
    let db = Db::open_memory().unwrap();
    db.create_user(
        "id-alice",
        "alice",
        &hash_password("correct horse").unwrap(),
        Some("alice@example.test"),
        Some("Alice <&\"A\">"),
        0,
    )
    .unwrap();
    db.create_user(
        "id-bob",
        "bob",
        &hash_password("bobs password").unwrap(),
        None,
        None,
        0,
    )
    .unwrap();
    db.create_group("staff", 0).unwrap();
    db.add_member("staff", "alice").unwrap();
    db.create_sp(
        &ServiceProvider {
            entity_id: SP.into(),
            name: "Wiki".into(),
            acs_urls: vec![ACS.into(), "https://sp.example.test/acs2".into()],
            name_id: name_id.into(),
            sign: sign.into(),
        },
        0,
    )
    .unwrap();
    Provider::new(db, ISS).unwrap()
}

fn setup() -> Provider {
    setup_with("assertion", "persistent")
}

fn authn_xml(id: &str, extra_attrs: &str) -> String {
    format!(
        "<samlp:AuthnRequest xmlns:samlp=\"{NS_P}\" xmlns:saml=\"{NS_A}\" ID=\"{id}\" Version=\"2.0\" IssueInstant=\"2026-12-06T00:00:00Z\"{extra_attrs}><saml:Issuer>{SP}</saml:Issuer></samlp:AuthnRequest>"
    )
}

fn deflate_b64(xml: &str) -> String {
    STANDARD.encode(miniz_oxide::deflate::compress_to_vec(xml.as_bytes(), 6))
}

fn get(path: &str, query: &str, cookie: Option<&str>) -> Request {
    Request {
        client_ip: None,
        method: "GET".into(),
        path: path.into(),
        query: query.into(),
        cookie: cookie.map(Into::into),
        authorization: None,
        content_type: None,
        body: String::new(),
    }
}

fn post(path: &str, cookie: Option<&str>, body: &str) -> Request {
    Request {
        client_ip: None,
        method: "POST".into(),
        path: path.into(),
        query: String::new(),
        cookie: cookie.map(Into::into),
        authorization: None,
        content_type: Some("application/x-www-form-urlencoded".into()),
        body: body.into(),
    }
}

fn redirect_query(xml: &str, relay: &str) -> String {
    format!(
        "SAMLRequest={}&RelayState={}",
        percent_encode(&deflate_b64(xml)),
        percent_encode(relay)
    )
}

fn body(r: &Response) -> String {
    String::from_utf8_lossy(&r.body).to_string()
}

fn field(html: &str, name: &str) -> Option<String> {
    let key = format!("name=\"{name}\" value=\"");
    let i = html.find(&key)? + key.len();
    let v = &html[i..i + html[i..].find('"')?];
    Some(
        v.replace("&amp;", "&")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&#39;", "'"),
    )
}

fn cookies(r: &Response) -> Vec<(String, String)> {
    r.headers
        .iter()
        .filter(|(k, _)| k == "set-cookie")
        .map(|(_, v)| {
            let (n, val) = v.split(';').next().unwrap().split_once('=').unwrap();
            (n.to_string(), val.to_string())
        })
        .collect()
}

/// Logs alice in through the SAML login form; returns (the auto-post page, session cookie).
fn login(p: &Provider, xml: &str, relay: &str) -> (Response, String) {
    let page = p.handle(&get("/saml/sso", &redirect_query(xml, relay), None));
    assert_eq!(page.status, 200, "{}", body(&page));
    let html = body(&page);
    let csrf = field(&html, "csrf").unwrap();
    let form = format!(
        "csrf={}&SAMLRequest={}&RelayState={}&binding=redirect&username=alice&password={}",
        percent_encode(&csrf),
        percent_encode(&field(&html, "SAMLRequest").unwrap()),
        percent_encode(&field(&html, "RelayState").unwrap()),
        percent_encode("correct horse")
    );
    let r = p.handle(&post("/saml/sso", Some(&format!("wk_csrf={csrf}")), &form));
    assert_eq!(r.status, 200, "{}", body(&r));
    let session = cookies(&r)
        .into_iter()
        .find(|(n, _)| n == "wk_session")
        .unwrap()
        .1;
    (r, session)
}

fn response_xml(page: &Response) -> String {
    let html = body(page);
    assert!(
        html.contains("action=\"https://sp.example.test/acs\""),
        "{html}"
    );
    String::from_utf8(
        STANDARD
            .decode(field(&html, "SAMLResponse").unwrap())
            .unwrap(),
    )
    .unwrap()
}

#[test]
fn metadata_is_valid() {
    let p = setup();
    let r = p.handle(&get("/saml/metadata", "", None));
    assert_eq!(r.status, 200);
    let xml = body(&r);
    let doc = roxmltree::Document::parse(&xml).unwrap();
    let root = doc.root_element();
    assert_eq!(
        root.attribute("entityID"),
        Some(format!("{ISS}/saml/metadata").as_str())
    );
    let locs: Vec<_> = doc
        .descendants()
        .filter(|n| n.tag_name().name() == "SingleSignOnService")
        .map(|n| n.attribute("Location").unwrap())
        .collect();
    assert_eq!(locs, vec![format!("{ISS}/saml/sso"); 2]);
    let cert = doc
        .descendants()
        .find(|n| n.tag_name().name() == "X509Certificate")
        .unwrap()
        .text()
        .unwrap();
    assert!(STANDARD.decode(cert).unwrap().len() > 500);
    // stable across calls
    assert_eq!(body(&p.handle(&get("/saml/metadata", "", None))), xml);
}

#[test]
fn full_sp_initiated_flow_redirect_binding() {
    let p = setup();
    let xml = authn_xml(
        "_req123",
        &format!(
            " AssertionConsumerServiceURL=\"{ACS}\" ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\""
        ),
    );
    let (page, _) = login(&p, &xml, "relay/1?x=y");
    let html = body(&page);
    assert_eq!(field(&html, "RelayState").unwrap(), "relay/1?x=y");
    assert!(
        page.header("content-security-policy")
            .unwrap()
            .contains("script-src 'sha256-")
    );
    let resp = response_xml(&page);
    let doc = roxmltree::Document::parse(&resp).unwrap();
    let r = doc.root_element();
    assert_eq!(r.tag_name().namespace(), Some(NS_P));
    assert_eq!(r.attribute("InResponseTo"), Some("_req123"));
    assert_eq!(r.attribute("Destination"), Some(ACS));
    let has = |name: &str| {
        doc.descendants()
            .find(|n| n.is_element() && n.tag_name().name() == name)
            .unwrap_or_else(|| panic!("no {name}"))
    };
    assert_eq!(
        has("StatusCode").attribute("Value"),
        Some("urn:oasis:names:tc:SAML:2.0:status:Success")
    );
    let a = has("Assertion");
    assert!(a.attribute("ID").unwrap().starts_with('_'));
    let nid = has("NameID");
    assert_eq!(nid.text(), Some("id-alice"));
    assert_eq!(
        nid.attribute("Format"),
        Some("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent")
    );
    let scd = has("SubjectConfirmationData");
    assert_eq!(scd.attribute("Recipient"), Some(ACS));
    assert_eq!(scd.attribute("InResponseTo"), Some("_req123"));
    assert_eq!(has("Audience").text(), Some(SP));
    let c = has("Conditions");
    assert!(c.attribute("NotBefore").unwrap() < c.attribute("NotOnOrAfter").unwrap());
    // attributes, including characters that need escaping
    let attrs: std::collections::HashMap<String, Vec<String>> = doc
        .descendants()
        .filter(|n| n.tag_name().name() == "Attribute")
        .map(|n| {
            (
                n.attribute("Name").unwrap().to_string(),
                n.children()
                    .filter(|c| c.is_element())
                    .map(|c| c.text().unwrap().to_string())
                    .collect(),
            )
        })
        .collect();
    assert_eq!(attrs["uid"], vec!["alice"]);
    assert_eq!(attrs["displayName"], vec!["Alice <&\"A\">"]);
    assert_eq!(attrs["mail"], vec!["alice@example.test"]);
    assert_eq!(attrs["groups"], vec!["staff"]);
    // by default only the assertion is signed, and the signature sits right after the Issuer
    let sigs: Vec<_> = doc
        .descendants()
        .filter(|n| n.tag_name().name() == "Signature" && n.tag_name().namespace() == Some(NS_DS))
        .collect();
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0].parent().unwrap().tag_name().name(), "Assertion");
    let prev = sigs[0]
        .prev_siblings()
        .skip(1)
        .find(|n| n.is_element())
        .unwrap();
    assert_eq!(prev.tag_name().name(), "Issuer");
    let reference = doc
        .descendants()
        .find(|n| n.tag_name().name() == "Reference")
        .unwrap();
    assert_eq!(
        reference.attribute("URI").unwrap(),
        format!("#{}", a.attribute("ID").unwrap())
    );
}

#[test]
fn post_binding_and_session_reuse() {
    let p = setup();
    let xml = authn_xml("_a1", "");
    let (_, session) = login(&p, &xml, "");
    let cookie = format!("wk_session={session}");
    // second request over the POST binding is answered without a login form
    let r = p.handle(&post(
        "/saml/sso",
        Some(&cookie),
        &format!(
            "SAMLRequest={}&RelayState=r2",
            percent_encode(&STANDARD.encode(authn_xml("_a2", "")))
        ),
    ));
    assert_eq!(r.status, 200);
    let resp = response_xml(&r);
    assert!(resp.contains("InResponseTo=\"_a2\""));
    assert_eq!(field(&body(&r), "RelayState").unwrap(), "r2");
    // ... and so is a redirect-binding one
    let r = p.handle(&get(
        "/saml/sso",
        &redirect_query(&authn_xml("_a3", ""), ""),
        Some(&cookie),
    ));
    assert!(response_xml(&r).contains("InResponseTo=\"_a3\""));
    // ForceAuthn demands a new login
    let r = p.handle(&get(
        "/saml/sso",
        &redirect_query(&authn_xml("_a4", " ForceAuthn=\"true\""), ""),
        Some(&cookie),
    ));
    assert!(body(&r).contains("name=\"password\""));
}

#[test]
fn passive_request_without_session_gets_no_passive() {
    let p = setup();
    let r = p.handle(&get(
        "/saml/sso",
        &redirect_query(&authn_xml("_p1", " IsPassive=\"true\""), ""),
        None,
    ));
    let resp = response_xml(&r);
    assert!(resp.contains("urn:oasis:names:tc:SAML:2.0:status:NoPassive"));
    assert!(!resp.contains("<saml:Assertion"));
}

#[test]
fn bad_requests_never_redirect_or_issue() {
    let p = setup();
    let denied = |q: String| {
        let r = p.handle(&get("/saml/sso", &q, None));
        assert_eq!(r.status, 400, "{q}");
        assert!(!body(&r).contains("SAMLResponse"));
    };
    // unknown service provider
    denied(redirect_query(
        &authn_xml("_x", "").replace(SP, "https://evil.example.test/sp"),
        "",
    ));
    // ACS URL that is not registered
    denied(redirect_query(
        &authn_xml(
            "_x",
            " AssertionConsumerServiceURL=\"https://evil.example.test/acs\"",
        ),
        "",
    ));
    denied(redirect_query(
        &authn_xml(
            "_x",
            " AssertionConsumerServiceURL=\"https://sp.example.test/acs/\"",
        ),
        "",
    ));
    // meant for another IdP
    denied(redirect_query(
        &authn_xml("_x", " Destination=\"https://other.example.test/sso\""),
        "",
    ));
    // unsupported response binding
    denied(redirect_query(
        &authn_xml(
            "_x",
            " ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact\"",
        ),
        "",
    ));
    // malformed ID, wrong version, wrong element, no issuer
    denied(redirect_query(&authn_xml("1bad id", ""), ""));
    denied(redirect_query(
        &authn_xml("_x", "").replace("Version=\"2.0\"", "Version=\"1.1\""),
        "",
    ));
    denied(redirect_query(
        &authn_xml("_x", "").replace("AuthnRequest", "LogoutRequest"),
        "",
    ));
    denied(redirect_query(
        &authn_xml("_x", "").replace(&format!("<saml:Issuer>{SP}</saml:Issuer>"), ""),
        "",
    ));
    // XXE and entity tricks
    denied(redirect_query(
        &format!(
            "<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///etc/passwd\">]>{}",
            authn_xml("_x", "")
        ),
        "",
    ));
    denied(redirect_query(
        &format!("<!doctype x>{}", authn_xml("_x", "")),
        "",
    ));
    // garbage, not base64, huge relay state, missing request
    denied("SAMLRequest=%21%21%21".into());
    denied("SAMLRequest=AAAA".into());
    denied(format!(
        "{}&RelayState={}",
        redirect_query(&authn_xml("_x", ""), "")[..].trim_end_matches("&RelayState="),
        "r".repeat(200)
    ));
    denied("RelayState=x".into());
    // a deflate bomb: 10 MiB of zeros compresses to ~10 KiB
    let bomb = STANDARD.encode(miniz_oxide::deflate::compress_to_vec(
        &vec![b' '; 10 * 1024 * 1024],
        9,
    ));
    denied(format!("SAMLRequest={}", percent_encode(&bomb)));
    // billion-laughs style node explosion within the size limit
    let many = format!("<a>{}</a>", "<b/>".repeat(10_000));
    denied(redirect_query(&many, ""));
}

#[test]
fn login_form_protections() {
    let p = setup();
    let xml = authn_xml("_l1", "");
    let page = p.handle(&get("/saml/sso", &redirect_query(&xml, "r"), None));
    let html = body(&page);
    let csrf = field(&html, "csrf").unwrap();
    let base = format!(
        "SAMLRequest={}&RelayState=r&binding=redirect&username=alice",
        percent_encode(&field(&html, "SAMLRequest").unwrap())
    );
    // no csrf cookie / mismatching csrf
    assert_eq!(
        p.handle(&post(
            "/saml/sso",
            None,
            &format!("{base}&csrf={csrf}&password=correct%20horse")
        ))
        .status,
        400
    );
    assert_eq!(
        p.handle(&post(
            "/saml/sso",
            Some("wk_csrf=other"),
            &format!("{base}&csrf={csrf}&password=correct%20horse")
        ))
        .status,
        400
    );
    // wrong password: form again, no assertion, no session
    let r = p.handle(&post(
        "/saml/sso",
        Some(&format!("wk_csrf={csrf}")),
        &format!("{base}&csrf={csrf}&password=nope"),
    ));
    assert!(body(&r).contains("Wrong username or password"));
    assert!(!cookies(&r).iter().any(|(n, _)| n == "wk_session"));
    assert!(!body(&r).contains("SAMLResponse"));
    // the request is carried through the retry
    assert!(field(&body(&r), "SAMLRequest").is_some());
}

#[test]
fn signing_modes() {
    let count = |p: &Provider| -> (usize, String) {
        let (page, _) = login(p, &authn_xml("_m1", ""), "");
        let xml = response_xml(&page);
        let doc = roxmltree::Document::parse(&xml).unwrap();
        let mut parents: Vec<String> = doc
            .descendants()
            .filter(|n| n.tag_name().name() == "Signature")
            .map(|n| n.parent().unwrap().tag_name().name().to_string())
            .collect();
        parents.sort();
        (parents.len(), parents.join(","))
    };
    assert_eq!(
        count(&setup_with("assertion", "persistent")),
        (1, "Assertion".into())
    );
    assert_eq!(
        count(&setup_with("response", "persistent")),
        (1, "Response".into())
    );
    assert_eq!(
        count(&setup_with("both", "persistent")),
        (2, "Assertion,Response".into())
    );
}

#[test]
fn name_id_modes() {
    let id = |mode: &str| -> String {
        let p = setup_with("assertion", mode);
        let (page, _) = login(&p, &authn_xml("_n1", ""), "");
        let xml = response_xml(&page);
        let doc = roxmltree::Document::parse(&xml).unwrap();
        let n = doc
            .descendants()
            .find(|n| n.tag_name().name() == "NameID")
            .unwrap();
        format!(
            "{}|{}",
            n.text().unwrap(),
            n.attribute("Format").unwrap().rsplit(':').next().unwrap()
        )
    };
    assert_eq!(id("persistent"), "id-alice|persistent");
    assert_eq!(id("email"), "alice@example.test|emailAddress");
    assert_eq!(id("username"), "alice|unspecified");
    // email requested but the account has none: an error page, not an assertion
    let p = setup_with("assertion", "email");
    let page = p.handle(&get(
        "/saml/sso",
        &redirect_query(&authn_xml("_n2", ""), ""),
        None,
    ));
    let html = body(&page);
    let csrf = field(&html, "csrf").unwrap();
    let form = format!(
        "csrf={csrf}&SAMLRequest={}&RelayState=&binding=redirect&username=bob&password={}",
        percent_encode(&field(&html, "SAMLRequest").unwrap()),
        percent_encode("bobs password")
    );
    let r = p.handle(&post("/saml/sso", Some(&format!("wk_csrf={csrf}")), &form));
    assert_eq!(r.status, 400);
    assert!(!body(&r).contains("SAMLResponse"));
}

#[test]
fn disabled_user_session_does_not_get_assertion() {
    let p = setup();
    let (_, session) = login(&p, &authn_xml("_d1", ""), "");
    p.db.set_disabled("alice", true).unwrap();
    let r = p.handle(&get(
        "/saml/sso",
        &redirect_query(&authn_xml("_d2", ""), ""),
        Some(&format!("wk_session={session}")),
    ));
    assert!(!body(&r).contains("SAMLResponse"));
}

#[test]
fn metadata_import() {
    let xml = format!(
        "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"https://sp.example.test/m\"><md:SPSSODescriptor protocolSupportEnumeration=\"{NS_P}\">\
         <md:AssertionConsumerService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"https://sp.example.test/acs\" index=\"0\"/>\
         <md:AssertionConsumerService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Artifact\" Location=\"https://sp.example.test/art\" index=\"1\"/>\
         </md:SPSSODescriptor></md:EntityDescriptor>"
    );
    let (e, urls) = parse_sp_metadata(&xml).unwrap();
    assert_eq!(e, "https://sp.example.test/m");
    assert_eq!(urls, vec!["https://sp.example.test/acs"]);
    assert!(parse_sp_metadata("<a/>").is_err());
    assert!(parse_sp_metadata(&xml.replace("HTTP-POST", "HTTP-Redirect")).is_err());
    assert!(parse_sp_metadata("<!DOCTYPE a [<!ENTITY x \"y\">]><a/>").is_err());
}

#[test]
fn fuzz_authn_parser_never_panics() {
    let seed = authn_xml(
        "_f",
        &format!(" AssertionConsumerServiceURL=\"{ACS}\" ForceAuthn=\"true\""),
    );
    let mut x: u64 = 0xdead_beef_cafe_f00d;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..30_000 {
        let mut b = seed.clone().into_bytes();
        for _ in 0..(next() % 5) {
            let i = (next() as usize) % b.len();
            match next() % 3 {
                0 => b[i] = next() as u8,
                1 => {
                    b.remove(i);
                }
                _ => b.insert(i, next() as u8),
            }
        }
        if let Ok(s) = String::from_utf8(b) {
            let _ = parse_authn_request(&s);
        }
    }
    for _ in 0..20_000 {
        let n = (next() % 200) as usize;
        let junk: Vec<u8> = (0..n).map(|_| next() as u8).collect();
        let _ = decode_authn_request(&STANDARD.encode(&junk), true);
        let _ = decode_authn_request(&STANDARD.encode(&junk), false);
    }
}

#[test]
fn fuzz_logout_and_metadata_parsers_never_panic() {
    let logout = "<samlp:LogoutRequest xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_l1\" Version=\"2.0\" Destination=\"https://idp.example.test/saml/slo\"><saml:Issuer>https://sp.example.test/m</saml:Issuer></samlp:LogoutRequest>";
    let meta = format!(
        "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"https://sp.example.test/m\"><md:SPSSODescriptor protocolSupportEnumeration=\"{NS_P}\">\
         <md:KeyDescriptor use=\"signing\"><KeyInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><X509Data><X509Certificate>AAAA</X509Certificate></X509Data></KeyInfo></md:KeyDescriptor>\
         <md:SingleLogoutService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"https://sp.example.test/slo\"/>\
         <md:AssertionConsumerService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"https://sp.example.test/acs\" index=\"0\"/>\
         </md:SPSSODescriptor></md:EntityDescriptor>"
    );
    let mut x: u64 = 0x0bad_c0de_1234_5678;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for seed in [logout.to_string(), meta] {
        for _ in 0..20_000 {
            let mut b = seed.clone().into_bytes();
            for _ in 0..(next() % 5) {
                let i = (next() as usize) % b.len();
                match next() % 3 {
                    0 => b[i] = next() as u8,
                    1 => {
                        b.remove(i);
                    }
                    _ => b.insert(i, next() as u8),
                }
            }
            if let Ok(s) = String::from_utf8(b) {
                let _ = parse_sp_metadata(&s);
                let _ = parse_sp_slo(&s);
            }
        }
    }
    for _ in 0..20_000 {
        let n = (next() % 200) as usize;
        let junk: Vec<u8> = (0..n).map(|_| next() as u8).collect();
        let _ = decode_logout_request(&STANDARD.encode(&junk));
    }
    // valid deflated logout request still decodes
    let deflated = miniz_oxide::deflate::compress_to_vec(logout.as_bytes(), 6);
    let r = decode_logout_request(&STANDARD.encode(deflated)).unwrap();
    assert_eq!(r.issuer, "https://sp.example.test/m");
}

fn metadata_certs(p: &Provider) -> Vec<String> {
    let xml = body(&p.handle(&get("/saml/metadata", "", None)));
    let doc = roxmltree::Document::parse(&xml).unwrap();
    doc.descendants()
        .filter(|n| n.tag_name().name() == "X509Certificate")
        .map(|n| n.text().unwrap().to_string())
        .collect()
}

/// The certificate the response was signed with (carried in its KeyInfo).
fn signing_cert(p: &Provider, id: &str) -> String {
    let xml = authn_xml(id, &format!(" AssertionConsumerServiceURL=\"{ACS}\""));
    let (page, _) = login(p, &xml, "r");
    let resp = response_xml(&page);
    let doc = roxmltree::Document::parse(&resp).unwrap();
    doc.descendants()
        .find(|n| n.tag_name().name() == "X509Certificate")
        .unwrap()
        .text()
        .unwrap()
        .to_string()
}

#[test]
fn key_rotation_publishes_first_and_signs_after_the_delay() {
    let p = setup();
    let old = metadata_certs(&p);
    assert_eq!(old.len(), 1);
    assert_eq!(signing_cert(&p, "_a"), old[0]);

    let id = p.rotate_saml_key(1000).unwrap();
    assert_eq!(id, 2);
    let both = metadata_certs(&p);
    assert_eq!(both.len(), 2, "the new certificate is published at once");
    assert_eq!(both[0], old[0], "the key still signing is listed first");
    let new = both[1].clone();
    assert_ne!(new, old[0]);
    // until the delay has passed, responses still carry the old key
    assert_eq!(signing_cert(&p, "_b"), old[0]);
    assert_eq!(p.prune_saml_keys().unwrap(), 0, "nothing is superseded yet");
    assert_eq!(metadata_certs(&p).len(), 2);

    p.advance_clock(1001);
    assert_eq!(signing_cert(&p, "_c"), new);
    assert_eq!(
        metadata_certs(&p)[0],
        new,
        "the signing key moves to the front"
    );
    assert_eq!(
        metadata_certs(&p).len(),
        2,
        "the old one is still published"
    );
    // prune drops the superseded key and keeps signing
    assert_eq!(p.prune_saml_keys().unwrap(), 1);
    assert_eq!(metadata_certs(&p), vec![new.clone()]);
    assert_eq!(signing_cert(&p, "_d"), new);
    let report = p.saml_key_report().unwrap();
    assert_eq!(report.len(), 1);
    assert!(report[0].contains("signing"));
}

#[test]
fn rotating_twice_before_the_first_starts_keeps_the_newest_started_key() {
    let p = setup();
    let first = metadata_certs(&p)[0].clone();
    p.rotate_saml_key(100).unwrap();
    p.rotate_saml_key(200).unwrap();
    assert_eq!(metadata_certs(&p).len(), 3);
    p.advance_clock(150);
    // key 2 has started, key 3 has not
    assert_ne!(signing_cert(&p, "_e"), first);
    p.advance_clock(100);
    let last = metadata_certs(&p)[0].clone();
    assert_eq!(signing_cert(&p, "_f"), last);
    assert_eq!(p.prune_saml_keys().unwrap(), 2);
}

// ---- single logout ----

fn sp_metadata_with_slo(cert: &[u8]) -> String {
    format!(
        "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" entityID=\"{SP}\"><md:SPSSODescriptor protocolSupportEnumeration=\"{NS_P}\">\
         <md:KeyDescriptor use=\"signing\"><ds:KeyInfo xmlns:ds=\"{NS_DS}\"><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>\
         <md:SingleLogoutService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect\" Location=\"https://sp.example.test/slo\"/>\
         <md:AssertionConsumerService Binding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\" Location=\"{ACS}\" index=\"0\"/>\
         </md:SPSSODescriptor></md:EntityDescriptor>",
        STANDARD.encode(cert)
    )
}

fn signed_logout_query(
    key: &tebekey::jwt::SigningKeyPair,
    id: &str,
    relay: &str,
    destination: &str,
) -> String {
    let xml = format!(
        "<samlp:LogoutRequest xmlns:samlp=\"{NS_P}\" xmlns:saml=\"{NS_A}\" ID=\"{id}\" Version=\"2.0\" IssueInstant=\"2026-12-06T00:00:00Z\" Destination=\"{destination}\">\
         <saml:Issuer>{SP}</saml:Issuer><saml:NameID>x</saml:NameID></samlp:LogoutRequest>"
    );
    let mut q = format!("SAMLRequest={}", percent_encode(&deflate_b64(&xml)));
    if !relay.is_empty() {
        q.push_str(&format!("&RelayState={}", percent_encode(relay)));
    }
    q.push_str(&format!(
        "&SigAlg={}",
        percent_encode("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256")
    ));
    let sig = STANDARD.encode(key.sign_bytes(q.as_bytes()));
    q.push_str(&format!("&Signature={}", percent_encode(&sig)));
    q
}

#[test]
fn single_logout_ends_the_session_and_answers_signed() {
    let p = setup();
    let key = tebekey::jwt::SigningKeyPair::generate("sp".into());
    let cert = self_signed_cert(&key, "sp", 0);
    let md = sp_metadata_with_slo(&cert);
    let (url, certs) = parse_sp_slo(&md).unwrap().unwrap();
    assert_eq!(url, "https://sp.example.test/slo");
    p.db.set_sp_slo(SP, &url, &certs).unwrap();

    // the IdP metadata advertises the endpoint
    let m = body(&p.handle(&get("/saml/metadata", "", None)));
    assert!(
        m.contains("SingleLogoutService") && m.contains("https://id.example.test/saml/slo"),
        "{m}"
    );

    let (_, session) = login(&p, &authn_xml("_l1", ""), "");
    let cookie = format!("wk_session={session}");
    let live = |s: &str| p.db.session(&token_hash(s), now_secs()).unwrap().is_some();
    assert!(live(&session), "signed in before logout");

    let q = signed_logout_query(&key, "_lo1", "rs", "https://id.example.test/saml/slo");
    let r = p.handle(&get("/saml/slo", &q, Some(&cookie)));
    assert_eq!(r.status, 303, "{}", body(&r));
    let loc = r.header("location").unwrap().to_string();
    assert!(
        loc.starts_with("https://sp.example.test/slo?SAMLResponse="),
        "{loc}"
    );
    assert!(loc.contains("&RelayState=rs&SigAlg="), "{loc}");
    // the answer carries the IdP's signature over exactly what precedes it
    let (signed, sig) = loc
        .split_once("?")
        .unwrap()
        .1
        .rsplit_once("&Signature=")
        .unwrap();
    let sig = STANDARD.decode(percent_decode(sig).unwrap()).unwrap();
    let identity_cert = p.db.saml_keys().unwrap()[0].cert.clone();
    let spki = spki_of_certificate(&identity_cert).unwrap();
    assert!(tebekey::jwt::verify_rsa_sha256(
        &spki,
        signed.as_bytes(),
        &sig
    ));
    // and says Success, in reply to our request
    let resp = percent_decode(
        signed
            .split('&')
            .next()
            .unwrap()
            .trim_start_matches("SAMLResponse="),
    )
    .unwrap();
    let xml = miniz_oxide::inflate::decompress_to_vec(&STANDARD.decode(resp).unwrap()).unwrap();
    let xml = String::from_utf8(xml).unwrap();
    assert!(
        xml.contains("InResponseTo=\"_lo1\"") && xml.contains("status:Success"),
        "{xml}"
    );
    // the IdP session is gone
    assert!(!live(&session), "session must have ended");
}

#[test]
fn single_logout_refuses_unsigned_forged_and_misaddressed_requests() {
    let p = setup();
    let key = tebekey::jwt::SigningKeyPair::generate("sp".into());
    let cert = self_signed_cert(&key, "sp", 0);
    let (url, certs) = parse_sp_slo(&sp_metadata_with_slo(&cert)).unwrap().unwrap();
    p.db.set_sp_slo(SP, &url, &certs).unwrap();
    let (_, session) = login(&p, &authn_xml("_l1", ""), "");
    let cookie = format!("wk_session={session}");
    let still_in = || {
        p.db.session(&token_hash(&session), now_secs())
            .unwrap()
            .is_some()
    };
    let dest = "https://id.example.test/saml/slo";

    // unsigned
    let unsigned = redirect_query(
        &format!(
            "<samlp:LogoutRequest xmlns:samlp=\"{NS_P}\" xmlns:saml=\"{NS_A}\" ID=\"_x\" Version=\"2.0\"><saml:Issuer>{SP}</saml:Issuer></samlp:LogoutRequest>"
        ),
        "",
    );
    assert_eq!(
        p.handle(&get("/saml/slo", &unsigned, Some(&cookie))).status,
        400
    );
    // signed by somebody else
    let other = tebekey::jwt::SigningKeyPair::generate("o".into());
    let q = signed_logout_query(&other, "_x", "", dest);
    assert_eq!(p.handle(&get("/saml/slo", &q, Some(&cookie))).status, 400);
    // tampered after signing (relay state changed)
    let q = signed_logout_query(&key, "_x", "a", dest).replace("RelayState=a", "RelayState=b");
    assert_eq!(p.handle(&get("/saml/slo", &q, Some(&cookie))).status, 400);
    // meant for another IdP
    let q = signed_logout_query(&key, "_x", "", "https://other.example.test/saml/slo");
    assert_eq!(p.handle(&get("/saml/slo", &q, Some(&cookie))).status, 400);
    assert!(still_in(), "no refused request may end the session");
    // an SP without logout settings
    let key2 = tebekey::jwt::SigningKeyPair::generate("n".into());
    let p2 = setup();
    let q = signed_logout_query(&key2, "_x", "", dest);
    assert_eq!(p2.handle(&get("/saml/slo", &q, None)).status, 400);
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[test]
fn custom_attributes_are_released_in_the_assertion() {
    let p = setup();
    p.db.set_user_attr("alice", "department", &["eng".into(), "ops".into()])
        .unwrap();
    p.db.set_user_attr("alice", "employeeNumber", &["42".into()])
        .unwrap();
    assert!(
        p.db.set_user_attr("alice", "mail", &["x".into()]).is_err(),
        "reserved"
    );
    p.db.set_user_attr("alice", "private", &["x".into()])
        .unwrap();
    // nothing is released until the administrator lists it
    let (page, _) = login(&p, &authn_xml("_c0", ""), "");
    assert!(!response_xml(&page).contains("department"));
    p.db.set_release_list("saml", SP, &["department".into(), "employeeNumber".into()])
        .unwrap();
    let (page, _) = login(&p, &authn_xml("_c1", ""), "");
    let xml = response_xml(&page);
    assert!(xml.contains("Name=\"department\""), "{xml}");
    let doc = roxmltree::Document::parse(&xml).unwrap();
    let values = |name: &str| -> Vec<String> {
        doc.descendants()
            .find(|n| n.tag_name().name() == "Attribute" && n.attribute("Name") == Some(name))
            .map(|a| {
                a.children()
                    .filter(|c| c.is_element())
                    .filter_map(|c| c.text().map(String::from))
                    .collect()
            })
            .unwrap_or_default()
    };
    assert_eq!(values("department"), vec!["eng", "ops"]);
    assert_eq!(values("employeeNumber"), vec!["42"]);
    assert_eq!(values("uid"), vec!["alice"]);
    assert!(
        values("private").is_empty(),
        "unlisted attributes stay home"
    );
    p.db.set_release_list("saml", SP, &["*".into()]).unwrap();
    let (page, _) = login(&p, &authn_xml("_c2", ""), "");
    assert!(response_xml(&page).contains("Name=\"private\""));
}

#[test]
fn typed_attributes_carry_xsi_types_in_the_assertion() {
    let p = setup();
    p.db.set_user_attr("alice", "level", &["7".into()]).unwrap();
    p.db.set_user_attr("alice", "admin", &["false".into()])
        .unwrap();
    p.db.set_attr_type("level", "int").unwrap();
    p.db.set_attr_type("admin", "bool").unwrap();
    p.db.set_release_list("saml", SP, &["*".into()]).unwrap();
    let (page, _) = login(&p, &authn_xml("_t1", ""), "");
    let xml = response_xml(&page);
    let doc = roxmltree::Document::parse(&xml).unwrap();
    let xsi = "http://www.w3.org/2001/XMLSchema-instance";
    let value = |name: &str| {
        doc.descendants()
            .find(|n| n.tag_name().name() == "Attribute" && n.attribute("Name") == Some(name))
            .and_then(|a| a.children().find(|c| c.is_element()))
            .map(|v| {
                (
                    v.text().unwrap().to_string(),
                    v.attribute((xsi, "type")).map(String::from),
                )
            })
            .unwrap()
    };
    assert_eq!(value("level"), ("7".into(), Some("xs:integer".into())));
    assert_eq!(value("admin"), ("false".into(), Some("xs:boolean".into())));
    assert_eq!(value("uid"), ("alice".into(), None));
}
