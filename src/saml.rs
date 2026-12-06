//! SAML 2.0 identity provider: Web Browser SSO, SP-initiated, with the
//! HTTP-Redirect and HTTP-POST bindings in and HTTP-POST out.
//!
//! Signing is done on XML we generate ourselves, already in exclusive
//! canonical form (sorted attributes, no whitespace, no self-closing tags),
//! so no general XML canonicalizer is needed and none of the XML-signature
//! *verification* attack surface exists: we parse AuthnRequests with a strict
//! parser but never validate a signature on untrusted XML.
//!
//! Not supported (on purpose, for now): IdP-initiated SSO, artifact binding,
//! single logout, encrypted assertions, signed AuthnRequests (unsigned ones
//! are safe here because the response only ever goes to a registered ACS URL).

use crate::ber::{concat, enc_int, octets, tlv};
use crate::jwt::SigningKeyPair;
use crate::oidc::{
    LoginStep, Provider, Request, Response, code_form, cookie_value, error_page, login_form,
};
use crate::store::{ServiceProvider, User};
use crate::util::*;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

const NS_SAML: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const NS_SAMLP: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
const NS_MD: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const NS_DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const BINDING_POST: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST";
const BINDING_REDIRECT: &str = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect";
const NAMEID_PERSISTENT: &str = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";
const NAMEID_EMAIL: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
const NAMEID_UNSPECIFIED: &str = "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified";
const ASSERTION_TTL: i64 = 300;
const MAX_REQUEST_XML: usize = 64 * 1024;
const MAX_XML_NODES: u32 = 2000;
const AUTO_POST_SCRIPT: &str = "document.forms[0].submit()";

// ---- XML escaping exactly as canonical XML writes it ----

fn text(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '\r' => o.push_str("&#xD;"),
            c if (c as u32) < 0x20 && c != '\n' && c != '\t' => {}
            c => o.push(c),
        }
    }
    o
}

fn attr(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '"' => o.push_str("&quot;"),
            '\t' => o.push_str("&#x9;"),
            '\n' => o.push_str("&#xA;"),
            '\r' => o.push_str("&#xD;"),
            c if (c as u32) < 0x20 => {}
            c => o.push(c),
        }
    }
    o
}

// ---- self-signed certificate (hand-built DER with our own encoder) ----

fn der_oid(bytes: &[u8]) -> Vec<u8> {
    tlv(0x06, bytes)
}

fn name_cn(cn: &str) -> Vec<u8> {
    let cn_oid = der_oid(&[0x55, 0x04, 0x03]);
    tlv(
        0x30,
        &tlv(
            0x31,
            &tlv(0x30, &concat(&[cn_oid, octets(0x0C, cn.as_bytes())])),
        ),
    )
}

fn utc_time(secs: i64) -> Vec<u8> {
    let s = iso8601(secs); // 2026-12-06T12:00:00Z
    let t = format!(
        "{}{}{}{}{}{}Z",
        &s[2..4],
        &s[5..7],
        &s[8..10],
        &s[11..13],
        &s[14..16],
        &s[17..19]
    );
    octets(0x17, t.as_bytes())
}

pub fn self_signed_cert(key: &SigningKeyPair, cn: &str, now: i64) -> Vec<u8> {
    // sha256WithRSAEncryption
    let sig_alg = tlv(
        0x30,
        &concat(&[
            der_oid(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B]),
            vec![0x05, 0x00],
        ]),
    );
    let mut serial = random_bytes::<9>().to_vec();
    serial[0] = (serial[0] & 0x7f) | 0x40; // positive, minimal encoding
    let tbs = tlv(
        0x30,
        &concat(&[
            tlv(0xA0, &enc_int(0x02, 2)),
            tlv(0x02, &serial),
            sig_alg.clone(),
            name_cn(cn),
            tlv(
                0x30,
                &concat(&[utc_time(now - 86400), utc_time(now + 20 * 365 * 86400)]),
            ),
            name_cn(cn),
            key.public_key_der(),
        ]),
    );
    let sig = key.sign_bytes(&tbs);
    let mut bits = vec![0u8];
    bits.extend_from_slice(&sig);
    tlv(0x30, &concat(&[tbs, sig_alg, tlv(0x03, &bits)]))
}

// ---- the IdP's signing identity ----

pub struct Identity {
    pub key: SigningKeyPair,
    pub cert: Vec<u8>,
}

/// The key that signs at `now`: the newest one whose start time has come.
fn signing_key(keys: &[crate::store::SamlKey], now: i64) -> Option<&crate::store::SamlKey> {
    keys.iter()
        .filter(|k| k.active_from <= now)
        .max_by_key(|k| (k.active_from, k.id))
}

impl Provider {
    fn new_saml_key(&self) -> (SigningKeyPair, Vec<u8>) {
        let key = SigningKeyPair::generate("saml".into());
        let host = self
            .issuer
            .split("://")
            .nth(1)
            .unwrap_or("tebekey")
            .split('/')
            .next()
            .unwrap_or("tebekey");
        let cert = self_signed_cert(&key, &format!("Tebekey SAML signing ({host})"), self.now());
        (key, cert)
    }

    fn saml_identity(&self) -> Result<Identity, String> {
        let now = self.now();
        let mut keys = self.db.saml_keys()?;
        if keys.is_empty() {
            let (key, cert) = self.new_saml_key();
            self.db.add_first_saml_key(&key.to_der(), &cert, now)?;
            keys = self.db.saml_keys()?; // whichever won, if two servers raced
        }
        let k = signing_key(&keys, now).ok_or("no SAML signing key is active yet")?;
        Ok(Identity {
            key: SigningKeyPair::from_der("saml".into(), &k.der)?,
            cert: k.cert.clone(),
        })
    }

    /// Adds a new SAML signing key. It is published in the metadata at once
    /// and starts signing after `delay` seconds, so service providers that
    /// refresh the metadata on a schedule have time to learn it.
    pub fn rotate_saml_key(&self, delay: i64) -> Result<i64, String> {
        self.saml_identity()?; // make sure there is a first key
        let now = self.now();
        let (key, cert) = self.new_saml_key();
        self.db.add_saml_key(&key.to_der(), &cert, now, now + delay)
    }

    /// Removes SAML keys older than the one signing now. Do this after
    /// service providers have the new certificate.
    pub fn prune_saml_keys(&self) -> Result<usize, String> {
        self.db.prune_saml_keys(self.now())
    }

    /// One line per key for the CLI.
    pub fn saml_key_report(&self) -> Result<Vec<String>, String> {
        let now = self.now();
        let keys = self.db.saml_keys()?;
        let active = signing_key(&keys, now).map(|k| k.id);
        Ok(keys
            .iter()
            .map(|k| {
                let state = if Some(k.id) == active {
                    "signing".to_string()
                } else if k.active_from > now {
                    format!("starts signing in {}s", k.active_from - now)
                } else {
                    "superseded (still published)".to_string()
                };
                format!("key {}  created {}  {}", k.id, iso8601(k.created), state)
            })
            .collect())
    }

    /// Creates the SAML signing key now (the CLI calls this when a service provider is added).
    pub fn ensure_saml_identity(&self) -> Result<(), String> {
        self.saml_identity().map(|_| ())
    }

    fn idp_entity_id(&self) -> String {
        format!("{}/saml/metadata", self.issuer)
    }

    pub(crate) fn saml_metadata(&self) -> Response {
        let (Ok(_), Ok(keys)) = (self.saml_identity(), self.db.saml_keys()) else {
            return error_page("The SAML signing key is not available.");
        };
        // the signing key first, then the ones waiting to start or still published
        let now = self.now();
        let active = signing_key(&keys, now).map(|k| k.id);
        let mut ordered: Vec<&crate::store::SamlKey> = keys.iter().collect();
        ordered.sort_by_key(|k| (Some(k.id) != active, std::cmp::Reverse(k.id)));
        let descriptors: String = ordered
            .iter()
            .map(|k| {
                format!(
                    "<md:KeyDescriptor use=\"signing\"><ds:KeyInfo xmlns:ds=\"{NS_DS}\"><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>",
                    STANDARD.encode(&k.cert)
                )
            })
            .collect();
        let sso = format!("{}/saml/sso", self.issuer);
        let xml = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <md:EntityDescriptor xmlns:md=\"{NS_MD}\" entityID=\"{eid}\">\
             <md:IDPSSODescriptor WantAuthnRequestsSigned=\"false\" protocolSupportEnumeration=\"{NS_SAMLP}\">\
             {descriptors}\
             <md:NameIDFormat>{NAMEID_PERSISTENT}</md:NameIDFormat><md:NameIDFormat>{NAMEID_EMAIL}</md:NameIDFormat>\
             <md:SingleSignOnService Binding=\"{BINDING_REDIRECT}\" Location=\"{sso}\"/>\
             <md:SingleSignOnService Binding=\"{BINDING_POST}\" Location=\"{sso}\"/>\
             </md:IDPSSODescriptor></md:EntityDescriptor>",
            eid = attr(&self.idp_entity_id()),
            sso = attr(&sso),
        );
        let mut r = Response::new(200, "application/samlmetadata+xml", xml);
        r.headers.retain(|(k, _)| k != "cache-control");
        r.headers
            .push(("cache-control".into(), "public, max-age=300".into()));
        r
    }

    // ---- SSO endpoint ----

    pub(crate) fn saml_sso(&self, req: &Request) -> Response {
        let get = |pairs: &[(String, String)], n: &str| {
            pairs.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone())
        };
        let (Some(query), form) = (parse_form(&req.query), parse_form(&req.body)) else {
            return error_page("The request is malformed.");
        };
        let Some(form) = form else {
            return error_page("The request is malformed.");
        };
        let (raw_request, relay_state, redirect_binding) = if req.method == "GET" {
            (get(&query, "SAMLRequest"), get(&query, "RelayState"), true)
        } else {
            // POST binding, or our own login form posting the request back (then `binding` says how it was encoded)
            let redirect = get(&form, "binding").as_deref() == Some("redirect");
            (
                get(&form, "SAMLRequest"),
                get(&form, "RelayState"),
                redirect,
            )
        };
        let Some(raw_request) = raw_request else {
            return error_page("SAMLRequest is missing.");
        };
        if relay_state.as_ref().is_some_and(|r| r.len() > 80) {
            return error_page("RelayState is too long (the SAML limit is 80 bytes).");
        }
        let authn = match decode_authn_request(&raw_request, redirect_binding) {
            Ok(a) => a,
            Err(msg) => return error_page(&format!("Invalid SAML request: {msg}")),
        };
        let sp = match self.db.sp(&authn.issuer) {
            Ok(Some(sp)) => sp,
            Ok(None) => return error_page("Unknown service provider."),
            Err(_) => return error_page("Server error."),
        };
        if let Some(d) = &authn.destination
            && *d != format!("{}/saml/sso", self.issuer)
        {
            return error_page("The request was meant for a different identity provider.");
        }
        let acs = match &authn.acs_url {
            Some(u) if sp.acs_urls.iter().any(|x| x == u) => u.clone(),
            Some(_) => {
                return error_page(
                    "The assertion consumer URL is not registered for this service provider.",
                );
            }
            None => match sp.acs_urls.first() {
                Some(u) => u.clone(),
                None => return error_page("The service provider has no assertion consumer URL."),
            },
        };
        let now = self.now();
        let posted_login = req.method == "POST"
            && (get(&form, "username").is_some() || get(&form, "mfa_token").is_some());

        if posted_login {
            let csrf_cookie = cookie_value(req.cookie.as_deref(), "wk_csrf").unwrap_or_default();
            let csrf_field = get(&form, "csrf").unwrap_or_default();
            if csrf_cookie.is_empty() || !ct_eq(csrf_cookie.as_bytes(), csrf_field.as_bytes()) {
                return error_page("The login form expired. Go back and try again.");
            }
            let hidden_owned = [
                ("SAMLRequest", raw_request.clone()),
                ("RelayState", relay_state.clone().unwrap_or_default()),
                (
                    "binding",
                    if redirect_binding {
                        "redirect".into()
                    } else {
                        "post".into()
                    },
                ),
            ];
            let hidden: Vec<(&str, &str)> =
                hidden_owned.iter().map(|(k, v)| (*k, v.as_str())).collect();
            let new_csrf = random_token();
            let retry = |msg: &str| {
                login_form("/saml/sso", &hidden, &sp.name, &new_csrf, Some(msg))
                    .with_header("set-cookie", self.cookie("wk_csrf", &new_csrf, 600))
            };
            let user = match self.process_login(
                &|n| get(&form, n).unwrap_or_default(),
                req.client_ip.as_deref(),
            ) {
                LoginStep::Done(u) => u,
                LoginStep::Retry(m) => return retry(&m),
                LoginStep::NeedCode { token, msg } => {
                    return code_form(
                        "/saml/sso",
                        &hidden,
                        &sp.name,
                        &new_csrf,
                        &token,
                        msg.as_deref(),
                    )
                    .with_header("set-cookie", self.cookie("wk_csrf", &new_csrf, 600));
                }
            };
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
                return error_page("Server error.");
            }
            return self
                .saml_respond(&sp, &authn, &acs, &user, now, relay_state.as_deref())
                .with_header(
                    "set-cookie",
                    self.cookie("wk_session", &token, self.lifetimes.session),
                )
                .with_header("set-cookie", self.cookie("wk_csrf", "", 0));
        }

        let session = if authn.force_authn {
            None
        } else {
            self.current_session(req, now)
        };
        if let Some(s) = session
            && let Ok(Some(user)) = self.db.user_by_id(&s.user_id)
            && !user.disabled
        {
            return self.saml_respond(
                &sp,
                &authn,
                &acs,
                &user,
                s.auth_time,
                relay_state.as_deref(),
            );
        }
        if authn.is_passive {
            return self.saml_error_response(
                &authn,
                &acs,
                relay_state.as_deref(),
                "urn:oasis:names:tc:SAML:2.0:status:Responder",
                Some("urn:oasis:names:tc:SAML:2.0:status:NoPassive"),
            );
        }
        let csrf = random_token();
        let hidden = [
            ("SAMLRequest", raw_request.as_str()),
            ("RelayState", relay_state.as_deref().unwrap_or("")),
            (
                "binding",
                if redirect_binding { "redirect" } else { "post" },
            ),
        ];
        login_form("/saml/sso", &hidden, &sp.name, &csrf, None)
            .with_header("set-cookie", self.cookie("wk_csrf", &csrf, 600))
    }

    // ---- building the response ----

    fn saml_respond(
        &self,
        sp: &ServiceProvider,
        authn: &AuthnRequest,
        acs: &str,
        user: &User,
        auth_time: i64,
        relay: Option<&str>,
    ) -> Response {
        let Ok(identity) = self.saml_identity() else {
            return error_page("The SAML signing key is not available.");
        };
        let (name_id, format) = match sp.name_id.as_str() {
            "email" => match &user.email {
                Some(m) => (m.clone(), NAMEID_EMAIL),
                None => {
                    return error_page(
                        "This service provider needs an e-mail address, and the account has none.",
                    );
                }
            },
            "username" => (user.username.clone(), NAMEID_UNSPECIFIED),
            _ => (user.id.clone(), NAMEID_PERSISTENT),
        };
        let now = self.now();
        let mut attrs: Vec<(&str, Vec<String>)> = vec![
            ("uid", vec![user.username.clone()]),
            (
                "displayName",
                vec![user.name.clone().unwrap_or_else(|| user.username.clone())],
            ),
        ];
        if let Some(m) = &user.email {
            attrs.push(("mail", vec![m.clone()]));
        }
        let groups = self.db.groups_of(&user.id).unwrap_or_default();
        if !groups.is_empty() {
            attrs.push(("groups", groups));
        }
        let assertion_id = format!("_{}", &random_token()[..32]);
        let sign_assertion = sp.sign != "response";
        let sign_response = sp.sign == "response" || sp.sign == "both";
        let assertion = build_assertion(&AssertionParams {
            id: &assertion_id,
            now,
            idp: &self.idp_entity_id(),
            name_id: &name_id,
            name_id_format: format,
            audience: &sp.entity_id,
            acs,
            in_response_to: &authn.id,
            auth_time,
            session_index: &format!("_{}", &random_token()[..24]),
            attrs: &attrs,
            sign_with: sign_assertion.then_some(&identity),
        });
        let response_id = format!("_{}", &random_token()[..32]);
        let xml = build_response(
            &response_id,
            now,
            &self.idp_entity_id(),
            acs,
            Some(&authn.id),
            "urn:oasis:names:tc:SAML:2.0:status:Success",
            None,
            &assertion,
            sign_response.then_some(&identity),
        );
        auto_post(acs, &xml, relay)
    }

    fn saml_error_response(
        &self,
        authn: &AuthnRequest,
        acs: &str,
        relay: Option<&str>,
        status: &str,
        sub: Option<&str>,
    ) -> Response {
        let xml = build_response(
            &format!("_{}", &random_token()[..32]),
            self.now(),
            &self.idp_entity_id(),
            acs,
            Some(&authn.id),
            status,
            sub,
            "",
            None,
        );
        auto_post(acs, &xml, relay)
    }
}

fn auto_post(acs: &str, xml: &str, relay: Option<&str>) -> Response {
    let relay_field = relay
        .filter(|r| !r.is_empty())
        .map(|r| {
            format!(
                "<input type=\"hidden\" name=\"RelayState\" value=\"{}\">",
                html_escape(r)
            )
        })
        .unwrap_or_default();
    let body = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Signing in</title></head><body>\
         <form method=\"post\" action=\"{}\"><input type=\"hidden\" name=\"SAMLResponse\" value=\"{}\">{relay_field}\
         <noscript><button type=\"submit\">Continue</button></noscript></form><script>{AUTO_POST_SCRIPT}</script></body></html>",
        html_escape(acs),
        STANDARD.encode(xml),
    );
    let hash = STANDARD.encode(sha256(AUTO_POST_SCRIPT.as_bytes()));
    let mut r = Response::new(200, "text/html; charset=utf-8", body);
    r.headers.push(("x-frame-options".into(), "DENY".into()));
    r.headers
        .push(("x-content-type-options".into(), "nosniff".into()));
    r.headers.push(("content-security-policy".into(), format!("default-src 'none'; script-src 'sha256-{hash}'; frame-ancestors 'none'; base-uri 'none'")));
    r
}

struct AssertionParams<'a> {
    id: &'a str,
    now: i64,
    idp: &'a str,
    name_id: &'a str,
    name_id_format: &'a str,
    audience: &'a str,
    acs: &'a str,
    in_response_to: &'a str,
    auth_time: i64,
    session_index: &'a str,
    attrs: &'a [(&'a str, Vec<String>)],
    sign_with: Option<&'a Identity>,
}

fn sign_element(id: &str, element_without_signature: &str, identity: &Identity) -> String {
    let digest = STANDARD.encode(sha256(element_without_signature.as_bytes()));
    let signed_info = format!(
        "<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:CanonicalizationMethod>\
         <ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#rsa-sha256\"></ds:SignatureMethod>\
         <ds:Reference URI=\"#{id}\"><ds:Transforms>\
         <ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform>\
         <ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:Transform></ds:Transforms>\
         <ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>\
         <ds:DigestValue>{digest}</ds:DigestValue></ds:Reference>",
        id = attr(id)
    );
    // what a verifier canonicalizes: the namespace is declared on SignedInfo itself
    let canonical = format!("<ds:SignedInfo xmlns:ds=\"{NS_DS}\">{signed_info}</ds:SignedInfo>");
    let sig = STANDARD.encode(identity.key.sign_bytes(canonical.as_bytes()));
    format!(
        "<ds:Signature xmlns:ds=\"{NS_DS}\"><ds:SignedInfo>{signed_info}</ds:SignedInfo><ds:SignatureValue>{sig}</ds:SignatureValue>\
         <ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>",
        STANDARD.encode(&identity.cert)
    )
}

fn build_assertion(p: &AssertionParams<'_>) -> String {
    let t = |s: i64| iso8601(s);
    let mut attributes = String::new();
    for (name, values) in p.attrs {
        attributes.push_str(&format!("<saml:Attribute Name=\"{}\" NameFormat=\"urn:oasis:names:tc:SAML:2.0:attrname-format:basic\">", attr(name)));
        for v in values {
            attributes.push_str(&format!(
                "<saml:AttributeValue>{}</saml:AttributeValue>",
                text(v)
            ));
        }
        attributes.push_str("</saml:Attribute>");
    }
    let head = format!(
        "<saml:Assertion xmlns:saml=\"{NS_SAML}\" ID=\"{}\" IssueInstant=\"{}\" Version=\"2.0\">",
        attr(p.id),
        t(p.now)
    );
    let issuer = format!("<saml:Issuer>{}</saml:Issuer>", text(p.idp));
    let body = format!(
        "<saml:Subject><saml:NameID Format=\"{}\">{}</saml:NameID>\
         <saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">\
         <saml:SubjectConfirmationData InResponseTo=\"{}\" NotOnOrAfter=\"{}\" Recipient=\"{}\"></saml:SubjectConfirmationData>\
         </saml:SubjectConfirmation></saml:Subject>\
         <saml:Conditions NotBefore=\"{}\" NotOnOrAfter=\"{}\"><saml:AudienceRestriction><saml:Audience>{}</saml:Audience></saml:AudienceRestriction></saml:Conditions>\
         <saml:AuthnStatement AuthnInstant=\"{}\" SessionIndex=\"{}\"><saml:AuthnContext>\
         <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>\
         </saml:AuthnContext></saml:AuthnStatement>\
         <saml:AttributeStatement>{attributes}</saml:AttributeStatement></saml:Assertion>",
        attr(p.name_id_format),
        text(p.name_id),
        attr(p.in_response_to),
        t(p.now + ASSERTION_TTL),
        attr(p.acs),
        t(p.now - 60),
        t(p.now + ASSERTION_TTL),
        text(p.audience),
        t(p.auth_time),
        attr(p.session_index),
    );
    match p.sign_with {
        Some(identity) => {
            let unsigned = format!("{head}{issuer}{body}");
            let sig = sign_element(p.id, &unsigned, identity);
            format!("{head}{issuer}{sig}{body}")
        }
        None => format!("{head}{issuer}{body}"),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_response(
    id: &str,
    now: i64,
    idp: &str,
    destination: &str,
    in_response_to: Option<&str>,
    status: &str,
    sub_status: Option<&str>,
    assertion: &str,
    sign_with: Option<&Identity>,
) -> String {
    let irt = in_response_to
        .map(|i| format!(" InResponseTo=\"{}\"", attr(i)))
        .unwrap_or_default();
    let head = format!(
        "<samlp:Response xmlns:samlp=\"{NS_SAMLP}\" Destination=\"{}\" ID=\"{}\"{irt} IssueInstant=\"{}\" Version=\"2.0\">",
        attr(destination),
        attr(id),
        iso8601(now)
    );
    let issuer = format!(
        "<saml:Issuer xmlns:saml=\"{NS_SAML}\">{}</saml:Issuer>",
        text(idp)
    );
    let sub = sub_status
        .map(|s| {
            format!(
                "<samlp:StatusCode Value=\"{}\"></samlp:StatusCode>",
                attr(s)
            )
        })
        .unwrap_or_default();
    let status_xml = format!(
        "<samlp:Status><samlp:StatusCode Value=\"{}\">{sub}</samlp:StatusCode></samlp:Status>",
        attr(status)
    );
    match sign_with {
        Some(identity) => {
            let unsigned = format!("{head}{issuer}{status_xml}{assertion}</samlp:Response>");
            let sig = sign_element(id, &unsigned, identity);
            format!("{head}{issuer}{sig}{status_xml}{assertion}</samlp:Response>")
        }
        None => format!("{head}{issuer}{status_xml}{assertion}</samlp:Response>"),
    }
}

// ---- reading AuthnRequests (untrusted input) ----

#[derive(Debug)]
pub struct AuthnRequest {
    pub id: String,
    pub issuer: String,
    pub acs_url: Option<String>,
    pub destination: Option<String>,
    pub force_authn: bool,
    pub is_passive: bool,
}

fn valid_xml_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_'))
}

fn parse_xml(xml: &str) -> Result<roxmltree::Document<'_>, String> {
    if xml.len() > MAX_REQUEST_XML {
        return Err("too large".into());
    }
    let lower = xml.to_ascii_lowercase();
    if lower.contains("<!doctype") || lower.contains("<!entity") {
        return Err("DTDs are not allowed".into());
    }
    roxmltree::Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: MAX_XML_NODES,
            ..Default::default()
        },
    )
    .map_err(|e| format!("not well-formed XML ({e})"))
}

pub fn decode_authn_request(raw: &str, deflated: bool) -> Result<AuthnRequest, String> {
    let compact: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() > 90_000 {
        return Err("too large".into());
    }
    let bytes = STANDARD
        .decode(compact)
        .map_err(|_| "not base64".to_string())?;
    let xml_bytes = if deflated {
        miniz_oxide::inflate::decompress_to_vec_with_limit(&bytes, MAX_REQUEST_XML)
            .map_err(|_| "cannot inflate (or it is larger than 64 KiB)".to_string())?
    } else {
        bytes
    };
    let xml = String::from_utf8(xml_bytes).map_err(|_| "not UTF-8".to_string())?;
    parse_authn_request(&xml)
}

pub fn parse_authn_request(xml: &str) -> Result<AuthnRequest, String> {
    let doc = parse_xml(xml)?;
    let root = doc.root_element();
    if root.tag_name().name() != "AuthnRequest" || root.tag_name().namespace() != Some(NS_SAMLP) {
        return Err("not an AuthnRequest".into());
    }
    if root.attribute("Version") != Some("2.0") {
        return Err("Version must be 2.0".into());
    }
    let id = root.attribute("ID").ok_or("ID is missing")?;
    if !valid_xml_id(id) {
        return Err("malformed ID".into());
    }
    let issuer = root
        .children()
        .find(|n| {
            n.is_element()
                && n.tag_name().name() == "Issuer"
                && n.tag_name().namespace() == Some(NS_SAML)
        })
        .and_then(|n| n.text())
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .ok_or("Issuer is missing")?;
    if let Some(b) = root.attribute("ProtocolBinding")
        && b != BINDING_POST
    {
        return Err("only the HTTP-POST response binding is supported".into());
    }
    let flag = |n: &str| matches!(root.attribute(n), Some("true" | "1"));
    Ok(AuthnRequest {
        id: id.to_string(),
        issuer,
        acs_url: root
            .attribute("AssertionConsumerServiceURL")
            .map(str::to_string),
        destination: root.attribute("Destination").map(str::to_string),
        force_authn: flag("ForceAuthn"),
        is_passive: flag("IsPassive"),
    })
}

/// Reads a service provider's metadata file: entity ID and POST-binding ACS URLs.
pub fn parse_sp_metadata(xml: &str) -> Result<(String, Vec<String>), String> {
    let doc = parse_xml(xml)?;
    let root = doc.root_element();
    if root.tag_name().name() != "EntityDescriptor" || root.tag_name().namespace() != Some(NS_MD) {
        return Err("not an EntityDescriptor".into());
    }
    let entity = root
        .attribute("entityID")
        .ok_or("entityID is missing")?
        .to_string();
    let urls: Vec<String> = root
        .descendants()
        .filter(|n| {
            n.is_element()
                && n.tag_name().name() == "AssertionConsumerService"
                && n.tag_name().namespace() == Some(NS_MD)
        })
        .filter(|n| n.attribute("Binding") == Some(BINDING_POST))
        .filter_map(|n| n.attribute("Location").map(str::to_string))
        .collect();
    if urls.is_empty() {
        return Err("no HTTP-POST AssertionConsumerService found".into());
    }
    Ok((entity, urls))
}
