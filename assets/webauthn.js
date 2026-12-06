// Passkey (WebAuthn) support for the sign-in page and the account page.
// Served from the same origin so the pages can use a strict CSP (script-src 'self').
(function () {
  "use strict";
  var enc = function (buf) {
    var s = "", b = new Uint8Array(buf);
    for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  var dec = function (s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var raw = atob(s), out = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
    return out.buffer;
  };
  var say = function (text) {
    var el = document.getElementById("passkey-msg");
    if (el) el.textContent = text;
  };
  var post = function (url, body) {
    return fetch(url, {
      method: "POST", credentials: "same-origin",
      headers: { "content-type": "application/json" }, body: JSON.stringify(body || {})
    }).then(function (r) { return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || "failed"); return j; }); });
  };
  if (!window.PublicKeyCredential) {
    var hide = document.getElementById("passkey-login") || document.getElementById("passkey-register");
    if (hide) hide.style.display = "none";
    return;
  }

  var login = document.getElementById("passkey-login");
  if (login) login.addEventListener("click", function () {
    post("/webauthn/login/begin").then(function (o) {
      var pk = o.publicKey;
      pk.challenge = dec(pk.challenge);
      return navigator.credentials.get({ publicKey: pk });
    }).then(function (cred) {
      var r = cred.response;
      document.getElementById("passkey-field").value = JSON.stringify({
        id: cred.id, type: cred.type,
        response: {
          clientDataJSON: enc(r.clientDataJSON), authenticatorData: enc(r.authenticatorData),
          signature: enc(r.signature), userHandle: r.userHandle ? enc(r.userHandle) : null
        }
      });
      var form = login.form; form.noValidate = true; form.submit();
    }).catch(function (e) { say("Passkey sign-in failed: " + e.message); });
  });

  var reg = document.getElementById("passkey-register");
  if (reg) reg.addEventListener("click", function () {
    var root = document.getElementById("account");
    var csrf = root.getAttribute("data-csrf");
    post("/account/passkey/begin", { csrf: csrf, password: document.getElementById("passkey-password").value }).then(function (o) {
      var pk = o.publicKey;
      pk.challenge = dec(pk.challenge);
      pk.user.id = dec(pk.user.id);
      (pk.excludeCredentials || []).forEach(function (c) { c.id = dec(c.id); });
      return navigator.credentials.create({ publicKey: pk });
    }).then(function (cred) {
      var r = cred.response;
      return post("/account/passkey/finish", {
        csrf: csrf, name: document.getElementById("passkey-name").value,
        credential: { id: cred.id, type: cred.type, response: { clientDataJSON: enc(r.clientDataJSON), attestationObject: enc(r.attestationObject) } }
      });
    }).then(function () { location.reload(); })
      .catch(function (e) { say("Could not add the passkey: " + e.message); });
  });
})();
