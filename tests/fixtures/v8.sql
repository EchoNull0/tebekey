-- Schema version 8 (pending TOTP setup): a v7 file after migration 8, with a pending secret. Never edit.
CREATE TABLE schema_version (version INTEGER NOT NULL);
INSERT INTO schema_version VALUES (1);
INSERT INTO schema_version VALUES (2);
INSERT INTO schema_version VALUES (3);
INSERT INTO schema_version VALUES (4);
INSERT INTO schema_version VALUES (5);
INSERT INTO schema_version VALUES (6);
INSERT INTO schema_version VALUES (7);
INSERT INTO schema_version VALUES (8);
CREATE TABLE signing_keys (kid TEXT PRIMARY KEY, der BLOB NOT NULL, created INTEGER NOT NULL, active INTEGER NOT NULL);
CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL,
                    email TEXT, name TEXT, created INTEGER NOT NULL);
CREATE TABLE clients (client_id TEXT PRIMARY KEY, secret_hash TEXT, name TEXT NOT NULL,
                      redirect_uris TEXT NOT NULL, created INTEGER NOT NULL);
CREATE TABLE auth_codes (hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, user_id TEXT NOT NULL,
                         redirect_uri TEXT NOT NULL, scope TEXT NOT NULL, nonce TEXT,
                         code_challenge TEXT, auth_time INTEGER NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE sessions (hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, auth_time INTEGER NOT NULL, expires INTEGER NOT NULL);
CREATE TABLE access_tokens (hash TEXT PRIMARY KEY, client_id TEXT NOT NULL, user_id TEXT NOT NULL,
                            scope TEXT NOT NULL, expires INTEGER NOT NULL);
INSERT INTO users VALUES ('u1', 'alice', '$argon2id$v=19$m=19456,t=2,p=1$c29tZXNhbHQ$aGFzaA', 'a@example.test', 'Alice', 1000);
INSERT INTO clients VALUES ('web', 'abc', 'Web', '["https://app.example.test/cb"]', 1000);
INSERT INTO sessions VALUES ('sess-hash', 'u1', 1000, 9999999999);
INSERT INTO access_tokens VALUES ('at-hash', 'web', 'u1', 'openid', 9999999999);

ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0;
ALTER TABLE clients ADD COLUMN post_logout_uris TEXT NOT NULL DEFAULT '[]';
CREATE TABLE groups (name TEXT PRIMARY KEY, created INTEGER NOT NULL);
CREATE TABLE memberships (group_name TEXT NOT NULL REFERENCES groups(name) ON DELETE CASCADE,
                          user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                          PRIMARY KEY (group_name, user_id));
CREATE TABLE refresh_tokens (hash TEXT PRIMARY KEY, family TEXT NOT NULL, client_id TEXT NOT NULL,
                             user_id TEXT NOT NULL, scope TEXT NOT NULL, auth_time INTEGER NOT NULL,
                             expires INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE INDEX refresh_family ON refresh_tokens (family);
CREATE INDEX refresh_user ON refresh_tokens (user_id);
CREATE INDEX sessions_user ON sessions (user_id);
CREATE INDEX access_user ON access_tokens (user_id);
INSERT INTO groups VALUES ('staff', 1000);
INSERT INTO memberships VALUES ('staff', 'u1');
INSERT INTO refresh_tokens VALUES ('rt-hash', 'fam1', 'web', 'u1', 'openid offline_access', 1000, 9999999999, 0);

CREATE TABLE saml_keys (id INTEGER PRIMARY KEY AUTOINCREMENT, der BLOB NOT NULL, cert BLOB NOT NULL,
                        created INTEGER NOT NULL, active_from INTEGER NOT NULL);
CREATE TABLE service_providers (entity_id TEXT PRIMARY KEY, name TEXT NOT NULL, acs_urls TEXT NOT NULL,
                                name_id TEXT NOT NULL, sign TEXT NOT NULL, created INTEGER NOT NULL);
INSERT INTO service_providers VALUES ('https://sp.old/m', 'Old SP', '["https://sp.old/acs"]', 'email', 'both', 1000);

CREATE TABLE user_totp (user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, secret BLOB NOT NULL,
                        last_step INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);
CREATE TABLE mfa_pending (hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0);
INSERT INTO user_totp VALUES ('u1', x'0707070707070707070707070707070707070707', 41, 1000);

CREATE TABLE passkeys (id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                       public_key BLOB NOT NULL, sign_count INTEGER NOT NULL, name TEXT NOT NULL,
                       created INTEGER NOT NULL, last_used INTEGER);
CREATE INDEX passkeys_user ON passkeys (user_id);
CREATE TABLE webauthn_challenges (challenge TEXT PRIMARY KEY, user_id TEXT, kind TEXT NOT NULL, expires INTEGER NOT NULL);
INSERT INTO saml_keys VALUES (1, x'0102030405', x'0a0b0c', 1234, 1234);
INSERT INTO saml_keys VALUES (2, x'0607', x'0d0e', 2000, 9000);

CREATE TABLE audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER NOT NULL, event TEXT NOT NULL,
                        who TEXT NOT NULL, detail TEXT NOT NULL);
CREATE INDEX audit_ts ON audit_log (ts);
INSERT INTO audit_log (ts, event, who, detail) VALUES (500, 'login.ok', 'alice', 'password');

CREATE TABLE totp_pending (user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                           secret BLOB NOT NULL, expires INTEGER NOT NULL);
INSERT INTO totp_pending VALUES ('u1', x'0909090909090909090909090909090909090909', 99999999999);
