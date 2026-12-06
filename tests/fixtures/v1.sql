-- A data file as written by Wicket schema version 1 (stage 1). Never edit:
-- it is the proof that upgrades keep old data readable.
CREATE TABLE schema_version (version INTEGER NOT NULL);
INSERT INTO schema_version VALUES (1);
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
