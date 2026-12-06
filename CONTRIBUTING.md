# Contributing

Issues and pull requests are welcome. Tebekey is licensed AGPL-3.0-only, with
commercial licences available from TEBEKNET LLC (company@tebek.net); by
contributing you agree that your contribution may be distributed under both.

Before you send a change:

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
```

The interoperability, browser and SAML-provider checks in `tools/` run in CI
(`.github/workflows/ci.yml`); `tools/interop.py` can be run locally too.

Keep in mind what this project is: a small identity provider with few moving
parts. A change that adds a dependency, a protocol or a setting should say why
it earns its weight. Security-relevant changes need a test that fails without
them. For vulnerabilities, write to company@tebek.net instead of opening a
public issue (see SECURITY.md).

Schema changes: add a migration in `src/store.rs`, keep the previous version's
frozen data file as `tests/fixtures/vN.sql`, and add an upgrade test in
`tests/upgrade.rs`.
