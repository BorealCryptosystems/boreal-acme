# Changelog

## 0.1.1 (unreleased)

- Allow `acme issue --mtc` in issuance-only mode to use the CA default
  when `--cert-profile` is omitted. An explicit profile must still be
  advertised by the directory and match the order. Output remains unverified.

## 0.1.0

### First public Linux x86-64 release

- Build `mtc-acme-cli` from this repository with Go 1.27.5 and
  `GOWORK=off`. The client and tests no longer depend on Bigfoot CA modules
  or its workspace. [Provenance](PROVENANCE.tsv) records the adapted sources.
- Manage ACME accounts, key changes, EAB, mTLS, orders, authorizations,
  HTTP-01 and DNS-01 challenges, external CSRs and multi-name requests.
- Verify and optionally install X.509 chains, renew or replace keys, query
  renewal information, revoke certificates and resume interrupted operations.
- Request experimental MTC profiles and verify standalone and
  landmark-relative representations under independently pinned policies.
  Support includes C2SP distribution, experimental LDP, persistent
  rollback checks and optional local installation through mtc-https.
- Support explicit issuance-only testing with a separate unverified output
  field. The [staging example](INSTALL.md#lets-encrypt-mtc-staging) does
  not establish live interoperability with Let's Encrypt.
- Document the three revocation paths, order recovery, trust bootstrap,
  backup and restoration, and the boundary between CLI and server state.
