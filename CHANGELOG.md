# Changelog

## Unreleased

### Fixed

- In MTC issuance-only mode, decode up to 64 cosignatures by default,
  up from two. Set `mtcMaxCosignatures` to an integer from 1 to 1,024
  to change this limit. Proofs may now use the available space in the
  256 KiB leaf. Output remains unverified. Verified workflows retain
  their existing trust policies and quorum requirements.

## 0.1.1

### Fixed

- Allow `acme issue --mtc` in issuance-only mode to use the CA default
  when `--cert-profile` is omitted. An explicit profile must still be
  advertised by the directory and match the order. Output remains unverified.

### Documentation and packaging

- Clarify that Boreal ACME is a standalone client for use with the ACME CA
  of your choice. The experimental designation applies to MTC workflows.
- Distinguish the shared Boreal package signing key from the CA used for
  issuance. Document the optional MTC lifecycle extension separately from
  standard ACME renewal and rekey.

## 0.1.0

### First public Linux x86-64 release

- Build `mtc-acme-cli` from this repository with Go 1.27.5 and
  `GOWORK=off`. The build and tests use this repository and its declared
  Go modules. [Provenance](PROVENANCE.tsv) records the adapted sources.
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
