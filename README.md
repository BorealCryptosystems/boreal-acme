# Boreal ACME

Boreal ACME is a standalone command-line ACME client for Linux x86-64.
Use `mtc-acme-cli acme` to manage accounts and request, install, renew or
revoke X.509 certificates with the ACME certificate authority (CA) of your
choice. The client supports conventional and post-quantum subject keys.
Available operations depend on the CA and your local trust configuration.

> **Merkle Tree Certificate (MTC) support is experimental.** Use
> `acme … --mtc` and the local `mtc` installer only for research and
> interoperability testing. Keep these workflows separate from production.

## Getting started

Follow the [installation guide](INSTALL.md#installing-a-release-binary) to
verify the package for your platform. To build from this checkout with Go 1.27.5, run

```sh
GOWORK=off CGO_ENABLED=0 go build -mod=readonly -trimpath -o mtc-acme-cli ./cmd/mtc-acme-cli
./mtc-acme-cli --help
```

The build needs only this repository and the public Go modules recorded
in `go.mod` and `go.sum`. Choose a [configuration and private state directory](INSTALL.md#choosing-a-client-profile)
for each workflow before registering an account.

| Workflow | What it does | Where the certificate goes |
| --- | --- | --- |
| `acme` | Request a conventional X.509 certificate with a signed external CSR or a locally generated P-256 key. | Return the verified chain or [install it locally](INSTALL.md#conventional-x509-installation). |
| `acme … --mtc` | Request an experimental MTC with a signed external CSR and an optional advertised ACME profile. | Return a standalone certificate to your application and optionally fetch its landmark-relative form. |
| `mtc` | Manage one DNS name with the optional [mtc-https](https://github.com/BorealCryptosystems/mtc-https) integration. | Publish HTTP-01 and install over a protected Unix socket. Attach or synchronize the relative form when available. |

## Accounts and certificate operations

The generic workflows support account registration, recovery, updates,
key rollover and deactivation. Use external account binding (EAB) when
required by the CA and configure mutual TLS (mTLS) separately for HTTPS
client authentication.

Submit one or more DNS names, inspect orders and authorizations, and
complete HTTP-01 through a webroot or DNS-01 manually. Keep the operation
ID to [resume an interrupted order](INSTALL.md#order-recovery). Use
`renew` to retain the subject key and `rekey` to replace it. When available,
ACME Renewal Information ([RFC 9773](https://www.rfc-editor.org/rfc/rfc9773.html))
provides renewal advice. The [revocation guide](REVOCATION.md) explains how
to select the correct account or certificate key in each workflow.

## Experimental MTC support

For verified issuance, authenticate an [MTC trust policy](INSTALL.md#obtaining-an-mtc-trust-policy)
independently. The client checks the certificate against the CSR and
policy, including Merkle proofs, cosignatures and the policy's revocation
requirements. It can validate a landmark-relative representation against
the same issuance. The generic policy supports `none`, `policy` and
experimental `ldp-amendment-v1` distribution. A separate C2SP profile
uses a CA and an independent mirror.

In [issuance-only mode](INSTALL.md#issuance-only-restrictions), omit
`--cert-profile` to use the CA default. An explicit profile must be
advertised by the directory and match the order. This mode returns
**unverified** standalone data. Never install it as a trusted credential.

This mode decodes up to **64 cosignatures** per standalone proof by
default. A proof with four cosignatures needs no special configuration.
To change the limit, set `mtcMaxCosignatures` to
an integer from 1 to 1,024. The DER-encoded leaf certificate, including
its proof, must fit in 256 KiB. This limit does not change the quorum of a
[verified MTC policy](INSTALL.md#generic-policy-choices).

The [Let's Encrypt staging example](INSTALL.md#lets-encrypt-mtc-staging)
requests `mtcshortlived` with an ML-DSA-44 subject key. It illustrates the
workflow without claiming live interoperability.

In the local installer workflow, the server receives the TLS private key
and independently checks the installation. The account key stays with the
client. The optional [lifecycle extension](INTERFACE_CONTRACT.md#acme-resources-and-order-recovery)
is disabled by default. For browser-side experiments, see
[Boreal Chromium](https://github.com/BorealCryptosystems/boreal-chromium).

## Reference

- [Installation, configuration and recovery](INSTALL.md)
- [Interface contract and protocol versions](INTERFACE_CONTRACT.md)
- [Threat model](THREAT_MODEL.md) and [private security reporting](SECURITY.md)
- [Contributing](CONTRIBUTING.md) and [change history](CHANGELOG.md)

Boreal ACME is distributed under the [Apache License 2.0](LICENSE).
See the [file-level provenance record](PROVENANCE.tsv) for adapted sources
and [third-party notices](THIRD_PARTY_NOTICES.txt) for binary dependencies.
