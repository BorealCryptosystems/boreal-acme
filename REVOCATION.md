# Revoking a certificate

Revocation asks the issuing CA to invalidate a certificate. It can be
irreversible. Check the certificate fingerprint and the CA directory before
running any of these commands. The CLI does not remove installed files,
stop a server, replace a key or deactivate the ACME account.

All three commands use the directory's `revokeCert` endpoint and the signed
request defined in [RFC 8555 §7.6](https://www.rfc-editor.org/rfc/rfc8555.html#section-7.6).
The CA decides whether it supports revocation for that certificate type and
whether the signer is authorized. An advertised endpoint does not guarantee
MTC revocation support.

## Choose the state and configuration

| Command | Configuration and state | Certificate-key signing |
| --- | --- | --- |
| `acme revoke` | Conventional ACME configuration and its own `stateDirectory` | ECDSA, RSA, Ed25519 or ML-DSA as listed below |
| `acme revoke --mtc` | Generic MTC client configuration and its separate `mtc-client` state | Same algorithms as `acme revoke` |
| `mtc revoke` | Local MTC installer configuration and the `account` subdirectory of its state root | ML-DSA-87 only |

For each command, `--signer=account` uses the selected profile's existing
ES256 account key. The local record must be active. Before a new revocation,
the CLI looks up the account with `onlyReturnExisting` and requires a valid
account with the exact stored URL and an approved `orders` URL. It does not
fetch the order list or require a local order. The issuance-only exception
for a missing `orders` field does not apply to this lookup.

Use `--signer=certificate` with `--private-key` to sign with the leaf's key
instead. This path needs a writable protected state directory, even when
there is no local ACME account. The CLI sends the public JWK and retains
no copy of the supplied private key in the revocation record.

### Conventional ACME

```sh
mtc-acme-cli acme revoke --config=/etc/mtc-acme-cli/generic.json \
  --certificate=/etc/mtc-acme-cli/leaf.pem --signer=account
```

Use the configuration for the CA that issued the certificate. An optional
client TLS identity authenticates the HTTPS connection separately from
the signer of the revocation request.

### Generic MTC client

```sh
mtc-acme-cli acme revoke --mtc --config=/etc/mtc-acme-cli/mtc-client.json \
  --certificate=/etc/mtc-acme-cli/mtc-leaf.pem --signer=certificate \
  --private-key=/etc/mtc-acme-cli/mtc-subject-key.pem
```

The `--mtc` flag selects the generic MTC configuration and state before
processing the request. Both generic commands accept one certificate that
Go can parse as X.509. Neither checks the MTC proof OID, a configured DNS
name, the issuer chain or a trust policy during revocation. Select the exact
leaf independently. Even a successful request does not validate a previously
unverified issuance.

### Local MTC installer

```sh
mtc-acme-cli mtc revoke --config=/etc/mtc-acme-cli/config.json \
  --certificate=/etc/mtc-acme-cli/mtc-leaf.pem --signer=account
```

This path checks the MTC draft-09 proof algorithm OID, a positive serial
number of 49–64 bits and exactly one DNS name matching the configured
`domain`. It rejects IP, email and URI SANs. These checks identify the local
profile. They do not verify the proof or establish that the supplied leaf
is the one currently installed. This command does not need a running web
server, a mirror or a fresh CRL. It uses `caRoot` for HTTPS and has no mTLS
client option.

## Inputs and signing algorithms

- Pass `--config`, `--certificate` and `--signer` exactly once. Supply
  `--private-key` only for certificate-key signing. Repeated flags are
  rejected. See the [operator guide](INSTALL.md) for configuration and
  state directory permissions.
- Use absolute, canonical paths to regular files. The client refuses
  symlinks in the path, FIFOs, devices and unprotected parent directories.
  A root-owned sticky parent such as `/tmp` is allowed. Other processes
  under the same UID can still replace the user's files.
- Supply one DER certificate or one headerless `CERTIFICATE` PEM block,
  without a chain or `CERTIFICATE PROPERTIES`. The input file limit is 2 MiB
  and the decoded DER limit is 1 MiB. The certificate may be publicly
  readable. Protect it against unauthorized modification.
- The key file must contain one unencrypted PKCS#8 `PRIVATE KEY` PEM block,
  at most 64 KiB. It must belong to the invoking UID, have one hard link
  and grant no group or other access. Its public key must match the leaf's
  SubjectPublicKeyInfo byte for byte.
- Both generic commands support ECDSA P-256, P-384 and P-521 (`ES256`,
  `ES384`, `ES512`), RSA of at least 2048 bits (`RS256`), Ed25519
  (`EdDSA`) and ML-DSA-44, ML-DSA-65 and ML-DSA-87 for certificate-key
  signing. The CA may support a smaller set.
- Optional `--reason=N` accepts [RFC 5280 §5.3.1](https://www.rfc-editor.org/rfc/rfc5280.html#section-5.3.1)
  codes 0–6 or 8–10. Omission leaves the reason out of the request.
  A CA can reject a code under its own policy.

## Recover an interrupted request

The CLI writes `generic-revocation.json` in the selected account store before
the signed revocation POST. Each store has one such record. Protect and
back it up with the account state. The JSON result reports the SHA-256
digest of the certificate DER as `certificateDigest` and the local `phase`.

- **Confirmed.** HTTP 200 or HTTP 400 with the ACME problem type
  `urn:ietf:params:acme:error:alreadyRevoked` lets the CLI record
  `confirmed`. Repeating the same confirmed request returns
  `localOnly: true` from the saved record without contacting the CA.
  Confirmation does not establish that a CRL or a relying party has
  already observed the change.
- **Uncertain.** A lost response, timeout, other problem or failure to save
  confirmation can leave the record `uncertain`. The CLI blocks a different
  revocation in that store and makes no automatic retry. Check with the CA
  before deciding whether to submit again. Preserve the state and keys.
- **Explicit retry.** Repeat the original command with `--confirm-retry`
  only for an uncertain request. The directory, certificate DER digest,
  signer and key, account URL when used, reason including its omission, and
  advertised endpoint must still match. If any have changed, investigate
  with the CA. Do not delete the record to bypass the check.
