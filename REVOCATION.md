# Revoking a certificate with ACME

`mtc-acme-cli acme revoke` sends an RFC 8555 `revokeCert` request for one
certificate. It accepts a single X.509 certificate as DER or PEM, with a
decoded DER limit of 1 MiB. The public input file may be readable by other
users. The generic ACME configuration and its state directory remain owner
only. The command does not require an order or an account orders list.
Input paths must be absolute and canonical. The CLI refuses symlinks in every
directory component and at the file, as well as directories another UID can
replace. A root-owned sticky directory such as `/tmp` is permitted. A named
pipe or device is rejected without waiting for its contents. Processes that
share the invoking UID can still alter its files and must be kept outside
that security identity.

Sign with an active ACME account that is authorized to revoke the certificate:

```text
mtc-acme-cli acme revoke --config=/etc/mtc-acme-cli/generic.json --certificate=/path/to/leaf.pem --signer=account
```

Alternatively, sign with the certificate's private key, even when no ACME
account exists locally:

```text
mtc-acme-cli acme revoke --config=/etc/mtc-acme-cli/generic.json --certificate=/path/to/leaf.pem --signer=certificate --private-key=/path/to/leaf-key.pem
```

The certificate key must be a single unencrypted PKCS#8 PEM file, owned by
the invoking user and inaccessible to group and other users. Its public key
must match the leaf's SubjectPublicKeyInfo exactly. Supported JWS signing
keys are ECDSA P-256/P-384/P-521, RSA with at least 2048 bits, Ed25519, and
ML-DSA-44/65/87. Unsupported keys fail before the signed request. The CLI
does not persist the certificate private key.

An optional `--reason=N` sends one of the RFC 5280 reason codes 0–6 or 8–10.
Omitting the option lets the CA choose its default. The CA can reject a
supported code under its own policy.
Each revocation option may appear once, as `--name value` or `--name=value`.
Repeated options are rejected before the certificate or state is opened.

The CLI synchronizes an owner-only intent containing the certificate digest,
the exact `revokeCert` URL, reason and signer identity before sending the
signed POST. HTTP 200 or a typed HTTP 400 `alreadyRevoked` confirms the desired
state. A lost response, timeout or other problem leaves the intent `uncertain`
and blocks revocation of a different certificate. The command never retries
automatically. After investigating, the operator may repeat **the same**
request with `--confirm-retry`; certificate DER, reason, signer and endpoint
must match the saved intent. A changed endpoint or a different signer remains
blocked for operator investigation. A previously confirmed request is
reported from local state with `localOnly: true`, without claiming a fresh CA
response. Back up the intent with the account state and any private keys.

The MTC profile uses the same command options with the MTC configuration:

```text
mtc-acme-cli mtc revoke --config=/etc/mtc-acme-cli/mtc.json --certificate=/path/to/mtc-leaf.pem --signer=account
mtc-acme-cli mtc revoke --config=/etc/mtc-acme-cli/mtc.json --certificate=/path/to/mtc-leaf.pem --signer=certificate --private-key=/path/to/mtc-subject-key.pem
```

The MTC command requires an MTC -09 proof OID and exactly the DNS name in the
MTC configuration, without other SANs. Certificate-key signing requires
ML-DSA-87. It uses the
MTC account subdirectory and durable intent, separate from the generic
profile; certificate-key signing does not require an account record. The OID
and DNS checks identify the requested profile and target but do not verify
the MTC proof or chain. The CA decides authorization and revocation. A mirror
outage does not prevent asking the CA to revoke a certificate.

Local development checks do not prove interoperability with a third party CA
or a completed revocation in a real deployment.
