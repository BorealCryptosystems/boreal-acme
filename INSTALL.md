# Installing and operating Boreal ACME

Use `mtc-acme-cli acme` for conventional ACME operations. Configure the
directory URL of your chosen CA. Read the [threat model](THREAT_MODEL.md)
before handling keys. Keep staging and production credentials, trust
stores and account state separate.

> **MTC support is experimental.** Run `acme … --mtc` and the local
> `mtc` installer in an isolated test environment.

## Prerequisites

Use Linux on x86-64 (`uname -m` reports `x86_64`), a reliable clock, a
protected local filesystem with locking, durable writes, atomic rename and
no-replace rename, and HTTPS access to your chosen CA. For HTTP-01 the CA
must be able to reach the subscriber's webroot on port 80. For DNS-01 the
operator needs control of the relevant TXT records. The CLI runs as an
unprivileged user. Only the optional local MTC installer needs a compatible
[mtc-https](https://github.com/BorealCryptosystems/mtc-https) server and
its Unix socket. The supplied service units require systemd.

## Installing a release binary

For Linux x86-64, download the DEB, RPM or portable tar.gz archive from
[GitHub Releases](https://github.com/BorealCryptosystems/boreal-acme/releases).
Follow the verification commands in the release notes for your version.
Confirm the signing fingerprint and its current authorization through an
independent, trusted Boreal Cryptosystems channel.

The shared Boreal package signing key for versions 0.1.0 and 0.1.1 carries
the historical label `Bigfoot CA Package Signing`. This label identifies
the key only. It does not specify which CA the client uses. The fingerprint is
`710D 179E 7EE5 5DBC F58B 7683 4BD0 8977 50C2 59BC`.

1. Obtain `boreal-packages.asc`, `SHA256SUMS` and `SHA256SUMS.asc` alongside
   the package. For the tar.gz archive, also obtain its detached `.tar.gz.asc`
   signature. There is no separate signature on the extracted executable.
2. Authenticate the public key and verify the OpenPGP signature on the
   manifest before using its SHA-256 values. Match the exact package filename
   and verify its digest. Check the embedded DEB `origin` or RPM signatures,
   or the archive's detached signature. Stop if a check fails or is missing.
3. Install the verified DEB or RPM with the system package manager. It provides
   `/usr/bin/mtc-acme-cli` and examples in `/usr/share/doc/boreal-acme/packaging/`.
   Use `/usr/share/doc/boreal-acme` as the working directory for commands
   that refer to those examples. Only enable services after configuration.

For the portable archive, extract the verified file into an empty directory.
Run the executable there or install it system-wide with administrator access.
Avoid installing two copies in different directories on your PATH.
The following example uses 0.1.1. Substitute your verified archive name
and its corresponding directory for other versions.

```sh
tar -xzf boreal-acme-0.1.1-linux-amd64.tar.gz
cd boreal-acme-0.1.1-linux-amd64
./mtc-acme-cli --help
sudo install -o root -g root -m 0755 -- mtc-acme-cli /usr/local/bin/mtc-acme-cli
```

## Development build

Use Git and Go 1.27.5 on Linux/amd64. The first build needs access to the
public Go modules recorded in `go.mod` and `go.sum` or a populated module
cache. No other checkout, Go workspace or live CA is required.

```sh
git clone https://github.com/BorealCryptosystems/boreal-acme.git
cd boreal-acme
export GOWORK=off CGO_ENABLED=0 GOTOOLCHAIN=local
go mod download
go mod verify
go test -mod=readonly -count=1 ./...
go vet -mod=readonly ./...
go build -mod=readonly -trimpath -o mtc-acme-cli ./cmd/mtc-acme-cli
./mtc-acme-cli --help
```

Use `./mtc-acme-cli` in the following examples if running from the source
tree. Record `git rev-parse HEAD` and `go version` with the build results.

## Choosing a client profile

| Command | Configuration example | Purpose |
| --- | --- | --- |
| `acme` | [generic.json](packaging/generic-acme-account.example.json) | RFC 8555, conventional X.509 verification and optional local installation |
| `acme … --mtc` | [mtc-client.json with generic policy](packaging/generic-mtc-policy-client.example.json) | Verified MTC output using an independently authenticated authority policy |
| `acme … --mtc` | [mtc-client.json with C2SP distribution](packaging/generic-mtc-client.example.json) | Verified MTC output using a CA, mirror and CRL |
| `acme … --mtc` | [staging.json](packaging/letsencrypt-mtc-staging.example.json) | Explicit issuance-only test with **unverified** output |
| `mtc` | [config.json](packaging/config.example.json) | One DNS name, local HTTP-01 and MTC installation through the server socket |

`--mtc` (also `-mtc`) must be a separate argument after `acme`. Supply it
exactly once throughout an MTC client workflow, including account and
challenge commands. The command prefix `mtc` selects the separate installer.
Run `mtc-acme-cli --help` for the command list.

### Files and permissions

Use a dedicated account and `umask 077`. Create a separate, empty `0700`
state directory for each CA, account and operating mode. The client marks
the store type. **Never reuse an issuance-only directory for verified
orders**, even though both use the MTC client marker. Create equally
protected directories for managed X.509 installation and, when applicable,
the two independent MTC trust stores. Keep configuration, keys, CSRs,
private CA bundles and policy files owner-only (`0600` or stricter). Use
absolute paths without symlinks. Keep their ancestors owned by root or the
CLI user and protected from other writers. A root-owned sticky ancestor
is allowed. HTTP-01 publication has separate webroot requirements below.

For example, an administrator can prepare a new conventional installation
after setting `CLI_USER` and `CLI_GROUP` to an existing dedicated identity.
Run from the source or unpacked distribution directory and avoid overwriting
an active configuration.

```sh
sudo install -d -m 0700 -o "$CLI_USER" -g "$CLI_GROUP" \
  /etc/mtc-acme-cli /var/lib/mtc-acme-cli-generic
sudo install -m 0600 -o "$CLI_USER" -g "$CLI_GROUP" \
  packaging/generic-acme-account.example.json /etc/mtc-acme-cli/generic.json
```

Run the CLI itself as the owner of those files. Replace illustrative values
before connecting. Use the exact HTTPS directory URL supplied by the CA.
With `allowedOrigins: []`, resource links must stay on that origin. If the
issuer uses separate hosts, explicitly authorize only the required HTTPS
origins (up to 16). This applies to account, order, authorization, challenge,
certificate and alternate URLs. An allowed origin can receive signed
requests and, if configured, your TLS client identity. Keep operational
output private because URLs can contain opaque tokens.

### Verified MTC requests

The generic MTC client accepts an externally signed CSR for one or more DNS
names, supports HTTP-01 webroot and manual DNS-01, and returns verified
`mtcStandalonePEM` without contacting an installation socket. To request an
advertised certificate profile, add `--cert-profile=NAME` to `acme issue --mtc`.
The name is sent as `profile` in the signed order and retained for resumption.
The client refuses a missing advertisement or mismatched response. Omitting
the option leaves the choice to the CA. The ACME profile name does not
select the local trust policy.

After a valid order, `mtc-acme-cli acme order relative --mtc --config CONFIG
--operation-id ID` can retrieve a landmark-relative representation of the same
issuance. It needs authenticated landmark information. `standalone-only`
means there was no alternate. A `pending` response may include
`retryAfterSeconds`. Retry explicitly, respecting any reported delay. Neither representation is installed by this command.

## Let's Encrypt MTC staging

The [staging environment](https://letsencrypt.org/docs/staging-environment/),
[profiles](https://letsencrypt.org/docs/profiles/) and
[16 December 2026 announcement](https://community.letsencrypt.org/t/merkle-tree-certificates-in-staging/254759)
describe a test CA. The announced MTC profile takes an **ML-DSA-44 subject
key**. The CLI's ES256 account key is separate. The announcement lists no
landmark-relative representation, MTC revocation or MTC ARI, and incomplete
support for requesting certificate properties. Standalone retrieval does
not require these capabilities. This procedure is for testing and makes no
claim of successful interoperability.

1. Copy [staging.json](packaging/letsencrypt-mtc-staging.example.json) to
   `/etc/mtc-acme-cli/staging.json` with the permissions above and create
   its dedicated state directory. The directory URL is
   `https://acme-staging-v02.api.letsencrypt.org/directory`. Use system
   HTTPS roots. Do not install staging issuer roots in a production store.
2. Review the current directory metadata and terms. If you accept the
   advertised terms, put their exact URL in `termsOfServiceURL` before
   registration. Confirm that `meta.profiles` advertises `mtcshortlived`.
3. Prepare an owner-only signed CSR (DER or a single PEM `CERTIFICATE REQUEST`)
   using an ML-DSA-44 key and DNS names you control. Keep the private key
   with the CSR creator. The CLI's `--generate-p256` is for conventional
   orders and does not generate this CSR.

```sh
cfg=/etc/mtc-acme-cli/staging.json
mtc-acme-cli acme account register --mtc --config="$cfg"
mtc-acme-cli acme issue --mtc --config="$cfg" \
  --cert-profile=mtcshortlived --csr=/etc/mtc-acme-cli/staging.csr
```

Save the returned `operationID`. A pending order can return a nonzero exit
status. Inspect it with `acme order show --mtc` and complete the required
[HTTP-01 or DNS-01 challenges](#generic-challenges) using the **same**
`--mtc --config="$cfg"` on every command. Set `ID` to the saved identifier
and resume without creating another order.

```sh
mtc-acme-cli acme resume --mtc --config="$cfg" --operation-id="$ID"
```

### Issuance-only restrictions

The staging example sets `mtcIssuanceOnly` to `true` and
`mtcMaxBundleBytes` to 1048576 (allowed range 1–1048576 bytes). Omit all
trust, distribution and installation settings, including
`certificateRootCAFile`. Use this mode only to test issuance without
authenticated MTC trust.

If the directory advertises no profiles or you want the CA default, omit
`--cert-profile` from `acme issue --mtc`. The signed order then omits
`profile`. If you specify a name, the directory must advertise it and the
order must match it. The client never retries with the default profile.
An empty `--cert-profile=` is invalid.

The optional `mtcMaxCosignatures` setting limits how many cosignatures
the client decodes from a standalone proof. The default is **64**. Set an
integer from 1 to 1,024 in the issuance-only JSON configuration, for example
`"mtcMaxCosignatures": 128`. Count every entry, including the CA signature
and any unrecognized or GREASE entries. A proof with four entries needs
no special configuration.

The client rejects an over-limit proof in full. The DER leaf, including
its proof, must still fit in 256 KiB and the PEM response must fit within
`mtcMaxBundleBytes`. Large signatures can exhaust the byte budget before
the count limit. This setting is unavailable in verified workflows, where
the authenticated trust policy controls proof limits and signer requirements.

Successful standalone retrieval yields `mtcUnverifiedPEM` and
`verificationStatus: "unverified"`.
The client checks standalone syntax, the CSR signature, DNS names and subject
public key. It has **not** verified the issuer, certificate chain, Merkle
proof, cosigner quorum or revocation. Never install this output or use it
as a trusted credential. Renewal, rekey, ARI, relative retrieval and a
verified result are unavailable in this mode. There is no automatic fallback
from failed verification to issuance-only output.

This mode tolerates a missing account `orders` URL on registration, recovery
and account reads, including recovery after key rotation. Any supplied URL
must still pass the origin checks.
Without a URL, `acme order remote-list --mtc` cannot enumerate server orders.
Locally recorded orders with a known URL remain resumable.

## Obtaining an MTC trust policy

For **verified** operation, obtain the exact policy bytes and CA/log
identity from a trusted policy publisher. Authenticate the expected
identity, positive version and lowercase SHA-256 digest through an
independent channel. A digest calculated only from the downloaded file
does not authenticate it. Keep the exact bytes, including their canonical
JSON encoding. Do not reformat the file or add a newline.

The CLI imports policies. It does not discover trust from the ACME
directory or generate a trust policy from an issued certificate. A publisher
working in this source tree can use the following encoders and validators.
They are internal Go packages, not a separate command-line utility.

- [GenericTrustPolicyV1](https://github.com/BorealCryptosystems/boreal-acme/blob/e724c1f0701648c453f257f0472f079af522c397/internal/mtc/transport/generic_trust_policy.go)
  uses `EncodeGenericTrustPolicyV1` to validate and return canonical bytes
  and the trust identity. Set `mtcTrustProfile` to `generic-policy-v1`.
  Supply the CA and log identifiers, expiry, server-authentication purpose,
  CA key, required cosigners, quorum, trust material, revocation decision
  and explicit limits. An empty `DNSName` allows the client to check all
  CSR names. A nonempty name constrains the order to that single name.
- [PublicTrustPolicyV2](https://github.com/BorealCryptosystems/boreal-acme/blob/e724c1f0701648c453f257f0472f079af522c397/internal/mtc/transport/public_trust_policy.go)
  uses `EncodePublicTrustPolicyV2`. Derive its identity from the decoded
  trust with [TrustStateIdentity](https://github.com/BorealCryptosystems/boreal-acme/blob/e724c1f0701648c453f257f0472f079af522c397/internal/mtc/certificate/trust_identity.go).
  This is the C2SP CA/mirror profile used when `mtcTrustProfile` is omitted
  in a verified MTC client configuration and by the local installer.
  It requires pinned CA and mirror prefixes, transport and issuer trust,
  cosigner keys, and a CRL URL for current issuer-authenticated CRL retrieval.
  See the [external CA profile](INTERFACE_CONTRACT.md#supported-external-mtc-ca-profile).

Put the authenticated identity in `mtcTrustIdentity` for the generic client
or `trustIdentity` for the local installer. Keep the configuration database
and high-water anchor in independent restoration domains. Choose the matching
configuration template from [the profile table](#choosing-a-client-profile).

### Generic policy choices

The generic policy requires the CA cosigner and supports ML-DSA-44
cosignatures. The configured quorum and required signer set both apply.
Unrecognized signatures cannot satisfy the quorum and still count toward
`Limits.MaxCosignatures`. Select the bound to cover the issuer's proof.

With `Revocation` set to `crl`, include a current signed issuer CRL and
positive CRL bounds. Missing, invalid or stale data fails verification.
With `not-required`, provide no CRL or CRL bounds. The client then performs
no revocation check. This requires an explicit authenticated policy decision
and must never be used to bypass a CRL retrieval failure.

| `Distribution` | What the publisher supplies |
| --- | --- |
| `none` | Standalone verification only. No landmarks or LDP configuration. |
| `policy` | Authenticated active landmarks and trusted subtree hashes. The publisher must establish cosigner consistency under MTC -09 §7.4 before pinning them. |
| `ldp-amendment-v1` | [LDP retrieval settings](#optional-ldp-retrieval-for-mtc) with an agreed experimental OID. No embedded landmarks. The client retrieves and verifies the necessary evidence. |

### Bootstrap and update the generic MTC client

Store the policy in a private file. Use the publisher's authenticated
version and digest in place of the example values. The HTTPS transport
root and the MTC policy have different purposes.

```text
mtc-acme-cli acme bootstrap-trust --mtc \
  --config=/etc/mtc-acme-cli/mtc-client.json \
  --policy-file=/etc/mtc-acme-cli/public-policy.json \
  --policy-version=1 --policy-digest=PINNED_LOWERCASE_SHA256
```

For a subsequent policy or CRL update, obtain the new file, version and digest
through the same independent authenticated process, then run the update command.

```text
mtc-acme-cli acme update-trust --mtc \
  --config=/etc/mtc-acme-cli/mtc-client.json \
  --policy-file=/etc/mtc-acme-cli/public-policy-next.json \
  --policy-version=2 --policy-digest=PINNED_LOWERCASE_SHA256
```

For updates, the trust state files must already exist. A same-version replay succeeds only
for identical policy bytes. An interrupted update may leave the high-water
anchor ahead of the policy data. Repeat the exact authenticated update to
recover. This command makes no ACME request or background fetch.

## Accounts, transport and EAB

Use `acme account` for conventional ACME and `acme account … --mtc` for
the MTC client. Add `--mtc` to each example below when using an MTC client
configuration. The local installer has
[separate account commands](#local-installer-account).

Prepare a dedicated owner-only `0700` state directory and a separate `0600`
configuration based on
[generic-acme-account.example.json](packaging/generic-acme-account.example.json).
The example values are placeholders. Do not use the MTC state directory.
The generic account store, the MTC state root and its `account` subdirectory
have distinct permanent `.state-kind` markers. An incomplete marker after a
crash fails closed and needs operator inspection. Neither profile changes the
directory type automatically.

`directoryURL` must be HTTPS. Additional resource origins are empty by
default and must be listed explicitly in
`allowedOrigins`. `rootCAFile` controls only the ACME HTTPS connection.
Omitting it uses system TLS roots. For conventional certificates,
`certificateRootCAFile` independently selects an owner-only PEM file of
trusted issuing roots. If absent, certificate-chain verification uses system
roots. With an explicit file, an unreadable or invalid file fails
closed, and its certificates are not supplemented by system roots. A private
CA may require both fields, possibly pointing to different root files.
The `--mtc` profile rejects `certificateRootCAFile` and requires an authenticated
out-of-band MTC policy for verified output.

Optional `clientCertificateFile` and `clientKeyFile` must be supplied together
as owner-only absolute paths for a CA listener that requires mTLS. The CLI
ignores ambient HTTPS proxy variables. The positive `timeout` cannot exceed
ten minutes.

For initial registration, read the CA's advertised terms, then set
`termsOfServiceURL` to that exact URL. If the CA advertises no terms, leave the
field empty. The CLI never invents consent during account updates. When EAB is
required, set `eabKeyID` and `eabMACKeyFile` together. The latter is an
owner-only file containing the **raw** 32–1024 byte MAC key, without a
newline or base64 text. No key or EAB secret is accepted on the command line.
`contacts` is the desired array of RFC contact URIs. Set it explicitly to
`[]` to clear contacts with `update`.

For `account`, each option may appear once, as `--name value` or
`--name=value`. Repeated options are rejected before the account state is
opened.

Choose the command for the intended action. These examples are alternatives.
Deactivation can permanently disable the account.

```text
mtc-acme-cli acme account register --config=/etc/mtc-acme-cli/generic.json
mtc-acme-cli acme account recover --config=/etc/mtc-acme-cli/generic.json
mtc-acme-cli acme account show --config=/etc/mtc-acme-cli/generic.json
mtc-acme-cli acme account update --config=/etc/mtc-acme-cli/generic.json
mtc-acme-cli acme account deactivate --config=/etc/mtc-acme-cli/generic.json
mtc-acme-cli acme account key-change --config=/etc/mtc-acme-cli/generic.json
```

The ES256 account key and an intent record are synchronized before the first
`newAccount` mutation. A failed or malformed creation response leaves
`creation-uncertain`. Run `recover` to look up that **same key** with
`onlyReturnExisting`. An absent account or failed lookup does not trigger
another creation. An uncertain update remains blocked until `recover` confirms
the requested contacts. A confirmed `deactivated` or `revoked` account is
stored as inactive and cannot be mutated. An uncertain deactivation requires
operator investigation if `onlyReturnExisting` still reports a valid account.
The CLI does not repeat either mutation automatically. `show` for a locally
inactive account is marked `localOnly`, since the key might no longer
authenticate to the CA. `userActionRequired` displays only the validated HTTPS
terms and action URLs for a human to visit. It never sends a false terms
agreement.

`key-change` creates and syncs a second ES256 account key before sending the
RFC 8555 nested JWS. The previous key remains in the owner-only state until
the command or `recover` confirms that the new key authenticates to the same
account and the previous key is rejected. If the response or either lookup is
uncertain, the phase remains `rotation-uncertain`. Run `acme account recover`
to probe both keys without repeating the key-change request. If only the
previous key is accepted, the phase becomes `rotation-retryable`. A new
explicit `key-change` command retries the **same** persisted candidate key.
An endpoint rejected before any POST leaves the previous key active. A typed
server refusal on the first attempt, followed by confirmation that only the
previous key works, also restores `active`. A response that might have reached
the server retains the candidate. A later failure before a retry POST cannot
discard that earlier uncertainty.

If both or neither key is accepted, the state stays blocked for operator
investigation. Back up both protected key slots and the record together.
Restoring only one file can make recovery impossible. The local `mtc account`
workflow has no key-change command. `acme account key-change --mtc` uses the separate MTC client store.

Outputs contain account metadata and local phase, never private keys or EAB
material. Preserve the owner-only state directory and key in protected backups.
Account network requests inherit SIGINT/SIGTERM cancellation and a context
deadline from the configured timeout. An interruption after a mutation was
prepared leaves the local phase uncertain. Inspect that state before retrying.

For account deactivation, a verified HTTP 200 response with `deactivated`
status for the selected account is final. The CLI does not send a signed
read after deactivation because an inactive account must no longer authenticate.
A lost or unusable response keeps the protected local state uncertain.
HTTP 401 alone does not establish that deactivation succeeded.

## Generic ACME orders and renewal

After registration, request a conventional certificate using an external
signed CSR. Save the operation ID even when validation is still pending.

```sh
mtc-acme-cli acme issue --config=/etc/mtc-acme-cli/generic.json \
  --csr=/etc/mtc-acme-cli/request.pem
```

For the conventional ACME profile, a signed CSR can carry requested DNS
identifiers in its SAN extension, its single DNS Common Name, or both. A Common
Name absent from SAN becomes a separate requested identifier. CSR SAN entries
of other types are refused. The issued leaf must contain only the authorized
DNS SANs, with the chain subject to the configured trust policy. The MTC
verifier uses the same CN/SAN CSR projection while independently verifying its
standalone and optional landmark-relative representations.

DNS identifiers returned by either ACME profile, including authorizations and
certificate SANs, are compared without ASCII letter case after DNS syntax
validation. The signed CSR, certificate, challenge token, URLs, trailing dots,
IDNA spelling and wildcard shape are not rewritten.

For replacement, `acme renew|rekey --config CONFIG --csr CSR
--previous-operation-id ID` uses a previously verified local order,
the same DNS identifiers, and respectively the same or a different subject
key. When ARI is advertised, the new order sends and verifies canonical
`replaces`. `acme renewal-info --config CONFIG --previous-operation-id ID`
reads the suggested window. A manual renewal does not depend on that read.
On resume, the signed CSR must still contain exactly the predecessor's DNS
identifiers. A changed set is refused before order finalization. For a
recorded MTC renewal or rekey, the previous certificate may have expired
since verification. Its recorded verification time must fall within its
validity period. The client checks the original digest, CSR, proofs, current
trust and revocation. The replacement must be valid now.

For account-key and certificate-key revocation, see the
[revocation guide](REVOCATION.md). It distinguishes `acme revoke`,
`acme revoke --mtc` and `mtc revoke`.

### Conventional X.509 installation

For a conventional certificate with a local subject key, add
`"installDirectory":"/absolute/owner-only/directory"` to the account
configuration and provide either `--csr=/path/request.pem
--subject-key=/path/private-key.pem`, or `--generate-p256 --domain=example.org`
(repeat `--domain` for additional DNS names). The supplied key must be one
unencrypted PKCS#8 PEM file owned by the CLI user and must match the signed
CSR. A generated P-256 key and its CSR are prepared before `newOrder`. The
installation directory must already exist, belong to that user and have no
group or other permissions. Its durable `owner.json` binds the directory to
one ACME directory and account. The CLI stores the local key before `newOrder`,
then writes the verified chain and a bound manifest before atomically
replacing `current.json`. The JSON result names this pointer. Consumers
must resolve the pointer and validate its referenced manifest and key/cert
pair to identify the active generation. They must not guess the latest
filename. `retainGenerations` defaults to 2 (active and previous) and may
be set from 2 to 32. Generations tied to unfinished orders are protected
from automatic cleanup. A prepared generation interrupted before its
manifest may require explicit operator cleanup.

An existing active generation can be replaced automatically only by a
verified `renew` or `rekey` whose recorded predecessor is that active
operation. A new managed `issue` is refused before `newOrder` when the
installation directory already has an active generation. Reading an older
valid order never moves `current.json` back to
an older certificate. It still returns the verified PEM chain.
An independent managed issuance can use another explicit installation
directory. The CSR-only external-key export path does not inspect or change
an existing `current.json`.

For a CSR backed by an external or non-exportable key, omit `--subject-key`
and `--generate-p256`. The CLI verifies and returns the certificate chain
in `certificateChainPEM` without attempting to copy, export or manage that
private key. This mode does not update `current.json`. A transactional
external installer is not included in this release.

### Order recovery

`acme order list --config CONFIG` lists up to 1,024 unarchived local operations.
At capacity, the client archives terminal orders under the owner-only
`completed-orders/` directory, preferring failed orders and then valid ones
in operation ID order. Pending and uncertain orders remain in place. If there
is no slot, creation fails before `newOrder`. Resolve outstanding operations
before retrying. Keep operation IDs and back up the archive with the account.
Exact-ID lookups, including ARI predecessor references, still work. No records
are automatically deleted, so monitor disk use. These rules apply to both
generic profiles. The Linux filesystem must support atomic no-replace rename.

`acme order remote-list --config CONFIG` follows the RFC 8555 account
orders pages by signed POST-as-GET and prints `reportedOrderURLs`.
The same command accepts `--mtc` for the separate MTC account profile.
The CA may omit orders from this list. Absence does not prove that a
`newOrder` request failed. After an uncertain creation, an operator can
inspect a reported order and use `acme resume --config CONFIG --operation-id ID
--adopt --order-url URL` with the exact local operation ID.
The CLI does not automatically identify the lost request.

For `acme issue|renew|rekey`, the first `finalize` POST reserves attempt 1
in the protected order state before transmission. `acme resume
--confirm-finalize-retry` reserves at most two more attempts, only after a
fresh read of the same order still shows `ready`. Without a trustworthy attempt
count, no retry is available. The CLI
refuses a new `finalize` attempt when that `ready` order has expired. It
continues to read `processing` or `valid` orders without another POST and
never creates a replacement order just because the budget is exhausted.

### Generic challenges

For a pending order, `acme order show --operation-id ID --config CONFIG`
returns its authorization and challenge URLs. Select one challenge by its
exact returned URL. `acme challenge prepare --config CONFIG
--operation-id ID --authorization-url URL --challenge-url URL --type http-01
--webroot PATH` writes the key authorization beneath an existing
`PATH/.well-known/acme-challenge` directory. The webroot and both nested
directories must be owned by the CLI user and must not be symlinks. Their
permission bits are not checked. A principal with write access to any of these
directories can replace the proof after local inspection. Use a protected
webroot when that principal is not trusted. The proof file is public. The
durable challenge state stays in the owner-only ACME state directory.

The CLI writes a new proof privately, then sets its file mode to 0644
before reporting publication, independently of the process umask. An existing
exact proof keeps its original mode. The CLI does not verify that the HTTP
server can read it. If the HTTP server runs as another user, it must also have
search access to every webroot directory. The CLI cannot grant that access automatically.

For a challenge bound to a local order, `publish` and `activate` reread that
exact order and require it to remain pending, unexpired and linked to the
authorization. Inspection and cleanup remain possible after the order changes
state. Neither sends another validation request.

For DNS-01, omit `--webroot`, use `--type dns-01`, and publish the exact
`dnsName`/`dnsTXTValue` returned by `prepare`. Preserve any other TXT records
at the same name. `acme challenge activate --config CONFIG --challenge-id ID
--confirm-dns-published` sends the signed challenge request only after the
operator confirms publication. HTTP-01 activation uses the same command
without that confirmation flag. `show` reads the exact authorization and
records a terminal result. `cleanup` removes only the HTTP file recorded by
this operation after a terminal authorization status, or requires
`--confirm-dns-removed` for DNS-01 after that status. A terminal result already
recorded as `cleanup-needed` can be cleaned while the CA is offline. `list`
locates durable challenge IDs after an interrupted command.
`publish --challenge-id ID`
resumes a prepared proof. If an interrupted HTTP publication left an exact
owner-controlled file but no recorded inode, `publish --adopt-existing`
requires an explicit choice before the CLI adopts it. A mismatched file is
refused. All these commands require `--config CONFIG`.

An uncertain activation is never repeated automatically. An explicit
`--confirm-retry` permits at most two further attempts against the same
challenge. DNS-01 also requires `--confirm-dns-published` on each attempt.
Cleanup of a published proof or uncertain activation requires the CA to report
a terminal authorization status. If the CA or account is unavailable before
that result is recorded, the proof remains published for operator
investigation. If the account has been deactivated before a terminal result
was recorded, the CLI cannot authenticate that read and does not remove the
proof automatically. The operator must investigate and retire the exact proof
outside this command.

`authorization preauthorize|deactivate` records an intent before sending a
signed request. A well-formed ACME 4xx refusal releases that intent and reports
failure, except `userActionRequired`. A transport error, 408/429, 5xx or
malformed response keeps the intent for inspection. No authorization mutation
is repeated automatically after an uncertain outcome.

`authorization deactivate` also reads the exact authorization after the
mutation response. If that read fails or does not confirm `deactivated`, the
intent remains. `authorization show` can reconcile it without a second POST.

## Optional local MTC installer

The `mtc` commands obtain a certificate for one DNS name, verify CA and
mirror evidence, and install it through the authenticated Unix socket of
[mtc-https](https://github.com/BorealCryptosystems/mtc-https). The subscriber
hosts HTTP-01. This flow uses an ES256 ACME account key and an ML-DSA-87
TLS subject key and CSR. Keys are unencrypted in the owner-only state.
Protect the dedicated UID, its files and backups.

### Configuration and trust bootstrap

Copy [config.example.json](packaging/config.example.json) to an owner-only
`0600` file such as `/etc/mtc-acme-cli/config.json`. Set `directoryURL`
to the advertised ACME directory and `domain` to the subscriber's DNS name.
Review all resource limits and durations. The proof limits and
`proofLifetime` are required even with the lifecycle extension disabled.
The CA TLS root PEM must be owner-only for the CLI UID. Use `0700` for
the state directory and both trust database parents. Preserve high-water
marks in an independent backup domain.

Bootstrap the CLI and the server separately. Use the same independently
authenticated [PublicTrustPolicyV2](#obtaining-an-mtc-trust-policy) with
an empty `DNSName`. Each program checks the subscriber hostname. Supply
the authenticated policy version and digest to the CLI.

```text
mtc-acme-cli mtc bootstrap-trust --config=/etc/mtc-acme-cli/config.json \
  --policy-file=/etc/mtc-acme-cli/public-policy.json \
  --policy-version=VERSION --policy-digest=LOWERCASE-SHA256
```

Bootstrap rejects mismatched digest, identity, version, format and expiry.
It does not download initial trust. The landmark number and expiry come from
the CA `/landmarks` list over pinned HTTPS. They are not checkpoint fields.

### Update local subscriber trust

Obtain the successor policy, version and digest through the same independent
channel. Finish or reconcile pending operations first. For an active issuance,
run the update while the certificate and any installed landmark remain valid.

```text
mtc-acme-cli mtc update-trust --config=/etc/mtc-acme-cli/config.json \
  --policy-file=/etc/mtc-acme-cli/next-policy.json \
  --policy-version=VERSION --policy-digest=LOWERCASE-SHA256
```

This command requires existing trust state. It revalidates the active key and
stored representations under the pinned policy, fetching the CRL and any
required landmark proofs over HTTPS. It rejects rollback and same-version
changes. An interrupted write may leave the policy ahead of the receipt.
Repeat the command with the same authenticated inputs to finish the update.
Do not restore old state to bypass the high-water marks.

The command updates only the CLI. Coordinate the web server's independent
trust configuration before a new installation. The command neither changes
the server's trust nor replaces its active TLS generation.

### Local installer account

Register explicitly before issuance. The client uses the same RFC 8555
implementation as the generic account commands but stores this account
separately. No account is created by `mtc issue`, `renew` or `rekey`.
Review the CA's advertised terms and set `termsOfServiceURL` to that exact
HTTPS URL before registration. Supply EAB only through protected configuration.
`contacts` are the account contact URIs sent on registration. An empty
`contacts` list on `mtc account update` clears the account contacts. The
`contacts` field must be present for update. Omitting it is refused rather
than interpreted as a request to erase contacts. The
`acmeTimeout` applies to the whole account command as well as each ACME
request. If it expires after a signed mutation, inspect the durable account
phase and use `mtc account recover` rather than registering again.

Select the operation you need. These examples are independent.

```text
mtc-acme-cli mtc account register --config=/etc/mtc-acme-cli/config.json
mtc-acme-cli mtc account recover --config=/etc/mtc-acme-cli/config.json
mtc-acme-cli mtc account show --config=/etc/mtc-acme-cli/config.json
mtc-acme-cli mtc account update --config=/etc/mtc-acme-cli/config.json
mtc-acme-cli mtc account deactivate --config=/etc/mtc-acme-cli/config.json
```

The `account` subdirectory of the owner-only MTC state directory stores the
account key and durable RFC account phase. Its marker differs from the
independent `acme` profile. The local installer has no client mTLS configuration.
Issuance requires the exact active account URL, directory and key digest
from this protected store, then confirms
the same account with `onlyReturnExisting` before an order mutation. A missing,
uncertain or inactive account blocks issuance.

`mtc account show` reports a locally deactivated or revoked account as
`localOnly`, without claiming a fresh CA response. This state cannot be
re-registered in place. A new account requires a new owner-only MTC state
directory and explicit registration.

### Issue and automatic relative upgrade

Start the server's HTTP-01 listener and local control socket. Run both
programs under the same Unix UID and keep the socket and its parent
directory owner-only. For automatic synchronization, an administrator can
install the optional [watcher unit](packaging/systemd/mtc-acme-cli-watch.service).
It assumes the `mtc` user and group, the example paths and a separately
installed `mtc-web-server.service`. Review these settings before enabling it.

```sh
sudo install -m 0644 packaging/systemd/mtc-acme-cli-watch.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now mtc-acme-cli-watch.service
```

As the dedicated CLI user, run the issuance command.

```sh
mtc-acme-cli mtc issue --config=/etc/mtc-acme-cli/config.json
```

`issue` persists the exact signed CSR DER, a protected creation intent before
`newOrder`, the known ACME order before challenge authorization, and the
installation intent before sending the key and standalone representation.
The server independently verifies and activates the standalone generation.
A repeated `issue` resumes a pending order and reuses the same operation ID
after an uncertain IPC response. Once complete, a fresh `issue` starts a new
ACME issuance.

The local `mtc issue` and `mtc resume` read each authorization and activate
HTTP-01 through the local web server control socket. Before an activation
request, they persist an intent bound to the exact order, account,
authorization, challenge and token. A lost response or interrupted poll leaves
that intent and the published proof in place. If a subsequent authorization
read is still pending, the CLI refuses another automatic activation. An
operator must investigate. A valid authorization clears the intent. DNS-01
and multiple DNS names are unsupported by this local installation flow.
If the order has already advanced to `ready` or `valid`, the CLI reads the
recorded authorization before finalization or installation and clears the
intent only after it confirms `valid`.

Use `mtc renew --config=...` to reuse the current subject key or
`mtc rekey --config=...` to create a new subject key. Both commands
use RFC 8555 finalization by default.

For a CA that supports the optional MTC lifecycle extension, set
`"mtcLifecycle": "bigfoot-v1"` in the local installer configuration to
require proof of possession of the previous subject key. The CA must
advertise the requested operation or the command fails. The example
leaves the extension disabled.

When the ACME directory advertises renewal information, they also send the
previous verified certificate's ARI identifier as `replaces` and check it on
every order response. Use `mtc renewal-info --config=...` to inspect the CA's
suggested renewal window, bounded `retryAfter` interval and optional validated
HTTPS `explanationURL` without creating an order. Explicit renew and rekey
remain operator actions. They send and verify `replaces` but do not query ARI.
A pending local renewal or rekey can resume after its predecessor expires
if the recorded start falls inside the predecessor's validity period. Current
trust, revocation, key and issuance checks still apply. This exception never
authorizes a fresh renewal or an expired replacement.

### Unattended renewal

Use `mtc renew-due --config=...` with the supplied
[systemd timer](packaging/systemd/mtc-acme-cli-renew.timer) and
[oneshot service](packaging/systemd/mtc-acme-cli-renew.service). Install
both units, reload the systemd unit definitions, then enable and start
the timer. Restart an already active timer after an upgrade. It checks
local deadlines one minute after boot and one minute after the service
finishes. Monitor failed jobs.

The first check verifies the active certificate and key before querying ARI.
The owner-only `renewal-schedule.json` persists the decision across restarts.
An unchanged issuance and policy need no network access until a poll or
renewal is due. The JSON result reports `source`, `renewAt`, `renewed` and,
while waiting, `nextCheck` for ARI. Both timestamps are UTC. Renewal takes
priority when due, even if the next poll is later.

The client chooses a stable instant in the suggested window and polls again
after the accepted `Retry-After` interval, with a one-minute minimum and a
24-hour maximum. The underlying client rejects intervals outside one second
to 24 hours. Missing or unusable advice schedules another check in six hours
and renewal at two thirds of the lifetime, keeping an earlier ARI deadline.
Local verification failures stop the operation. A due renewal repeats the
normal checks and installation. Only a pending renewal resumes automatically.
An uncertain finalize still requires explicit confirmation.

### Local order recovery

If a `newOrder` request has an uncertain outcome, including an
`alreadyReplaced` response or a lost response before the pending receipt is
durable, the creation intent remains on disk. Subsequent `issue`, `renew` or
`rekey` refuses to send another `newOrder`. A crash after saving the pending
order but before clearing the intent is reconciled only when both records
match. When a validated `Location` is available, the CLI stores its exact URL
even if the order body cannot be accepted. `mtc order --config=...` displays
the local phase, known order and account URLs, and the previous certificate's
expiry. Check the live CA status separately. The
ordinary error message omits the order URL because its query can carry an
opaque token. Restrict access to the explicit `mtc order` output.
Local installation has no order adoption command. Investigate the account
and protected state before recovery. Do not remove the intent merely
to retry. A renewal can remain blocked until the previous certificate expires.
Keep the account dedicated to the subscriber.

Before `finalize`, the CLI persists an intent bound to the order URL, account,
finalize URL and exact CSR DER. If finalization has an uncertain result, normal
`issue`, `renew` and `rekey` do not repeat the POST. A later read that shows the
order valid clears the marker. If it still shows ready, an operator can authorize
one retry of that same request using
`mtc-acme-cli mtc resume --confirm-finalize --config=...`. Confirm only after
inspecting the local `mtc order` result and checking the order and CA state.
The confirmation is accepted only for the recorded account, order URL,
finalize URL and CSR. It does not override a mismatched marker. Without server
idempotence, repeating finalize can have a remote effect. Unattended renewal
may miss the previous certificate's expiry while the result is uncertain.

The first finalize POST reserves attempt 1 before sending its JWS. At most
three attempts are reserved for the same account, order and CSR across CLI
restarts. Attempts 2 and 3 require the explicit confirmation and a fresh
`ready` order read. Once the budget is exhausted, the CLI only reads the
order and can still recover a certificate already issued. A marker
without a trustworthy attempt count has no retry budget. A crash after
reservation can consume an attempt that was never transmitted.

If the standalone certificate URL returns HTTP 202, the CLI stores the
earliest allowed retry time with that order and certificate URL, then exits
with a pending diagnostic. A resumed command does not fetch the certificate
before the stored time, including after restart. Without `Retry-After`, it
uses the configured polling interval. An invalid or unsaveable wait refuses
the fetch. A terminal invalid ACME order remains blocked in local state
for operator investigation.

`maxRetryAfter` is a required operator policy for automatic retries. The
example's `24h` is illustrative. A longer server
delay is never shortened. The exact earliest retry time remains in protected
state, automatic attempts stop, and `mtc order --config=...` reports the date
and `requiresOperatorAction`. Resume manually at or after that date. An earlier
attempt does not fetch the representation. This applies to standalone and
relative representations.

The client resolves resource links against the response URL, preserves valid
query strings and percent encoding, and checks every origin before use.
Literal and percent-encoded backslashes are refused. Missing optional
certificate properties do not relax the pinned policy, authenticated
distribution, chain, subscriber name or key checks.

### Relative synchronization

The watcher performs `sync-relative` in short lock sessions. It follows the
same-order `acme-optional-alternate` links, honors pending HTTP 202 and
`Retry-After` (seconds or HTTP date), verifies the relative proof and
active landmark, then attaches it atomically to the running server. A new full TLS handshake selects that
form when the client announces the matching Trust Anchor ID. No reissuance
or server restart is required. A missing alternate URL leaves standalone
active. If the CA advertises several
alternatives, the CLI checks each under the pinned policy and accepts a
relative representation only when exactly one verifies. Several verified
alternatives are ambiguous and leave standalone active. Up to 16 advertised
alternatives are checked sequentially, so each synchronization attempt can
repeat CA and mirror distribution reads within the configured operation timeout.

On 202 without `Retry-After`, the configured retry interval applies. A long
server delay is kept in owner-only state across restarts. The CLI never
contacts the alternate before its stored earliest retry time. `sync-relative`
reports `status: pending` while standalone remains active and `status:
attached` only after a relative representation is installed. The watcher
does not emit a relative success event for a pending response. If the retry
time cannot be saved, the watcher stops and requires operator action.
The watcher also stops when a server delay exceeds `maxRetryAfter`. It does
not convert that condition into a successful relative attachment.

Temporary HTTP 408, 429 and 5xx representation reads use the same durable
wait. A permanent 4xx read requires operator action when no alternative remains
viable. Transport loss,
redirection or an interrupted response is an uncertain read and stops the
watcher without choosing a relative certificate. For an order read, the
pending order remains stored and no automatic retry follows a temporary or
uncertain response. Resume explicitly after inspecting status and delay.

The watcher stops and requires operator action when the local account is absent or
uncertain, or when the CA explicitly reports that the account no longer
exists or requires human action. A transient ACME account lookup failure is
reported and retried under the configured interval. It is never treated as
proof that the account was deactivated.
After an account-related stop, run `mtc account recover` to inspect the
protected account state and any validated human-action links. The watcher
does not log a remote problem detail or those links.
The watcher exits successfully after an operator-required stop, so the
supplied systemd unit with `Restart=on-failure` stays inactive. Resolve the
account or configuration issue, then restart the unit explicitly.

The owner-only creation, pending order and installed receipt records retain
the approved origin list used when they were created. A changed origin policy during
a pending order requires operator inspection. The CLI never uses an origin
from stored state unless the current configuration also approves it.

Use the following commands for individual diagnostics.

```text
mtc-acme-cli mtc sync-relative --config=/etc/mtc-acme-cli/config.json
mtc-acme-cli mtc order --config=/etc/mtc-acme-cli/config.json
mtc-acme-cli mtc status --control-socket=/run/mtc-web-server/control.sock --timeout=5s
mtc-acme-cli mtc export-trust --config=/etc/mtc-acme-cli/config.json
```

Output includes operational order URLs and generation metadata, never
private keys. Protect journald retention accordingly. The client does not fall
back to private mTLS distribution. If an installation advances durable CRL
state, even a failed attempt can suspend the previous server generation
until reverification or verified replacement. Check current server status
and HTTPS availability before relying on the previous generation.

`export-trust` emits only diagnostic CA/landmark/group IDs, version, digest
and landmark expiry after a fresh CA/mirror check. The landmark number and
expiry are from the CA listing over pinned HTTPS.

This output lacks the authenticated subtree proof.
[Boreal Chromium](https://github.com/BorealCryptosystems/boreal-chromium)
must obtain and validate that proof independently before announcing the
corresponding Trust Anchor ID.

## Optional LDP retrieval for MTC

An independently authenticated generic MTC trust policy can set
`Distribution` to `ldp-amendment-v1` and provide `LDP` retrieval settings.
The settings pin the experimental extension OID, exact HTTPS base URIs,
destination CIDRs, optional DER TLS roots, resource limits and checkpoint
freshness. The client checks the certificate and locally reconstructs its
MTC source subtree before fetching, then verifies the CA-specific cosigner
quorum and every consistency proof. Network failure refuses the relative
representation. It does not invalidate an independently verified standalone
certificate. The client never follows redirects or an environment proxy.

The wire marker `LDPA0001` denotes a proposed amendment to LDP -00 with an
individual timestamp per cosignature and the C2SP MTC-TLOG landmark-list
profile. The LDP extension OID is experimental and must be configured on
both issuer and client. Do not assume compatibility with unmodified
LDP -00 servers. Standard ACME operation outside `-mtc` does not use LDP.

## Backup and restore

1. Stop scheduled writers, including the renewal timer, its running service
   and the relative watcher if installed. Wait for CLI operations to finish.
   Record the configuration, account, active generation and pending operation
   IDs privately. Protect URLs and metadata as well as keys.
2. Take a consistent, access-controlled, encrypted and authenticated snapshot
   of the entire state directory, including hidden markers, both account key
   slots if present, intents, active and archived orders (`completed-orders/`),
   challenge records, receipts and schedules. Include the full X.509
   `installDirectory` with its generations, manifests and `current.json`.
   Preserve configuration files, CSRs, credential files and trust inputs.
   Back up external keys through their own key manager. Follow the server's
   separate recovery procedure for its installed generations and trust.
3. Back up the policy database and preserve the latest authenticated
   high-water anchor independently. Protect the latter against rollback with
   the rest of the snapshot. A complete rollback of both stores can hide a
   newer policy. Record the latest authenticated version and digest separately.
4. For recovery, keep all writers stopped. Verify snapshot integrity and
   freshness before restoring a consistent set into private directories.
   Restore ownership and modes, and check that directory URLs, account
   bindings, keys, manifests and configured origins match. Never overwrite
   a newer anchor, remove an intent, edit a marker or bootstrap over existing
   trust to bypass a refusal. If freshness is unknown, stop and obtain
   authoritative evidence before using the restored state.
5. Reconcile any interrupted trust update with the same authenticated inputs.
   Inspect account state with the matching `account show` or `account recover`
   command. Check pending orders and challenge publications before resuming.
   Use [generic order recovery](#order-recovery) or
   [local order recovery](#local-order-recovery) as appropriate. Compare
   the local receipt with server status for a socket installation. Re-enable
   automation only after resolving discrepancies. A filesystem restore
   cannot undo a CA operation or recover an absent private key.
