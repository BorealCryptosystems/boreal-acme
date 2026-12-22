# Boreal ACME interface contract

Boreal ACME is a standalone Linux x86-64 ACME client. The
[build](INSTALL.md#development-build) uses this repository's Go module with
`GOWORK=off`. The client needs neither a CA source tree nor a local server.
Only the optional local MTC workflow uses the
[mtc-https control socket](#local-control-protocol-version-1).
See the [threat model](THREAT_MODEL.md) for trust boundaries and residual risks.

## Protocol versions

Account, order, challenge and revocation operations follow
[RFC 8555](https://www.rfc-editor.org/rfc/rfc8555.html) §§7–8.
Renewal information follows [RFC 9773](https://www.rfc-editor.org/rfc/rfc9773.html)
when the directory advertises it. For ML-DSA signatures, the client uses
the JOSE algorithms defined by [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html).
Experimental MTC support targets
[MTC draft-09](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09)
§§6.3–6.4, 7.4–7.5, 8.1–8.2 and 9.1–9.2 and
[Trust Anchor IDs draft-08](https://datatracker.ietf.org/doc/html/draft-ietf-tls-trust-anchor-ids-08)
§§4–5 and 7, both published on 2 December 2026.

The C2SP distribution profile uses
[mtc-tlog v0.2.0](https://c2sp.org/mtc-tlog@v0.2.0),
[tlog-tiles v1.0.0](https://c2sp.org/tlog-tiles@v1.0.0) and
[tlog-mirror v0.1.0](https://c2sp.org/tlog-mirror@v0.1.0).
Although mtc-tlog cites Trust Anchor IDs -06, its rules here concern log
URLs, origins and landmark publication. Draft -08 governs `CERTIFICATE PROPERTIES`,
group matching and TLS extension type 51764. TLS selection belongs to the
server and relying party. These version choices imply no interoperability
claim for a particular CA or browser.

## Command profiles and ownership

Use `mtc-acme-cli` with one of the following prefixes. Give each profile a
separate owner-only configuration and state directory. The client checks the
store type before use. See [configuration](INSTALL.md#choosing-a-client-profile)
and [revocation](REVOCATION.md) for the supported options and key types.

| Invocation | Client responsibility | Output boundary |
| --- | --- | --- |
| `acme ...` | Conventional ACME with HTTP-01 or DNS-01, signed external CSRs or locally generated keys, and up to 100 DNS names | X.509 chain verification and optional local installation |
| `acme ... --mtc` | Generic ACME with a separate `mtc-client` store, external CSR and MTC retrieval | Verified standalone under a pinned policy, or explicitly unverified output in issuance-only mode. No local install socket |
| `mtc ...` | Local subscriber with a single DNS name, generated ML-DSA-87 subject key, HTTP-01 via the Unix socket and C2SP verification | Standalone installation and optional relative attachment on mtc-https |

The generic commands accept `--mtc` or `-mtc` once as a separate argument.
They support account registration, recovery, updates, key rotation and
deactivation. The EAB secret and the optional mTLS client key are distinct
from the signing key of the account. With mTLS, configure both
`clientCertificateFile` and `clientKeyFile`. The HTTPS roots in `rootCAFile`
are independent of `certificateRootCAFile`, which exclusively selects
conventional issuance roots when present. Each defaults separately to system
roots. MTC rejects `certificateRootCAFile` and the conventional installation
settings. The local `mtc` workflow has no mTLS option.

For conventional installation, bind `installDirectory` to one account and
directory. Supply a matching `--subject-key` with the signed CSR or select
`--generate-p256`. The client prepares the key before submission and publishes
the verified generation through `current.json`. Only renewal or rekey of the
active operation can replace it. A CSR submitted without a local key returns
`certificateChainPEM` without changing the active generation. See
[local X.509 installation](INSTALL.md#conventional-x509-installation).

## ACME resources and order recovery

The configured `directoryURL` supplies the default HTTPS origin. The optional
`allowedOrigins` list admits up to 16 additional HTTPS origins by host and
effective port. This check covers directory endpoints, accounts, account
order lists and their pages, orders, authorizations, challenges, finalization,
certificate URLs, alternates and renewal information. Approving an origin
can expose authenticated requests to it. Only approve endpoints trusted for
that account and any configured client credential. Distribution origins and
trust keys are authenticated separately.

Resolve relative references in order and authorization objects against their
resource URLs. Resolve supported relative Location and Link references
against the request URL.
Keep exact resource paths, percent encoding and permitted queries when
signing requests. Redirects cannot expand the approved set. Ordinary requests
never derive account or order identifiers from a CA-specific route. For DNS
comparisons only, validate the DNS syntax and wildcard position, fold ASCII
A–Z and reject duplicate or substituted names. Preserve the signed CSR and
certificate bytes, subject public key, challenge tokens and non-DNS identifiers.

### Generic ACME

`acme order list` returns the working set of at most 1,024 local IDs.
Creation reserves capacity before submission. Only rejected, invalid and
valid orders can move to `completed-orders/`. This owner-only archive remains
addressable by exact ID, including for renewal. An unsafe archive,
conflicting destination or insufficient capacity blocks submission.

`acme order remote-list`
uses the active account's `orders` URL and follows RFC 8555 `Link: rel=next`
pages by POST-as-GET, under the client's page, item, byte and time bounds.
The traversal accepts at most 32 pages, 64 URLs per page and 2,048 URLs
overall. A page body is limited to 1 MiB, its `Link` fields to 4,096 bytes
and 16 links, and each URL to 2,048 bytes. The configured command timeout
applies to the whole traversal. Exceeding a limit returns an error, without
presenting a partial list as complete.
The output field `reportedOrderURLs` denotes the URLs actually reported by
the CA. The CA may omit orders. Every page and returned order URL must belong
to an explicitly approved HTTPS origin before it can affect another signed
request. A missing URL is never evidence that an uncertain `newOrder` had no
effect. The same operation is available with `--mtc` against that profile's
separate account and store.

When a creation result is uncertain, inspect the operation and the CA's
records. To select an existing order explicitly, use
`acme resume --config CONFIG --operation-id ID --adopt --order-url URL`,
adding `--mtc` for that profile. A previously recorded URL must match exactly.
The client reads the selected order with the account key, checks its
identifiers, profile and replacement binding against the saved operation,
and retains the original signed CSR for finalization. The operator is
responsible for choosing the correct order. Neither an ambiguous result nor
`alreadyReplaced` triggers an automatic search or another submission.

### Local MTC installation

`mtc account register|recover|show|update|deactivate` uses a private account
directory under the local MTC state root. An order mutation requires an
active account bound to the directory, account URL and key digest, confirmed
with `onlyReturnExisting`. There is no implicit registration. Account commands
and certificate operations share the parent lock, acquired before the
account-store lock.

Before `newOrder` the client records the account, subject key reference,
operation, exact CSR DER, CSR digest and order payload digest. A lost reply
or `alreadyReplaced` leaves an intent that blocks a duplicate. `mtc order`
shows the phase, marker time and known URL, including a validated `Location`
from an otherwise unusable reply. Such a URL alone cannot authorize
finalization. `mtc resume` requires a durable pending order. If both records
survive a crash, reconciliation requires matching account, operation, key and
predecessor bindings. There is no local order-list adoption command. Preserve
an unresolved creation intent and reconcile the outcome with the CA.

For HTTP-01, the client publishes the key authorization, then saves the
account, order, authorization, challenge and token binding before activation.
An unknown outcome prevents automatic reactivation. A later valid
authorization permits clearing the intent. A proof left after an uncertain
activation expires on the server.

### Finalization and renewal

The client records finalization before submitting the exact CSR. On an
uncertain outcome, resume checks the order first. A valid order can proceed
to retrieval. A still-ready order requires explicit `acme resume
--confirm-finalize-retry` or `mtc resume --confirm-finalize` to repeat the
request. Each workflow reserves attempts durably before submission, with a
limit of three attempts including the first. A timeout gives no guarantee
that the CA failed to act.

For a verified predecessor, renewal reuses the subject key and rekey changes
it. When ARI is advertised, the client derives `replaces` from the predecessor
and requires the order to reflect it. Manual renewal and rekey can run
outside the suggested window without first retrieving ARI advice. An
`explanationURL` is informational and is never fetched by the client.

**The `mtcLifecycle` extension is optional and disabled by default.** Only
explicit `"mtcLifecycle": "bigfoot-v1"` in the local `mtc` configuration
selects this interoperability path for renewal or rekey. Directory metadata
alone cannot enable it. The CA must advertise the operation in version 1 of
`meta.bigfootMtcLifecycle`. Only the optional adapter uses the route
conventions defined by Bigfoot CA. It signs an additional proof with the old
subject key, binding the operation, previous issuance, new CSR, account and
order. Missing capability or proof blocks that operation without fallback.
Ordinary finalization requires no such extension.

A resumed renewal or rekey may verify an expired predecessor using the
recorded `previousVerifiedAt` (generic) or pending `createdAt` (local).
The time must be in the past or present and inside the certificate lifetime.
Proof, issuer, revocation, key, identity and prior issuance bindings remain
mandatory under current trust. New credentials always require current validity.

Local `mtc renew-due` persists ARI polling advice separately from renewal.
The issuance artifact and policy digest bind the cache. UTC `nextCheck` is
the next poll and UTC `renewAt` is the renewal time. The idle timer checks
both once per minute. [Retry-After](https://www.rfc-editor.org/rfc/rfc9773.html#section-4.3.2)
sets the poll interval within one minute to one day. Unavailable advice uses
a six-hour retry and retains any earlier ARI renewal deadline. The client
revalidates the active credential before renewal.

## MTC issuance and verification

An ACME certificate profile and an MTC trust profile serve different
purposes. On `acme issue --mtc`, `--cert-profile=NAME` selects a profile
advertised by the directory. The client includes it in the signed `newOrder`
payload and checks it on subsequent order reads. The profile alone grants no
trust. A standalone response can be used without a relative alternative,
renewal information or a revocation endpoint. An ordinary PEM chain can
omit the `CERTIFICATE PROPERTIES` block. A response with the dedicated
properties media type must include it. Supplied properties cannot replace
the policy or override the verified identity.

### Issuance only

Set `mtcIssuanceOnly` to `true` in a separate generic MTC configuration,
set `mtcMaxBundleBytes` to 1–1,048,576 and omit trust and distribution
settings. The certificate profile is optional even if the directory omits
`meta.profiles`. Without `--cert-profile`, the client omits `profile` from
`newOrder` and leaves the choice to the CA. An explicit name must be valid
and advertised. The client rejects an empty value and never falls back to
the default after an explicit selection. An account without an `orders` URL
can still be used, but remote listing requires one.

Only issuance-only configurations accept `mtcMaxCosignatures` (integer
1–1,024, default 64). It bounds the number of entries in the MTCProof
`signatures` vector, including unknown IDs. Exceeding the limit rejects the
whole proof. The proof shares the 256 KiB DER leaf budget. The bundle limit
and checks for unique, correctly ordered IDs still apply. This count
confers no trust and cannot override a verification policy or its quorum.

The client checks the CSR signature, standalone leaf encoding, subject
public key and requested DNS names. It returns `mtcUnverifiedPEM` with
`verificationStatus` set to `unverified`. It does **not** authenticate
the issuer, proof, cosignatures or revocation status. Do not install or rely
on this output. This mode excludes relative retrieval, ARI, renewal and rekey.
See the [staging example](INSTALL.md#lets-encrypt-mtc-staging).

### Supported external MTC CA profile

For verified `acme ... --mtc`, set `mtcTrustProfile` to `generic-policy-v1`
for an independent per-authority `GenericTrustPolicyV1`. Omitting the field
selects the [C2SP profile](#c2sp-profile). Choose the policy before retrieval.
A verification error never changes the selected profile or enables issuance
only.

The generic policy binds authority and log identities, the CA key, cosigner
IDs, roles, required signers and quorum, certificate trust mode, purpose,
optional DNS constraint, expiry and resource limits. This verifier accepts
ML-DSA-44 CA and cosigner keys. Subject keys are a separate choice. PKIX
mode requires explicit roots. Policy IDs, groups and endpoints need not
follow any one CA's naming conventions.

| `Distribution` | Source of authenticated landmark data |
| --- | --- |
| `none` | Standalone only. The policy contains neither landmarks nor an LDP configuration. |
| `policy` | The policy supplies trusted, unexpired landmark subtrees. The publisher authenticates them against checkpoints satisfying the signer policy under MTC -09 §7.4. The client relies on that publisher for continuity. |
| `ldp-amendment-v1` | The policy selects experimental online retrieval, including the extension OID, allowed HTTPS base URIs, address ranges, TLS roots, freshness and resource limits. No embedded landmark list is permitted. |

The [LDP option](INSTALL.md#optional-ldp-retrieval-for-mtc) uses the
`LDPA0001` amendment with a signing time per cosignature. It is incompatible
with unamended LDP -00. The client constrains requests to policy-approved
destinations without redirects or environment proxies. It checks the
checkpoint, signatures, signer policy, freshness and subtree proofs before
accepting a landmark.

`Revocation` is mandatory. With `crl`, the policy must include the current
issuer-signed `CRLDER` and verification bounds. Update the policy before its
CRL expires. With `not-required`, the client performs no revocation check and
rejects CRL material and nonzero CRL limits. Failure to obtain or verify a
required CRL never selects this mode.

### C2SP profile

The local `mtc` workflow and the default verified generic MTC workflow
use `PublicTrustPolicyV2`. This profile requires a PKIX MTC CA and log, a
distinct ML-DSA-44 mirror cosigner, the CA's C2SP MTC-TLOG extension and a
current authenticated CRL. The operator authenticates the policy independently.

| Local policy field | External source and use |
| --- | --- |
| `CAID`, `LogNumber`, `CAPublic`, `CACertificateDER`, `IntermediateDER`, `RootsDER` | Independently trusted MTC CA and PKIX chain. These bind the CA cosigner, issuance log and X.509 trust path. |
| `MirrorID`, `MirrorPublic`, `MirrorPrefixURL` | Independently selected C2SP mirror cosigner and its monitoring prefix. The mirror URL is a distribution endpoint selected independently of the ACME directory. |
| `CAPrefixURL` | CA prefix advertised in the CA certificate's C2SP MTC-TLOG extension. The client reads `<prefix>/<log>/checkpoint`, `landmarks` and tiles. |
| `CRLURL`, `MaxCRLBytes`, `MaxCRLEntries` | Independently selected and bounded X.509 CRL endpoint. Every public certificate verification obtains a current issuer-authenticated CRL. |
| `TransportRootsDER`, `ExpiresAt`, `Purpose`, `DNSName`, `Limits` | Local TLS, validity, server-auth, optional name and resource policy. They do not come from untrusted ACME certificate properties. |

For relative verification the client compares CA and mirror views,
verifies checkpoint signatures, consistency and inclusion, and binds the
subtree to the requested entry. The pinned HTTPS `landmarks` listing
supplies the landmark number, interval and exclusive expiry. The cosigned
checkpoint authenticates the subtree hash only. The listing metadata
depend on the integrity of the pinned CA origin.

### Trust state and recovery

Follow [obtaining an MTC trust policy](INSTALL.md#obtaining-an-mtc-trust-policy).
Authenticate the exact canonical bytes, SHA-256 digest, version and trust
identity outside ACME. Bootstrap with `acme bootstrap-trust --mtc` or
`mtc bootstrap-trust` as appropriate. Keep the configuration and high-water
state in independent recovery domains. Missing or inconsistent established
state requires authenticated recovery. Never initialize a new pair to clear
an error. See [backup and restore](INSTALL.md#backup-and-restore). Restoring
every domain to an older coherent snapshot can defeat local rollback checks.

`acme update-trust --mtc` validates a protected local file, authenticated pin,
version and existing authority identity without a network read. It rejects
older versions and different bytes at the same version.

Local `mtc update-trust` accepts the same configuration, owner-only policy
file, version and digest arguments as local bootstrap. It requires an existing
trust pair and no outstanding creation, order, finalize or installation intent.
Before advancing a synchronized policy it checks any active issuance in an
isolated store, using the existing checkpoint and enforcing CRL continuity.
It may read pinned HTTPS distribution data during preflight and again during
durable verification. The authenticated anchor and configuration precede the
receipt digest update. Repeating the exact command reconciles an interruption.
A stale receipt blocks normal operation. No server state changes.

### Optional relative retrieval

`acme order relative --mtc --config CONFIG --operation-id ID` reads an
existing valid order. The client revalidates its standalone certificate
against the signed CSR, every SAN and the pinned policy. It follows only
`acme-optional-alternate` links from that certificate resource and checks
the same TBS, serial and log entry against an authenticated active landmark.
Supplied individual Trust Anchor IDs must match the selected identity. Group
patterns are bounded selection hints. Missing properties never relax proof,
key or name checks.

A unique verified candidate yields `relative-verified`. No alternate yields
`standalone-only`. Multiple verified candidates yield `ambiguous-alternatives`.
A `pending` result can include `retryAfterSeconds`. Retry the command later.
An `invalid-alternative` or `unavailable` result leaves the valid standalone
order intact. No generic retrieval installs a certificate or distributes
trust to a browser.

Local `mtc sync-relative` and `mtc watch-relative` use the active receipt.
HTTP 202 delays survive restarts for standalone and relative retrieval.
Without a usable `Retry-After`, HTTP 202 uses `pollInterval` for standalone
retrieval and `retryInterval` for relative retrieval. A delay beyond
`maxRetryAfter` stops automatic retries while retaining the earliest retry
time for inspection with `mtc order`. The watcher releases its lock between
attempts. Permanent account errors require operator action. After attachment,
status checks do not provide continuous CRL refresh. `mtc export-trust`
reports IDs and expiry for diagnosis only. Relying parties must authenticate
their own trust state.

## Local control protocol, version 1

Only the optional local workflow connects to
[mtc-https](https://github.com/BorealCryptosystems/mtc-https). Both programs
use the same dedicated UID and independently bootstrap matching trust policies.
No IPC request changes either policy. The server owns a mode 0600 Unix stream
socket under a 0700 directory. Both peers check Linux `SO_PEERCRED`. A process
sharing that UID can access credentials, so isolate the service account.

Each connection carries one request and one reply under a deadline. Each
frame has an unsigned 32-bit big-endian byte length and up to 3 MiB of UTF-8
JSON. Requests specify `version` 1, a random 16-byte `operationID` encoded
as unpadded base64url, and one `operation`. The reply must echo the version
and operation ID. Unknown or duplicate fields, trailing data, invalid
framing or an unknown `code` invalidate the reply.

| Operation | Request fields beyond the envelope | Successful outcome |
| --- | --- | --- |
| `putChallenge` | `domain`, `token`, `thumbprint`, `authorization`, `expires` | The exact key authorization is published in memory until deletion, expiry or restart. |
| `deleteChallenge` | `domain`, `token` | The token is absent. |
| `installStandalone` | `privateKey`, `standalone`, `policyDigest`, `expectedSerial`, `expectedTBSDigest` | A verified standalone generation is active. |
| `attachRelative` | `relative`, `expectedGeneration`, `expectedSerial`, `expectedTBSDigest`, `expectedLandmarkID` | The same issuance has a verified relative representation. |
| `status` | None | The server reports the active generation and issuance identity. |

Key and bundle fields carry base64url-encoded PEM. Only `installStandalone`
transmits the subject private key. The account private key stays with the
client. The client retains the protected subject key and prior standalone
for renewal and recovery. It persists the install intent before contacting
the server. Installation requires `ok`, a 64-character lowercase hexadecimal generation
digest and a matching stage, serial, TBS digest and applicable landmark. Other codes are `invalid`,
`rejected`, `unavailable`, `unconfigured` and `superseded`. A timeout or
rejection cannot disprove a prior commit. Inspect `mtc status` and resume
with the saved operation ID and identical payload. A superseded operation
cannot establish the active generation.

The server independently verifies installations and rechecks the persisted
generation on restart. Both forms share a CRL freshness cutoff in addition
to certificate and policy expiry. Relative selection also depends on the
landmark interval. Periodic CRL refresh is optional and disabled by default on the server.
An outage cannot extend an existing cutoff. If a candidate advances durable
CRL state, even a failed installation can suspend the previous generation
until reverification or verified replacement. A stored receipt alone cannot
prove current HTTPS availability. Server-side refresh, activation, recovery
and TLS selection are specified in the
[mtc-https interface contract](https://github.com/BorealCryptosystems/mtc-https/blob/main/INTERFACE_CONTRACT.md).
