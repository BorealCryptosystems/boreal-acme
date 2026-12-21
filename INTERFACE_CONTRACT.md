# MTC web server and ACME client interface

Status: experimental interface, 17 December 2026; implementation and qualification
remain incomplete. This is a contract for two independently
distributed Linux/amd64 programs. The server does not contain a CA, an ACME
responder or a mirror. `mtc-demo.borealcryptosystems.com` is the intended
public CA and reference site; an external subscriber uses its own DNS name and
its own server. No public endpoint or security policy is activated by this
document.

## Normative basis and existing implementation

Read on 16 December 2026: [MTC draft-09](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09),
published 2 December 2026, especially §§6.3–6.4, 7.4, 8.1–8.2, 9.1–9.2;
[Trust Anchor IDs draft-08](https://datatracker.ietf.org/doc/html/draft-ietf-tls-trust-anchor-ids-08),
published 2 December 2026, especially §§4–5 and 7;
[RFC 8555](https://www.rfc-editor.org/rfc/rfc8555.html), especially §§7–8.3;
[C2SP mtc-tlog v0.2.0](https://c2sp.org/mtc-tlog@v0.2.0),
[tlog-tiles v1.0.0](https://c2sp.org/tlog-tiles@v1.0.0) and
[tlog-mirror v0.1.0](https://c2sp.org/tlog-mirror@v0.1.0).
These drafts are evolving; the implementation pins exact versions and rejects
unknown formats rather than silently reinterpret them. C2SP mtc-tlog v0.2.0
predates Trust Anchor IDs -08 and cites -06. Its log URL, origin and landmark
publication rules govern distribution; -08 governs TLS extension type 51764,
group matching and `CERTIFICATE PROPERTIES`. Interoperability vectors must
confirm their combination before claiming compatibility; a discrepancy is
reported, not repaired with a private wire extension.

The client and server use Bigfoot CA's MTC certificate, distribution,
trust-state and TLS APIs. They must be built against compatible module
versions. The server can accept an authenticated standalone credential and
attach its landmark-relative representation while serving HTTP-01 separately.
These capabilities do not establish that a public CA has been deployed.

The CLI requires an explicit `acme` command prefix, optionally followed by
`--mtc` or `-mtc` as a separate argument. Without that flag, `acme` selects
the conventional ACME profile. With it, the CLI selects a distinct
`mtc-client` account/order/challenge store and an out-of-band MTC trust policy
before a request. It uses the same RFC 8555 account, order, authorization,
HTTP-01/DNS-01 challenge, renewal and revocation state machines, but verifies
the returned standalone MTC representation against its public policy and
every CSR SAN and SPKI. It does not open the local installation socket.
`acme order list` returns the working set of at most 1,024 local IDs.
Creation reserves capacity before submission. Listing also reconciles a
legacy overflow within the directory scan limit. Only rejected, invalid and
valid orders can move to `completed-orders/`. The archive is private, immutable
through the CLI and addressable by exact ID. Exhausted capacity, an unsafe
archive or a conflicting destination fails closed. Old clients cannot resolve
archived IDs. Retain the archive when migrating or backing up account state.

`acme order remote-list`
uses the active account's `orders` URL and follows RFC 8555 `Link: rel=next`
pages by POST-as-GET, under the client's page, item, byte and time bounds.
The traversal accepts at most 32 pages, 64 URLs per page and 2,048 URLs
overall; a page body is limited to 1 MiB, its `Link` fields to 4,096 bytes
and 16 links, and each URL to 2,048 bytes. The configured command timeout
applies to the whole traversal. Exceeding a limit returns an error, without
presenting a partial list as complete.
The output field `reportedOrderURLs` denotes the URLs actually reported by
the CA; the CA may omit orders. Every page and returned order URL must belong
to an explicitly approved HTTPS origin before it can affect another signed
request. A missing URL is never evidence that an uncertain `newOrder` had no
effect. The same operation is available with `--mtc` against that profile's
separate account and store.
For the conventional ACME profile, `rootCAFile` selects only HTTPS transport
roots and `certificateRootCAFile` selects certificate-chain roots; each absent
field uses system roots for its own verification. An explicit certificate root
file is exclusive. The MTC profile rejects `certificateRootCAFile` and uses
its independently authenticated public policy.
The `mtc` prefix names the separate local subscriber workflow: it creates a
single-name ML-DSA-87 CSR, publishes HTTP-01 through the authenticated local
socket, verifies MTC trust and installs on that server. It must not open the
`mtc-client` store. Duplicate profile flags and unsupported combinations are
refused. Commands without a prefix are rejected. A selected MTC trust policy
whose DNS constraint names one host cannot authorize an additional SAN.
The [threat model](THREAT_MODEL.md) describes the shared trust boundaries.
The owner-only generic client configuration contains `directoryURL`, a
distinct `stateDirectory`, optional `rootCAFile` for HTTPS, and the mandatory
`mtcTrustConfig`, `mtcTrustAnchor`, `mtcTrustIdentity`, MTC size/count/time
bounds. The trust policy is bootstrapped with an out-of-band pinned version and
SHA-256 digest using `acme bootstrap-trust --mtc`. A missing or inconsistent
policy stops certificate acceptance. `mtc-client` state is never opened by the
classic ACME profile or the local installer. The client returns a verified
standalone representation. `acme order relative --mtc --config CONFIG
--operation-id ID` follows only optional `acme-optional-alternate` links from
the certificate URL of an existing valid order. It revalidates the order and
standalone against the stored signed CSR and every SAN, then verifies a
relative candidate against the same TBS, pinned public policy and an
authenticated unexpired landmark. A valid standalone with no alternate
returns `standalone-only`. HTTP 202 or a temporary read failure returns
`pending` with `retryAfterSeconds` when advertised; the operator invokes the
command again later. An invalid optional link or proof is reported separately
and never changes the valid order or standalone. Multiple verified alternatives
are reported as ambiguous. The command neither installs a certificate nor
asserts distribution of the landmark to relying parties. The local `mtc`
installation workflow remains separate. This behavior still requires execution
and interoperability qualification.

DNS identity comparisons for both ACME profiles fold only ASCII A–Z after
strict DNS syntax validation. The original signed CSR, certificate and trust
policy bytes remain unchanged; URLs and non-DNS identifiers retain exact
comparison.

### Supported external MTC CA profile

The `acme ... --mtc` configuration selects the existing Bigfoot C2SP profile
when `mtcTrustProfile` is omitted. Setting it to `generic-policy-v1`
selects a distinct per-authority policy. That policy is
`transport.GenericTrustPolicyV1`: the operator pins its exact digest, version
and `certificate.GenericTrustStateIdentity` through an independent channel,
then uses `acme bootstrap-trust --mtc`. The persistent configuration and
high-water files preserve this decision across CLI restarts. A generic policy
requires explicit CA/log identity, cosigner IDs/roles/ML-DSA-44 keys, required
signers and quorum, certificate trust inputs, expiry and an explicit revocation
choice. `crl` requires a signed current CRL. `not-required` forbids CRL material
and limits, and performs no revocation check. The default Bigfoot policy still
requires its CRL; a failed CRL fetch cannot change the pinned choice.
Its distribution mode is `none` for standalone-only use or `policy` when an
independently authenticated policy includes trusted landmark subtrees. The
policy publisher must check each subtree against checkpoints satisfying the
configured cosigner requirements before publishing it, per MTC -09 section
7.4. The client verifies the selected landmark, inclusion proof, exact
certificate body and the selected revocation rule under one policy snapshot.
When the relative certificate advertises an individual Trust Anchor ID, it must identify that
authenticated landmark. An empty property list does not alter the pinned trust
policy. `trust_anchor_groups` patterns are decoded as bounded selection hints
and need not match Bigfoot's single-log group pattern. No third-party
checkpoint network adapter, other cosignature algorithm or revocation
mechanism is implemented; unsupported inputs fail closed. An optional
alternate may be unavailable without invalidating the verified standalone.
This is a code path, not evidence of interoperation with a real third-party CA.
`acme update-trust --mtc` accepts only an explicit owner-only policy file,
an independently authenticated exact SHA-256 digest and a version. It uses the
selected profile validator and the established CA/log identity before
`truststate.Store.ApplyAuthenticated` advances its separate high-water state.
A lower version or same-version different digest is rejected. The update
command performs no network read. The generic profile does not fetch a
third-party checkpoint stream or make a claim about its continuity. Its
standalone and relative proofs use the same versioned policy.

The Bigfoot CA/mirror profile follows below.

`PublicTrustPolicyV2` is a **local, out-of-band trust configuration**, not an
ACME response or a document that a CA must publish. The operator obtains the
CA identity, certificate chain, cosigner keys, log number, distribution URLs,
revocation policy and transport roots through an independently authenticated
channel. The operator creates the canonical policy with
`transport.EncodePublicTrustPolicyV2`, pins its exact SHA-256 digest and version,
and passes the file to `acme bootstrap-trust --mtc`. `mtcTrustConfig` and
`mtcTrustAnchor` name local trust-state files; `mtcTrustIdentity` binds that
state to the independently selected CA and mirror. A TLS connection to the
ACME directory is insufficient to authenticate these values.

| Local policy field | External source and use |
| --- | --- |
| `CAID`, `LogNumber`, `CAPublic`, `CACertificateDER`, `IntermediateDER`, `RootsDER` | Independently trusted MTC CA and PKIX chain; bind the CA cosigner, issuance log and X.509 trust path. |
| `MirrorID`, `MirrorPublic`, `MirrorPrefixURL` | Independently selected C2SP mirror cosigner and its monitoring prefix. The mirror URL is a distribution endpoint, not an ACME directory value. |
| `CAPrefixURL` | CA prefix advertised in the CA certificate's C2SP MTC-TLOG extension; the client reads `<prefix>/<log>/checkpoint`, `landmarks` and tiles. |
| `CRLURL`, `MaxCRLBytes`, `MaxCRLEntries` | Independently selected and bounded X.509 CRL endpoint; every public certificate verification obtains a current issuer-authenticated CRL. |
| `TransportRootsDER`, `ExpiresAt`, `Purpose`, `DNSName`, `Limits` | Local TLS, validity, server-auth, optional name and resource policy. They do not come from untrusted ACME certificate properties. |

ACME uses the directory and order URLs supplied by the server, signed
POST-as-GET and the MTC certificate media types. The distribution reader uses
the C2SP [MTC-TLOG profile](https://c2sp.org/mtc-tlog@v0.2.0),
[tiled-log API](https://c2sp.org/tlog-tiles@v1.0.0) and
[mirror monitoring layout](https://c2sp.org/tlog-mirror@v0.1.0). No Bigfoot
JSON is required on those network interfaces. The MTC
[draft -09](https://datatracker.ietf.org/doc/html/draft-ietf-plants-merkle-tree-certs-09)
does not prescribe one issuance-log or landmark publication protocol; these
C2SP profiles are an explicit client selection, not a general requirement of
MTC -09.

This client currently accepts a narrower relying-party policy: one PKIX MTC
CA and log, one distinct ML-DSA-44 mirror cosigner, its matching C2SP mirror
view, a current CRL, and the C2SP CA-prefix extension. A third-party CA can
interoperate when it offers that public profile and the operator authenticates
the matching local policy. A CA using a different cosigner quorum, signature
algorithm, distribution protocol or revocation mechanism is **unsupported**
by this verifier; its MTC certificate is not thereby nonconforming. No
third-party interoperability has been demonstrated.

The local `mtc issue|resume` path reads all returned authorizations and drives
HTTP-01 via the local server socket. A durable MTC
activation intent is written before the challenge POST, bound to the exact
account, order, authorization, challenge and token. An uncertain result blocks
another automatic activation; a subsequent valid authorization permits
clearing the intent. The published proof remains until its configured expiry
when the outcome is uncertain. DNS-01 and multiple DNS names remain outside
this local installation flow. The local implementation assumes Bigfoot
URL layout in places; those are interop gaps, not requirements of the MTC
draft.

`mtc account register|recover|show|update|deactivate` uses the common RFC
8555 account client and state transitions. Its owner-only account directory is
a child of the MTC state root with a distinct permanent profile marker and one
account key. `mtc issue|renew|rekey` never creates an account implicitly:
before an order mutation they require an active record bound to the exact
directory, key digest and account URL, then use `onlyReturnExisting` with that
same key. The old unreleased root `account-key` file is refused, not imported.
MTC has no mTLS client option. The separate `acme account` store is never
opened as an MTC account. Interoperability of the MTC order, authorization
and challenge paths with a third-party CA remains unverified.
The parent MTC state lock spans the account command or certificate operation;
the nested account-store lock is released after account recovery during an
issuance. This fixed parent-then-account order excludes concurrent local
account mutation from issuance.

Before a MTC `newOrder` request, the CLI writes an owner-only creation intent
that binds the account, subject key artifact, durable exact CSR DER, operation,
CSR digest and exact
order payload digest. If the response is lost or `alreadyReplaced` is returned,
that intent remains and blocks another automatic `newOrder` across restarts.
After a valid order URL is persisted, a matching creation intent can be
cleared; a crash that leaves both records is reconciled only when their
account, operation, subject key and previous issuance fields match. The CLI
records a validated `Location` even when the returned order body is unusable,
but does not promote or finalize that order. `mtc order` displays the local
phase, known URL, marker time and active certificate expiry on request;
ordinary errors do not expose a query-bearing order URL. The CLI does not yet
recover an order from the account orders list or clear an
uncertain intent automatically. Manual selection and reconciliation depend
on the separate order recovery design.
The MTC local state uses format version 2 and accepts only its canonical
encoding; older or extended records are refused rather than silently
interpreted. No released state migration exists.

Before `finalize`, the CLI saves a second intent bound to the exact CSR DER,
order, account and finalization URL. A lost response leaves an uncertain
outcome. If a later read reports `valid`, the marker may be cleared; if the
order remains `ready`, only `mtc resume --confirm-finalize` can retry the same
request after explicit operator judgment. No RFC 8555 idempotence is assumed.
This may delay renewal past the previous certificate's expiry.

The CLI accepts exact HTTPS resource URLs with valid queries and percent
encoding, checks the approved directory origin before using them, and
resolves relative links against the URL of the response that supplied them.
It does not infer `/acme/{provisioner}` or `/order/{id}`. Additional approved
origins are accepted for the account URL only; order, authorization, challenge
and certificate resource URLs still require the directory origin. Multiple
DNS identifiers and authorization methods beyond HTTP-01 remain open.

### MTC lifecycle and polling

A resumed renewal or rekey may verify an expired predecessor using the
recorded `previousVerifiedAt` (generic) or pending `createdAt` (local).
The time must be in the past or present and inside the certificate lifetime.
Proof, issuer, revocation, key, identity and prior issuance bindings remain
mandatory under current trust. New credentials always require current validity.

Local `mtc update-trust` accepts the same configuration, owner-only policy
file, version and digest arguments as local bootstrap. It requires an existing
trust pair and no outstanding creation, order, finalize or installation intent.
Before advancing a synchronized policy it checks any active issuance in an
isolated store, using the existing checkpoint and enforcing CRL continuity.
It may read pinned HTTPS distribution data during preflight and again during
durable verification. The authenticated anchor and configuration precede the
receipt digest update. Repeating the exact command reconciles an interruption.
A stale receipt blocks normal operation. No server state changes.

Local `mtc renew-due` persists ARI polling advice separately from renewal.
The issuance artifact and policy digest bind the cache. A successful waiting
response includes UTC `nextCheck` for the next ARI poll and UTC `renewAt` for
the renewal. The timer checks both locally once per minute while idle.
[Retry-After](https://www.rfc-editor.org/rfc/rfc9773.html#section-4.3.2)
sets the poll interval within one minute to one day. Unavailable advice uses
a six-hour retry and retains an earlier ARI renewal deadline. The schedule
does not authorize issuance or replace the verification of an active key.

## External flow and ownership

1. The operator supplies an independently authenticated canonical
   `PublicTrustPolicyV2` JSON, its version and SHA-256 digest through a
   protected configuration channel. The server's owner-only configuration
   and the CLI's configuration pin that digest independently. Each program
   runs an explicit first-boot `mtc bootstrap-trust` action using
   `truststate.Open().Bootstrap(version,digest,policy,validator)` with its own
   two owner-only state files in separate recovery domains. A downloaded
   network policy cannot bootstrap itself. This CA policy has `DNSName:""`
   and `Purpose:serverAuth`; it pins the issuer and distribution, while each
   CLI and server independently calls `leaf.VerifyHostname(requestedDomain)`
   after proof validation. Bigfoot supports an empty `Trust.DNSName`, but a
   generic public policy must be published. The operator also configures the public ACME
   directory `https://mtc-demo.borealcryptosystems.com/acme/{provisioner}/directory`.
   The provisioner is explicit configuration. ACME HTTPS identity is
   conventional; ACME reachability does not imply public C2SP reachability.
2. The subscriber starts the web process on TCP 80 with no certificate. Its
   only HTTP endpoint is RFC 8555 §8.3
   `/.well-known/acme-challenge/{token}`. The CLI creates an ACME order for
   the subscriber's configured DNS name, sends the key authorization to the
   local control socket, triggers validation, polls with a deadline and removes
   the token. The CA, not this server, validates the HTTP response over port 80.
3. The CLI submits a CSR signed by the subscriber key and obtains standalone.
   Once it passes pinned-policy, signature, CRL, identity and key checks, the
   CLI installs a standalone-only generation so HTTPS can start promptly.
   It then examines each `acme-optional-alternate` link from the *same order*
   under the independently pinned trust policy. If exactly one relative form
   verifies, it is eligible for installation; several verified forms are
   ambiguous and leave standalone active. A pending alternative uses HTTP 202;
   `Retry-After` is optional, with the configured poll interval used
   when it is absent or unusable (§9.1 of MTC-09).
   A supervised `mtc watch-relative` process runs bounded attempts, releases its
   local state lock between them and persists the earliest permitted retry
   across restarts, including delays longer than one minute. The standalone
   certificate URL uses the same durable waiting rule after HTTP 202. The
   standalone receipt retains the alternate URLs. A server delay beyond the
   explicitly configured `maxRetryAfter` remains intact in protected state;
   automatic retries stop, and `mtc order` shows the exact earliest retry date
   for an operator to resume manually. Lack of an alternate is reported, not treated
   as invalid standalone issuance. A local or authenticated permanent account
   refusal also stops the watcher for operator action. Transient directory,
   transport, 429 or 5xx account lookup errors remain retryable without
   creating a second account. The supplied systemd unit restarts on failure
   only, so the operator must restart it after repairing a permanent account
   refusal.
4. The CLI verifies the relative form against the authenticated CA/mirror
   subtree, same TBS/serial/entry, active landmark and policy. It then
   attaches the relative form to the *same* active emission. The server
   independently revalidates the request, durably installs one new generation,
   switches its in-memory TLS identity and acknowledges it. A failed install
   leaves the previous generation active. Once relative exists, the two
   demonstration handshakes do not involve new issuance or server restart;
   the relative attachment durably changes the credential generation between
   the two connections.
   The landmark number and exclusive expiry come from the CA `/landmarks`
   document over the pinned HTTPS distribution channel. The cosigned
   checkpoint authenticates the subtree hash; it does not cosign those
   listing metadata. Both are required for admission.
5. A client announcing only `caID` in `trust_anchors` receives standalone.
   After it authenticates and persists the relevant landmark, a *new TCP
   connection with a full TLS 1.3 handshake* announces
   `caID.1.N.L` or applicable `caID.2.N.Llatest` with `Llatest >= L` and
   receives landmark-relative.
   Merely possessing a landmark does not cause selection. The server favors
   the relative form when both match, as MTC-09 §8.2 recommends. The browser
   owns its validation and automatic trust synchronization; this repository
   supplies no Chromium implementation.

## Local control protocol, version 1

The server alone creates a Unix stream socket at a configured absolute path
under a 0700 runtime directory. The socket is 0600. The CLI runs as the same
dedicated service UID. On each connection the server checks Linux `SO_PEERCRED`
against that UID; a pathname or file mode alone is insufficient. There is no
TCP control port and no HTTP administration route. Messages are one unsigned
32-bit big-endian length followed by one UTF-8 JSON object; the reply has the
same framing. Duplicate and unknown JSON fields, trailing data, unknown
version, oversized frame or concurrent request beyond the configured bound
are refused. A request has `version:1`, a random `operationID` (16 bytes in
base64url), and exactly one operation:

| Operation | Request | Success reply |
| --- | --- | --- |
| `putChallenge` | DNS name, RFC 8555 base64url token, account-key JWK thumbprint, exact key authorization, absolute expiry UTC; no private key | token and expiry acknowledged after in-memory publication |
| `deleteChallenge` | DNS name and token; idempotent | token absent |
| `installStandalone` | PEM private key, standalone PEM bundle, expected policy digest and canonical serial/TBS digest; byte fields base64url | active generation digest, serial, TBS digest, `standalone`, UTC activation time |
| `attachRelative` | relative PEM bundle, expected active generation digest, authenticated landmark ID and canonical serial/TBS digest; byte fields base64url | active generation digest, serial, TBS digest, landmark ID, UTC activation time |
| `status` | no additional data | current generation digest and public emission identity, or typed `unconfigured` / `unavailable` code |

The operation result is an explicit typed success or stable error code. The
wire frame is capped at 3 MiB, key at 64 KiB, each PEM bundle at 1 MiB and
challenge authorization at 1 KiB; these are initial implementation bounds,
not measured service capacity. There is one request per connection and a
bounded deadline. The protocol does not log request bodies, keys or proofs.
`putChallenge` validates the exact DNS name, token grammar, authorization
against the supplied account-key JWK thumbprint and expiry; maximum pending
tokens and lifetime are bounded. A wrong Host, path, method or expired token
returns no authorization. Challenge state is deliberately volatile: after a
restart the CLI must re-publish its still pending token before notifying ACME
again. The CLI treats an ambiguous socket timeout as unknown, checks `mtc status`
or retries the same `operationID`, and never claims success without an ack.

`installStandalone` requires a pinned policy digest equal to the server's
independently bootstrapped state; proof, signature, CRL, DNS, EKU, key and
freshness verification must pass. `attachRelative` requires the active
standalone generation and matching serial, TBS, subject key, DNS and log entry;
it fetches and verifies CA and independent mirror views, Merkle consistency
and the active landmark. The caller-supplied digest is only an assertion to
compare, never an authority to set trust. The server maintains its own policy
and antirollback state files. Landmark acquisition uses
`PublicDistributionClient.FetchTrustedSubtree`; it advances this state only
after complete verification. Policy rotation is an explicit operator action:
a higher version and exact digest arrive over the same protected channel as
bootstrap, are validated, then applied with
`truststate.Store.ApplyAuthenticated` after comparing the exact new bytes to
the operator-supplied digest. A stale or same-version different
policy is refused. Both programs load the new policy independently; no IPC
install changes policy. Losing either or both state files blocks trust use
pending authenticated recovery; a fresh empty pair is never silently treated
as a new trust domain. The documented backup procedure restores both files
and a separately retained high-water digest; restoration of all domains to an
older coherent state remains a disclosed deployment risk.

Installation is serialized. Under an owner-only state directory the server
writes candidate files with 0600, fsyncs files and directory, and renames the
complete candidate to a content-addressed generation. An independent
credential anchor in a separate owner-only file and backup domain records a
monotonically increasing `(log number,index,stage)`
where `stage` is standalone or relative. A new emission must advance the log
index; for the same emission only standalone → relative is allowed. Changing
log number requires an explicit, authenticated policy migration. The server
first durably advances the anchor with the candidate digest and operation ID,
then atomically replaces `current`, fsyncs the parent, swaps the immutable
in-memory TLS configuration and acknowledges. On restart an anchor ahead of
`current` causes recovery of the exact complete generation by digest; a
missing candidate blocks HTTPS. A `current` behind its anchor is never served.
The last operation ID and request digest are retained in the anchor until
superseded. While healthy, an exact retry returns the active result. A changed
payload with the same ID or an older emission returns `rejected`; a certain
pre-commit refusal leaves the anchored generation and HTTP-01 available.
`rejected` also covers unverified credentials and does not, by itself, prove
that an earlier attempt with the same ID made no durable commit. Disk or
activation uncertainty and listener unavailability return `unavailable`.
During restart reverification or after local credential expiry, `status`
reports the stable code `unavailable`. While closed, `attachRelative` returns
`unavailable`. An exact `installStandalone` retry for the anchored operation
may complete reverification and then receive a truthful active ACK. If live
verification still fails, it receives `unavailable`; a changed payload with
the same ID receives `rejected`. If the anchored record was read intact but
is inadmissible, a newly verified standalone emission may replace it only at
a strictly greater log index under the same log identity. A damaged or
unreadable anchor permits no replacement through IPC. The CLI retains an
unacknowledged intent after any non-`ok` response or ambiguous failure and
retries the same operation ID; no error code alone establishes absence of an
earlier durable commit.
An ambiguous earlier install is resolved by a healthy `status`, a successful
exact retry, or a newer verified emission. No closed state reports a falsely
activated generation.
If both the pointer and independent anchor are restored together to an old
coherent state, operator backup controls must detect it; the software does
not claim impossible local rollback protection.

The CLI stores its ACME account key and subject key in separate 0600 files.
It keeps the active subject key and previous standalone PEM in its protected
state after installation, so renewal/rekey never depends on reading server
state or exporting a key over IPC. The server has its own active copy. The
CLI does not delete either prior copy before a replacement is acknowledged.
Renewal must reuse the key; rekey creates a new one. Bigfoot's experimental
`mtcLifecycle` operation, not RFC 8555 or MTC-09, requires a JWS proof signed
by the old key and tied to the prior issuance, new CSR and operation; the CLI
uses the existing Bigfoot ACME client method and refuses a request when the
required old key or proof is unavailable; the operator must recover the
protected old key or create a new authorized order. The durable order receipt stores
the alternative URLs and stage, not key material. A supervised systemd
watcher resumes pending relative fetches and logs distinct failures. The
current CLI has `mtc renew` and `mtc rekey` commands that bind the proof to the
previous verified standalone certificate, active subject key, new CSR and
durable order. They have not yet passed real CA/mirror qualification.
The CLI `mtc export-trust` command is a diagnostic comparison of its verified
CA/landmark IDs and expiry, not a browser trust bootstrap or a transfer of
the authenticated subtree. Chromium must independently authenticate the
subtree before updating its persisted trust and ClientHello IDs.

## TLS, logging and operation

The HTTPS listener starts only after a valid generation is active, on an
explicit TCP address. TLS 1.3 only, HTTP/1.1, no QUIC/HTTP/3 and session
tickets disabled for the demonstration. The server does not silently send a
certificate for an unannounced anchor. SNI, HTTP Host and the certificate DNS
name must agree. Certificate validity, the pinned policy expiry and the
selected landmark's active interval are checked from locally retained
pinned-channel listing metadata and authenticated subtree evidence at
selection time. No outbound fetch is made in a TLS handshake.
The CLI's relative watcher fetches current public trust evidence while a
relative upgrade is pending and reports a failed attempt; after attachment
it checks server status without continuous network refresh. The server repeats public
proof/CRL verification on each installation and process restart. A running
server continues to serve an already verified generation during an outage
only until locally known certificate, policy or landmark expiry. On restart,
if a required fetch or verification fails, HTTPS stays closed and HTTP-01
remains available. A standalone generation needs the current CA CRL;
a relative generation also needs the CA/mirror subtree and landmark data.
Each recovery attempt has a bounded deadline; supervised attempts continue
at a configured interval. A failed relative reverification does not silently
downgrade the persisted generation to standalone. T3 and T11 expect refusal
when crash and outage coincide. Client-side revocation validation remains
necessary for every connection under MTC-09 §7.5. While the process runs,
if relative is no longer admissible, a group ID can select standalone because
MTC-09 §8.2.1 includes `caID` in that group; an individual landmark ID
cannot. An expired standalone causes the handshake to fail. On restart, an
expired landmark makes a persisted relative generation fail reverification,
so HTTPS remains closed until a newer verified emission is installed;
restart does not rewrite that generation as standalone. HTTP port 80 and
HTTPS port 443 are separate listeners in one process. The server serves a
configured static HTML page at `/`. An unexpected HTTPS listener termination
or uncertain post-commit activation terminates the process with an error so
the service supervisor can restart and reverify the anchored generation.

The server uses Bigfoot `crypto/mtctls`, not standard `crypto/tls`, for MTC
handshakes. In addition to selection by ClientHello IDs, draft-08 §5.6
requires its available individual IDs in EncryptedExtensions when a candidate
path exists, and §5.5 requires the empty `trust_anchors` marker in the first
CertificateEntry when the selected path matched. The server and integration
tests verify both extensions and the ID chosen. Group membership follows
draft-08 §5.3.1 range containment: `caID.2.N.Llatest` matches a relative
certificate at `L` when `Llatest >= L`, not only when equal. A same-CA group
from another log or with a smaller latest landmark does not match relative
but still contains `caID`, so it selects standalone. A foreign CA ID with no
compatible path fails without changing the installed generation.

One structured connection record contains UTC start/end, local connection
ID, remote address, SNI, selected representation on a successful handshake,
handshake outcome, TLS version/cipher/group if exposed by the TLS stack,
socket bytes through handshake, DER leaf and chain sizes separately,
request method and path category without query/body, HTTP status, close
class and duration. The exact TLS `Certificate` message size remains a
Bigfoot `mtctls` instrumentation dependency; no socket-byte estimate is
presented as that size. Logs go to journald;
address retention and access are deployment settings. A systemd unit runs
one unprivileged UID with `CAP_NET_BIND_SERVICE` for 80/443, owner-only state
and runtime directories, bounded connections, input sizes and timeouts, and
graceful SIGTERM handling. No secret appears in process arguments or logs.

## Choice and dependencies

The shared webroot alternative would let the CLI write token files, but it
introduces a second path validation and ownership protocol and does not solve
credential activation. A signal plus `current` symlink has no authenticated
ack and difficult partial failure semantics. A single bounded, peer-checked
Unix socket handles both challenge publication and installation, while the
server owns every credential write. It does require both programs to run
under the same restricted UID in this version; compromise of that UID can
replace the active key. A distinct UID protocol needs an explicit policy and
is outside this contract.

The [build instructions](INSTALL.md#development-build) pin a public Bigfoot
CA source revision and use its Go workspace. End-to-end operation requires
a CA, an independent mirror, a trust policy and, for relative retrieval,
an alternate endpoint. The reference site's combined `/` and `/acme` HTTPS routing is a Bigfoot
integration dependency: its ACME clients use a conventional TLS CA identity,
while MTC capable browsers use the MTC page identity. This server is the
subscriber application and does not implement that public front end.
Automatic Chromium trust synchronization, global build trust roots and
ClientHello construction belong to the separate browser work. They must be
qualified together before the end-to-end public demonstration is claimed.

## Acceptance evidence

The Linux campaign must show HTTP-01 with the real CA, both forms from one
order, CA and independent mirror verification, atomic install and restart
recovery, negative trust and IPC cases, renewal/rekey, and two distinct TCP
handshakes with observed ClientHello IDs and transmitted forms. It must
report commands, component revisions, source hashes and results. Tests with
synthetic local certificates can check parsing and state transitions, but no
fake CA or fake mirror establishes application interoperability.
