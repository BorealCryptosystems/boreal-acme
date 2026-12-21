# MTC subscriber server and ACME client threat model — revision 9

Status: experimental implementation, 21 December 2026. Applies to both independently
distributed Linux/amd64 components described in `INTERFACE_CONTRACT.md`.
Method: OWASP threat modeling (assets, entry points, trust boundaries,
controls and verification), with STRIDE applied to each data flow. Likelihood
and impact are qualitative for this experimental public service; they are not
accepted residual risk ratings. The model must be updated with implementation
and independently reviewed before deployment.

## Assets, actors and boundaries

Assets: ACME account key, subscriber subject key, authenticated public MTC
policy and antirollback high-water marks, CA and mirror checkpoint history,
accepted landmark subtree, canonical issuance identity, HTTP-01 token,
installed credential generation and connection evidence. Browser trust state
is a separate asset outside these repositories.

Actors: subscriber operator, CLI process, server process and its dedicated
Linux UID, Bigfoot CA, independent mirror, unauthenticated Internet client,
ACME validator, network intermediary and local process with or without the
server UID. An attacker may control Internet requests and public distribution
responses, replay stale signed material, race local files or IPC, interrupt
processes, and supply malformed ACME or C2SP data. The attacker is not assumed
to forge the configured CA/mirror signatures or gain root; compromise of the
shared service UID is treated as a material residual exposure, not silently
excluded.

Flows and boundaries:

| Flow | Boundary | Required invariant |
| --- | --- | --- |
| CLI ↔ ACME over HTTPS | Internet to account authority | Directory and linked URLs are constrained; JWS binds account/order; challenge and CSR relate to the authorized DNS name. ARI links remain on the directory origin; a renewal order reflects the verified predecessor identifier. |
| CA → subscriber HTTP-01 | Internet to unauthenticated port 80 | Only an active exact token is returned at the RFC 8555 path; Host and method are checked. |
| CLI/server → CA and mirror C2SP | Untrusted distribution to local trust | Policy is pinned; both views, signatures, consistency and freshness are checked before state promotion. Revocation is checked when the authenticated policy requires it. |
| CLI → server Unix socket | Local caller to credential authority | Same UID peer credentials, bounded protocol, idempotent operation, no public administration route. |
| Server → disk and TLS memory | Untrusted files/restart to active identity | One verified generation, atomic durable pointer, no mixed key/cert, no serving unverified state. |
| Browser → server TLS | Remote ClientHello to certificate selector | SNI and Trust Anchor IDs select only a compatible form; no implicit trust or silent fallback. |
| Server → journald | Sensitive runtime to operator evidence | No private key, proof body, authorization or query string; errors remain diagnosable. |

Assumptions to verify in qualification: the public CA and independent mirror
are distinct real services; the subscriber controls DNS and TCP 80/443; the
initial policy and state anchor arrive over a separately authenticated
operator channel; Linux filesystem `rename`/`fsync` and peer credentials have
the expected semantics; Bigfoot exposes a fixed consumable module revision.
No HSM, browser implementation, public front end deployment or CA/mirror
qualification is claimed by these two components. Their absence blocks the
corresponding end-to-end evidence, not local source development.

The CLI persists an ES256 account key and a separate ML-DSA-87 subject key.
An owner-only configuration file fixes the HTTPS ACME directory, public
trust state, CA TLS root and all resource bounds. Account creation requires
an explicit terms agreement setting. A supervised relative watcher releases
its local state lock between attempts; an uncertain installation replays a
durable operation ID. Its retry diagnostics classify errors without echoing
untrusted CA responses. Server connection logs include peer addresses and
SNI but reduce non-root HTTP paths to a category; deployment retention and
access controls remain an operator decision.

## STRIDE scenarios and traceability

`H`/`M`/`L` are preliminary likelihood and impact. Test IDs identify required
negative or interruption cases. Unit tests cover some of T3–T9. Verifying CA,
mirror and browser behavior requires separate integration tests.

| ID / STRIDE | Scenario and likelihood × impact | Control and invariant | Required evidence |
| --- | --- | --- | --- |
| S1 Spoofing | Attacker returns a C2SP view from another CA or mirror; M×H. | Pin CA ID, keys, origins and mirror policy out of band; verify both signatures and exact log identity. | T1 wrong CA/mirror key and origin rejected; real two-view integration. |
| S2 Tampering | Checkpoint, tile, entry or landmark differs or is incomplete; H×H. | Verify Merkle root, inclusion and consistency; enforce bounds; no partial promotion. | T2 corrupt/absent tile, entry, signature and mismatch, previous state unchanged. |
| S3 Repudiation | CLI times out after install commit and repeats, or server loses ack; M×M. | CLI persists a typed install intent and operation ID before IPC; server generation anchor persists operation ID and digest before `current`; `status` and idempotent retry. A certain pre-commit refusal leaves recovery active; a coherent but inadmissible anchor can be superseded only by a newer verified emission. | T3 cut before/after durable intent, anchor and pointer rename and after memory swap; one active generation. In the crash/outage case, T11 additionally requires closed HTTPS and `unavailable` status until reverification or verified replacement. |
| S4 Information disclosure | Logs leak private key, ACME authorization, full proof or sensitive query; M×H. | Structured allowlisted fields, path categories and no bodies; private state 0700/0600. | T4 scan logs and file modes under success and failures. |
| S5 Denial of service | Oversized JSON, PEM, token set, slow HTTP or many connections consume resources; H×M. | Frame, field, count, concurrency and deadline bounds; HTTP timeouts. | T5 bounds ±1, slow/read cancellation, connection cap, no exhaustion. |
| S6 Elevation of privilege | Other local UID connects or symlink swaps credential target; M×H. | 0600 socket, SO_PEERCRED, server-owned directory, safe open and atomic rename. | T6 foreign UID denied; symlink and traversal rejected. |
| S7 Spoofing | Wrong Host/token obtains or replaces HTTP-01 response; H×M. | Exact Host/path/method/token and expiry; authorization derived from correct account key. | T7 wrong Host, token, path, method, expired token, restart loss. |
| S8 Tampering | One MTC representation or key belongs to another issuance or a generic CA policy is mistaken for name authorization; M×H. | Verify same TBS/serial/entry and key, DNS/EKU with `VerifyHostname(requestedDomain)` in both programs, policy and public proof before install and relative attachment. | T8 swap key, chain, serial, TBS, landmark ID, requested DNS and stale CRL; old active retained. |
| S9 Tampering/rollback | Signed but old checkpoint or previous generation is replayed; M×H. | Separate trust-state high water and credential anchor `(log,index,stage,digest)`; reject `current` behind anchor and older emission. | T9 old checkpoint/landmark, state rollback and restored old current pointer rejected; coherent restoration limit documented. |
| S10 Spoofing | Client announces CA ID only yet server sends relative, or group ID from another log; M×H. | Individual ID equality or group range containment from draft-08; relative only when corresponding active landmark matches; TLS extension markers verified. | T10 real full TLS ClientHello individual/group at equal and newer landmark/CA-only/foreign ID; EncryptedExtensions and CertificateEntry observed. |
| S11 Denial of service | C2SP/ACME unavailable during issuance, refresh or restart; H×M. | Bound each retry attempt and context; refuse unverified install. A running server preserves its verified generation within local expiry; a restarting server closes HTTPS until it can reverify the anchored generation or replace an intact but inadmissible record with a newer verified emission. Client revalidates revocation. | T11 outage/202 without valid Retry-After; combined crash/outage keeps HTTP-01 but no HTTPS; no false installed status; expiry fails closed. |
| S12 Tampering | Same shared UID malicious code issues IPC install or reads keys; L×H. | Dedicated UID, no unrelated process under it, peer check and protected state. | T12 deployment unit inspection; residual shared-UID risk for operator decision. |
| S13 Repudiation | TLS resumption or HTTP/3 hides second certificate, misleading evidence; M×M. | Disable tickets and QUIC; new TCP 4-tuple; log full handshakes and actual sent form. | T13 packet/trace and logs for two distinct full handshakes. |
| S14 Information disclosure | Trust Anchor ID list fingerprints browser trust state; M×M. | Browser owns disclosure policy; server does not log full ID vector. | T14 log review; browser qualification records policy separately. |
| S15 Tampering/rollback | A stale or forged CA `/landmarks` listing changes number, interval or expiry without changing the checkpoint; M×M. | Pin the CA HTTPS origin, parse and bound the listing, require an unexpired active interval covering the entry, and authenticate the subtree hash against the fresh CA/mirror cosigned checkpoint. The listing itself is not cosigned: a compromised pinned CA origin can alter admissible metadata without breaking that hash, and a still-active older listing need not be rejected solely for age. The relying party validates independently. | T15 reject expired, malformed or out-of-window listings and mismatched subtree; inspect behavior for a still-active older listing and an extended expiry without claiming cryptographic detection of a compromised CA origin. |
| S16 Spoofing/Tampering/DoS | An ARI or account `orders` link points outside the selected ACME origin, an ARI response supplies an invalid window or unsafe explanatory URL, substitutes a predecessor in `newOrder`, or an accepted replacement order loses its local pending receipt; M×M. | Bound GET response and time, require HTTPS same-origin ARI resource and same-origin account orders link before signed POST, and valid JSON/window/Retry-After; validate and print the optional HTTPS `explanationURL` without following it. Derive `replaces` only from the locally verified predecessor and require its exact reflection in every order response. On `alreadyReplaced`, inspect at most 256 recent pending orders from the authenticated account listing and resume only one with the exact URL, DNS and predecessor; fail closed otherwise. Explicit manual renew/rekey send `replaces` without querying ARI and may run outside the suggested window. | T16 off-origin ARI and account orders links refused before network; malformed ARI or explanatory URL refused; response size/deadline bounded; wrong `replaces` response refuses installation; legacy directory omits `replaces`; recovered order is exact, ambiguity and missing candidate refused. |
| S17 Tampering/DoS | A local attacker swaps a parent directory between a symlink check and a revocation certificate, configuration or secret-key read, or supplies a FIFO that blocks before type validation; M×H. | Walk each absolute path component through pinned `openat(O_NOFOLLOW)` directory descriptors, reject unprotected ancestors, and open the final file with `O_NOFOLLOW|O_NONBLOCK` before bounded type, owner and size checks. A root-owned sticky parent protects an existing service-owned child against another UID. A process sharing the CLI UID can still replace its own entries and remains a residual threat. | T17 symlink at every segment, writable unprotected ancestor, FIFO, race of a parent swap, and valid owner-only inputs. Execution pending. |
| S18 Spoofing/DoS | A classical or MTC ACME CA returns DNS identifiers or SANs with different ASCII letter case; exact byte comparison rejects an equivalent name or inconsistent normalization binds another name. M×M. | Canonicalize only ASCII A–Z in server-returned DNS identifiers after strict LDH/wildcard validation, then compare with the signed CSR and persisted canonical name. Preserve exact URLs, account identifiers, challenge tokens, IDNA, dots, wildcard shape and non-DNS types. Reject malformed, duplicate or substituted names after canonicalization. | T18 mixed-case classical and MTC order, authorization, challenge reread and issued SAN accepted only for the same canonical DNS name; duplicate case variants and malformed names refused. Execution pending. |
| S19 Tampering | An expired predecessor prevents recovery or historical validation authorizes a new credential. M×H. | Only a recorded renewal or rekey can defer predecessor expiry. Require the recorded instant inside its lifetime, current policy and revocation, exact old issuance, CSR and key bindings. | T19 Expired signed predecessor, invalid instants, changed proof and strict new issuance. |
| S20 Spoofing / rollback | A policy update changes the authority, skips revocation or leaves a mismatched receipt. M×H. | Pin bytes, version, trust identity and domain. Serialize with issuance, revalidate stored representations and bind only the same receipt. Fail closed on interruption and allow authenticated replay. | T20 Wrong pin, stale version, outstanding work, exact receipt and replay. |
| S21 Denial of service | An ARI response or stale timer state forces polling or defers renewal. M×H. | Bound Retry-After, distinguish renewal from polling, bind cached advice to the issuance and trust policy. Reverify before renewal. | T21 Interval limits, restart, replacement, malformed state and fallback. |
| S22 Denial of service / repudiation | A full order directory strands a new issuance or hides ARI history. M×H. | Check capacity before submission. Move only terminal records to owner-only storage and resolve predecessors by exact ID. | T22 Capacity, pending protection, archived lookup, conflicts and path refusal. |
| S23 Tampering | A group or other writer replaces an HTTP-01 proof after local inspection; M×H. | The client checks exact content and inode before activation and cleanup, and refuses symlinks, but does not check permission bits. The CA validates the actual HTTP response. A writable directory permits a later race and must be protected by the operator if its writers are untrusted. | T23 shared path accepted; altered content, replacement inode and symlink refused before activation; external HTTP response checked in qualification. Residual race remains. |
| S24 Tampering | A missing CRL is misread as proof of non-revocation; M×H. | Generic MTC trust selects `crl` or `not-required` in authenticated, versioned policy bytes. `crl` fails closed on missing or stale data; `not-required` explicitly omits the check and rejects mixed CRL data. No fallback on network error. | T24 both policy modes, absent/malformed CRL under `crl`, mixed material and unknown mode refused; real policy bootstrap pending. |

Controls are owned by the receiving trust boundary. HTTPS transport alone
does not authenticate log contents. A valid client certificate or possession
of a challenge token does not authorize an installation. No unsigned or
unknown-version trust format is accepted. The old credential may continue
serving only while its own validity and policy allow it; expiry must fail
closed, even during distribution outages.

## Security review and residual decisions

Before implementation review, inspect every new source file for secret
defaults, hostile delimiters, path confinement, sensitive buffer lifetime,
cryptographic binding and error oracles. Fuzz or bounded corpus tests must
cover frame/JSON/PEM/token parsing and state transitions; the corpus and
duration are recorded. Real CA/mirror integration is required for trust
claims. A synthetic fixture is only a unit test of local parsing.

Remaining decisions for an operator before public activation: acceptance of
the shared service UID exposure, including same-UID local file substitution,
and coherent whole-state rollback exposure;
selection of the protected initial policy delivery and backup channel; IP log
retention/access; measured load limits and public
availability targets; approval of network exposure. These do not prevent
writing or locally testing the proposed components. No residual risk is
accepted by this document.
