# Boreal ACME threat model — revision 12

This model covers the Linux x86-64 client, its local Go packages, persistent
state and the optional [mtc-https](https://github.com/BorealCryptosystems/mtc-https)
control connection. It uses the
[OWASP threat modeling process](https://owasp.org/www-community/Threat_Modeling)
to identify assets, flows, trust boundaries and controls, then applies
[STRIDE](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats)
to those flows. The [interface contract](INTERFACE_CONTRACT.md) identifies
the implemented RFC, Internet-Draft and C2SP versions.

## Assets, actors and boundaries

Protect the account, EAB, mTLS and subject keys, signed CSRs, challenge
proofs, order and recovery records, installation receipts, trust policies,
high-water marks, checkpoint history and revocation evidence. Preserve
the distinction between fetched bytes, verified issuance and acknowledged
installation. Availability matters especially during renewal and recovery.

The operator selects an ACME directory and any additional origins, controls
DNS or HTTP publication, authenticates trust inputs and runs the client.
The CA controls accounts, orders and validation. Policy publishers,
cosigners, mirrors and distribution services have distinct roles. A remote
party may supply malformed resources, replay signed data, withhold replies
or observe traffic. A local process may manipulate files or sockets, race
updates or interrupt an operation. A shared service UID can read its own
secrets and alter its files.

The model assumes a trusted host kernel, clock, administrator and build
environment, secure independent delivery of pins and uncompromised required
signing keys. An attacker with root access can replace the executable and
all local evidence. Local file permissions cannot contain that attacker.
An authorized CA can misissue, and a compromised policy publisher can
choose unsafe trust inputs. A valid TLS session cannot remove those risks.

| Flow | Trust boundary and invariant |
| --- | --- |
| Source and dependencies → binary | Build from this module with `GOWORK=off`. Review the source and [provenance](PROVENANCE.tsv) of local ACME, JOSE and MTC code. Go module checksums alone cannot authenticate local copies. |
| Operator → client | Enforce protected configuration and separate account stores. Keep transport roots, certificate roots, EAB, mTLS and ACME account authorization distinct. Preserve both keys across uncertain rotation. |
| Client ↔ ACME | Authenticate HTTPS, constrain resource origins before signing, bind account, order, CSR, explicitly requested profile, exact identifiers and any predecessor. A challenge or client certificate alone cannot authorize a local install. |
| Client → HTTP-01 or DNS-01 → CA | Publish the proof for the selected challenge. The operator controls webroot writers or DNS changes. The CA observes the actual public response. |
| CA → client → conventional installation | Verify the issued chain against the selected issuance roots, requested names and subject key. Protect the private key and installation directory separately from public material. |
| CA, policy publisher, mirror or LDP endpoint → MTC verifier | Apply the selected policy, signer requirements, inclusion, freshness, continuity where available and explicit revocation rule before accepting a representation. Issuance-only output stays unverified. |
| Client ↔ disk | Bind intents and receipts to exact operations and credentials. Serialize mutations. Preserve uncertainty after interruption and keep trust recovery domains separate. |
| Client ↔ optional local server | Check Linux peer credentials before sending secrets. Require bounded requests, typed replies and a matching acknowledgment. The server owns activation, CRL refresh and TLS selection. |
| Client → operator | Limit diagnostics and protect intentional outputs such as order URLs, tokens, CSRs, certificate bundles and trust metadata from unnecessary disclosure. |

## STRIDE scenarios and traceability

All unqualified S and T numbers in this document belong to **boreal-acme**.
Use `boreal-acme:S16` and `mtc-https:S16` in cross-project reports.
The [server model](https://github.com/BorealCryptosystems/mtc-https/blob/main/THREAT_MODEL.md)
has its own numbering. Its S16 through S20 concern duplicate acknowledgments,
stored versions, CRL updates, key retirement and IPC deadlines respectively.
Client S3, S9, S11 and S24 touch these boundaries. Identical numbers imply
no shared verdict or test coverage.

Ratings give qualitative likelihood × impact (L low, M medium, H high)
for an exposed deployment. T1–T24 identify existing evidence or its limits.
Test names refer to the `cmd` and `internal` directories in the source
revision matching your release. A reference describes scope only. It conveys
no execution result, independent review, interoperability finding or
acceptance of residual risk.

| ID and STRIDE category | Threat and rating | Control and residual exposure | Existing evidence and limits |
| --- | --- | --- | --- |
| S1 Spoofing | A substituted issuer, mirror, key or local verifier changes trust. M×H | Authenticate authority, log, cosigners and origins independently. C2SP requires both views. Review local adaptations separately from module verification. | T1 `TestBundleVerifiesOptionalPropertiesAndExactCAChain`, `TestLocalPolicyUpdate` cover chain and policy bindings. They cannot attest to the build or a live mirror. |
| S2 Tampering | A checkpoint, tile, entry, signature or LDP proof is altered. H×H | Check bounds, signer policy, inclusion and consistency before promoting evidence. For embedded landmarks, the publisher owns checkpoint authentication. | T2 `TestCheckpointContinuityAndRestoration`, `TestExpiredMTCPredecessor` cover continuity and proof binding. No end-to-end distribution claim. |
| S3 Repudiation | A missing or stale IPC reply suggests a false installation. M×M | Persist the exact intent before sending it. Match operation ID, code, stage, issuance and applicable landmark. Retain an uncertain result for replay. Server activation is separate. | T3 `TestInstallIntentReplayAndUpgrade`, `TestAcknowledgedRejectsWrongRepresentation`. Server commit and crash recovery belong to mtc-https. |
| S4 Information disclosure | Errors reveal secrets, proofs or query-bearing URLs. M×H | Return bounded diagnostic categories and protect state. Explicit operator output still needs access controls. | T4 `TestRetryCategoryDoesNotEchoUntrustedError`, `TestGenericACMEProblemOutputIsAllowlisted`, `TestKnownOrderErrorDoesNotExposeURL`. |
| S5 Denial of service | Oversized responses or slow peers exhaust memory or block progress. H×M | Bound frames, bodies, counts, deadlines and distribution work. In issuance-only mode, cap all proof entries at the configured count (64 by default, at most 1,024) and the DER leaf at 256 KiB. Constrain LDP destinations, disable proxy and redirect expansion. | T5 `TestFrameAndResponseBounds`, `TestDoCancelsBlockedReply`, `TestBundleFetchRefusesUnboundedOrForeignRequest`, `TestIssuanceOnlyCosignatureLimits`. These checks do not measure service capacity. |
| S6 Elevation of privilege | A foreign UID impersonates the server or substitutes a local path. M×H | Require protected directories, a private socket and matching peer UID. Refuse symlinked private state. | T6 `TestDoChecksSocketAndReply`, `TestMTCAccountDirectoryRejectsSymlink`. Server-side peer authorization is independent. |
| S7 Spoofing | A challenge from a different authorization obtains a proof. H×M | Bind challenge URL, token, name, account and authorization. Local HTTP-01 publication expires. A lost activation reply blocks an automatic repeat. | T7 `TestChallengeRequiresOneBoundHTTP01`. Public HTTP routing and DNS publication lie outside this check. |
| S8 Tampering | A key, name or representation is substituted, or unverified output is treated as trusted. M×H | Verify signed CSR, SPKI, DNS set, proof and issuance identity under the selected policy. Bind supplied properties. Isolate issuance-only configuration and label its output unverified. | T8 `TestGenericCARequiresSubscriberHostnameAndKey`, `TestRelativePropertiesAreOptionalButSuppliedValuesAreBound`, `TestIssuanceOnlyRejectsMalformedRepresentation`, `TestIssuanceOnlyConfigIsExplicitAndSeparate`. |
| S9 Tampering | Replayed trust state, checkpoints or receipts resurrect stale credentials. M×H | Maintain independent high-water state and monotonic receipt checks. A coherent rollback of all recovery domains requires independent operator evidence. | T9 `TestBootstrapRollbackAndInterruptedUpdate`, `TestTrustRestorationDomains`, `TestProtectedOrderAndMonotonicActiveReceipt`. |
| S10 Spoofing | A wrong CA or landmark ID is used to request a TLS representation. M×H | Derive exported IDs from verified evidence. TLS group matching and certificate selection belong to the server and relying party. | T10 `TestTrustExportChecksDerivedIDsAndExpiry` covers diagnostic IDs only. |
| S11 Denial of service | ACME or distribution is unavailable during issuance, restart or refresh. H×M | Respect durable retry times. No unverified install or claim of service availability. An outage cannot extend CRL, policy, certificate or landmark validity. | T11 `TestPendingStandaloneWaitBlocksNetworkAfterRestart`, `TestRelativeOperatorWaitBlocksFetchAfterRestart`. Server restart availability is outside the client suite. |
| S12 Tampering | A process sharing the service UID reads keys or submits an install. L×H | Dedicate the UID to trusted processes. Locks serialize cooperating writers only. | T12 `TestMTCAccountAndIssueShareParentLock` covers serialization. It gives no isolation from a malicious same-UID process. |
| S13 Repudiation | An install receipt is presented as proof of a particular TLS handshake. M×M | Distinguish client acknowledgment from the form actually sent by the server. Resumption may omit a fresh certificate exchange. | T13 No client test observes a browser handshake. TLS evidence belongs to the endpoints. |
| S14 Information disclosure | Advertised Trust Anchor IDs reveal browser trust state. M×M | Keep CLI export diagnostic. The relying party controls disclosure and its own trust synchronization. | T14 No browser disclosure test in the client suite. |
| S15 Tampering | A stale or manipulated landmark listing changes admissible intervals. M×M | Authenticate the C2SP origin, check bounds and active interval, verify the subtree against the cosigned checkpoint. Listing metadata lack a cosignature. An older active listing can remain admissible. | T15 `TestTrustExportChecksDerivedIDsAndExpiry` checks derived expiry. It cannot detect a compromised listing origin. |
| S16 Spoofing, tampering and denial of service | Unsafe resource URLs, a substituted replacement or an uncertain creation causes an incorrect or duplicate order. M×M | Apply approved HTTPS origins, exact order and predecessor checks, bounded ARI and explicit recovery as described below. | T16 `TestApprovedMTCResourceOriginsPreserveExactURLs`, `TestRenewalReplacementFollowsDirectoryAnnouncement`, `TestNewOrderRequiresIntentAndNeverRecoversAutomatically`, `TestWorkflowRefusesSecondOrderAfterUnknownCreation`. These do not demonstrate adoption against a live CA. |
| S17 Tampering and denial of service | A local file substitution or FIFO redirects or blocks a private read. M×H | Traverse protected paths with directory descriptors, no symlink following and bounded regular-file reads. Check ownership and permissions. Same-UID substitution remains possible. | T17 `TestGenericAccountStateRejectsSymlinkAndReadableKey`, `TestStateDirectoryKindRejectsNamedPipeMarker`. |
| S18 Spoofing and denial of service | DNS case variation rejects a legitimate name or aliases an unauthorized name. M×M | Validate syntax and wildcard placement, fold ASCII letters only and reject duplicate or changed names. Preserve exact URLs, signed bytes and opaque tokens. | T18 `TestOrderMetadataBindsExactDomainAndPath`, `TestGenericCARequiresSubscriberHostnameAndKey` cover name binding only. |
| S19 Tampering | Historical validity authorizes a new key or an expired new issuance. M×H | Only recorded renewal or rekey can use a verified instant inside the predecessor lifetime. Retain current trust, applicable revocation, proof and key checks. Require the new credential to be valid now. | T19 `TestExpiredMTCPredecessor`, `TestLifecyclePendingBindsOldAndNewKeys`. |
| S20 Spoofing and tampering | A policy substitution or interrupted update changes authority or disconnects a receipt. M×H | Check independent pin, version and identity. Serialize local update, revalidate active evidence and allow exact authenticated replay after interruption. | T20 `TestLocalPolicyUpdate`, `TestBootstrapRollbackAndInterruptedUpdate`. |
| S21 Denial of service | Hostile ARI advice causes excessive polling or delayed renewal. M×H | Bound polling and separate it from renewal. Bind cached advice to the issuance and policy. Retain an earlier deadline on fallback and reverify before acting. | T21 `TestARIPollBoundsAndFallback`, `TestRenewalScheduleBinding`. |
| S22 Denial of service and repudiation | A full working set strands orders or hides renewal history. M×H | Reserve capacity before submission. Archive terminal records only and resolve predecessors by exact ID. A conflicting or unsafe archive blocks progress. | T22 `TestOrderCapacityAndArchivedPredecessor`, `TestLegacyOverflowAndArchiveConfinement`. |
| S23 Tampering | Another webroot writer replaces HTTP-01 proof bytes after inspection. M×H | Check exact content and inode before activation and cleanup. Refuse symlinks. Shared paths are permitted without enforcing mode bits. The operator must restrict writers to prevent a later race. | T23 `TestGenericHTTPChallengeAcceptsSharedPathAndPreservesProofMode`, `TestGenericHTTPChallengeRefusesSymlinkedProof`. The CA checks the public response. |
| S24 Tampering | Missing or stale CRL data is mistaken for a clean revocation result. M×H | C2SP requires a current authenticated CRL. Generic policy explicitly selects `crl` or `not-required`. The latter omits checking and forbids mixed CRL inputs. No automatic fallback. An advanced CRL can invalidate an existing server generation. | T24 `TestCurrentRevocationFreshRequiresExplicitPolicy`, `TestGenericTrustPolicyExplicitRevocationChoice`, `TestPublicCRLHighWaterAndInterruptedWrite`. Server refresh is independent. |

## S16 recovery boundaries

Omitting `--cert-profile` delegates selection to the CA, including in
issuance-only mode. The client checks an explicit selection against the
directory before sending the order and against the saved selection when
reading the order, including on recovery. It never retries without the
requested profile. Neither choice establishes MTC trust. T16 covers CLI
validation, payload encoding and rejection of unadvertised profiles in
`TestIssuanceOnlyIssueWithoutProfile`, `TestGenericOrderProfilePayload` and
`TestGenericOrderRejectsUnadvertisedProfile`.

An ARI resource, account order list, pagination link or order URL must pass
the configured origin policy before use. The client checks the ARI window
and treats an optional HTTPS explanation link as data. It derives `replaces`
from the verified predecessor when supported and checks the response binding.
A lost response or `alreadyReplaced` cannot establish which order the CA
accepted.

* **Generic `acme` and `acme ... --mtc`** expose bounded `order remote-list`
  for inspection. A CA may omit orders. An operator can adopt a specific URL
  for an uncertain creation with `resume --adopt --order-url URL` and the
  operation ID. A known URL must match. The client authenticates the order
  and validates its bindings before proceeding with the stored CSR. Choosing
  the wrong otherwise matching order remains an operator risk.
* **Local `mtc` installation** preserves the creation intent and any
  validated `Location`. `mtc order` is diagnostic. Only a matching durable
  pending order permits resumption. There is no automatic search, remote
  adoption or duplicate submission to resolve uncertainty. Reconciliation
  can outlast the current certificate.

Neither workflow treats a timeout as permission to repeat finalization.
See [order recovery](INTERFACE_CONTRACT.md#acme-resources-and-order-recovery)
for confirmation flags and [backup and restore](INSTALL.md#backup-and-restore)
for the state needed after an interruption.

## Residual risks

The operator controls additional HTTPS origins, distribution destinations,
policy delivery, webroot writers, service account isolation and independent
backups. Review adaptations to the local protocol and verification packages
when upstream implementations or drafts change. A separate source tree
does not automatically receive upstream fixes. Experimental MTC support,
especially amended LDP, depends on matching formats and authenticated
policy inputs. Neither issuance-only retrieval nor a passing local test
establishes interoperability or authorizes deployment.
