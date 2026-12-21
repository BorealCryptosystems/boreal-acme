# Installing and operating Boreal ACME

> **Experimental software.** Use an isolated test environment. Read the
> [threat model](THREAT_MODEL.md) before creating an account or handling keys.

## Development build

Use Go 1.27.5 or later on Linux/amd64. The client uses Bigfoot CA's Go workspace,
including its local module replacements. Start in an empty directory with
read access to the client repository. The following commands use a dedicated
Bigfoot CA checkout because `go work edit` changes its `go.work` file.

```sh
git clone https://github.com/BorealCryptosystems/boreal-acme.git client
git clone https://github.com/BorealCryptosystems/bigfoot-ca.git bigfoot-ca
git -C bigfoot-ca checkout --detach e6e1a3e6870c484dfe8c4fa56391e8111d297be2
cd client
export GOWORK="$(cd ../bigfoot-ca && pwd)/go.work"
export CGO_ENABLED=0 GOTOOLCHAIN=local
export GOPRIVATE='github.com/BorealCryptosystems/bigfoot-ca/*'
go work edit -use=../client
go test -mod=readonly -count=1 ./...
go vet -mod=readonly ./...
go build -mod=readonly -trimpath -o mtc-acme-cli ./cmd/mtc-acme-cli
./mtc-acme-cli --help
```

## Choosing a client profile

`acme` uses the RFC 8555 protocol. Add `--mtc` (or `-mtc`) to select a
separate MTC client account/order/challenge store and an authenticated public
trust policy before an operation starts. The generic MTC client accepts a
caller-signed multi-SAN CSR, offers HTTP-01 webroot and manual DNS-01, and
returns a verified standalone MTC representation without installing it.
For a CA that advertises an ACME certificate profile, add
`--cert-profile=NAME` to `acme issue --mtc`. The client sends that exact name
as `profile` in the signed `newOrder` request and refuses an unadvertised or
mismatched response. The selected profile is recorded with the order for
subsequent `resume` calls. Omission preserves the CA's default profile;
there is no fallback after an explicitly requested profile is refused.
After a valid order, `mtc-acme-cli acme order relative --mtc --config CONFIG
--operation-id ID` reads an optional landmark-relative representation of that
same order. It returns the verified standalone alongside the relative when
available. `standalone-only` is a valid outcome when the CA offers no
alternative; `pending` reports `retryAfterSeconds` for a later explicit retry.
The command requires the authenticated landmark distribution configured for
the MTC client and does not install either representation.

For an emission test where independently authenticated MTC trust is not yet
available, a separate owner-only configuration may set `mtcIssuanceOnly` to
`true` and `mtcMaxBundleBytes` to a positive bound of at most 1048576, with
no `mtcTrust*` or distribution fields. Use a separate `stateDirectory` from
verified workflows. The `acme account register --mtc`, `acme issue --mtc
--cert-profile=NAME --csr CSR`, and `acme resume --mtc --operation-id ID`
commands can then exercise issuance. A valid order returns
`mtcUnverifiedPEM` and `verificationStatus: "unverified"` after checking the
standalone syntax and CSR identity. The output has **not** passed issuer,
cosigner, chain, revocation, or trust policy verification and must not be
installed or relied on as a credential. This mode does not support renewal,
rekey, relative representation, or a verified `mtcStandalonePEM` result.
Some test services omit the RFC 8555 `orders` account field. This mode alone
allows that omission for account recovery and reads; a provided URL is still
restricted to approved origins. `acme order remote-list` then fails because
there is no server list, while locally recorded orders remain resumable.
The default Bigfoot C2SP policy remains described in the
[external CA profile](INTERFACE_CONTRACT.md#supported-external-mtc-ca-profile).
For an explicitly configured third-party MTC policy, set
`mtcTrustProfile` to `generic-policy-v1` and bootstrap a canonical
`GenericTrustPolicyV1` with the same command below. The policy and its CA/log
identity, version and SHA-256 digest must be independently authenticated.
This profile supports ML-DSA-44 cosignatures. Its authenticated `Revocation`
choice is `crl` or `not-required`. With `crl`, a current issuer CRL is mandatory;
absence, invalidity or expiry refuses verification. With `not-required`, the
policy must contain no CRL or CRL bounds, and the client performs no revocation
check. This is a trust decision by the policy authority, not a recovery mode
for a failed CRL download. It must be approved before accepting credentials.
The pinned policy must require the CA cosigner with the configured CA ID and
public key; other approved cosigners and the quorum remain configurable.
Unrecognized cosignatures are ignored and do not satisfy the quorum when the
total signature count fits the policy's configured `MaxCosignatures` bound.
The default bound is two; a CA, mirror and GREASE proof requires a larger
explicit bound.
For landmark-relative representations, set the policy's `Distribution` to
`policy` and include the active landmark sequence and trusted subtree hashes.
The independent policy publisher must first establish the cosigner-consistency
assurance required by MTC -09 section 7.4. The CLI authenticates the exact
policy bytes and version out of band; it does not infer subtree trust from
ACME metadata. `Distribution: none` keeps the standalone-only behavior. Both
modes reject unsupported algorithms. The local `mtc` subscriber workflow
remains bound to the Bigfoot profile.
Before a policy or its required issuer CRL expires, install an independently authenticated
successor with `acme update-trust --mtc`. This local command requires the exact
new policy file, version and pinned SHA-256 digest. It rejects a changed CA/log
identity, a lower version and a different policy at the same version. The
generic profile does not fetch a third-party checkpoint stream or claim to
verify its continuity. The trusted policy publisher owns that upstream check.
Without the flag, `acme` uses the conventional ACME profile. The `mtc`
command prefix is the separate single-domain subscriber workflow with local
HTTP-01 socket publication and installation.
Run `mtc-acme-cli --help` for the current command list. A bare operation
without `acme` or `mtc` is rejected. The flag must be a separate argument;
repeating it or using it with an unsupported MTC command is rejected.

For example, `mtc-acme-cli acme issue --mtc --config=/etc/mtc-acme-cli/mtc-client.json
--csr=/path/to/request.pem` and `mtc-acme-cli acme revoke --mtc
--config=/etc/mtc-acme-cli/mtc-client.json
--certificate=/path/to/certificate.pem --signer=account` use the `mtc-client`
state. The same commands without `--mtc` use the conventional ACME state and
configuration. Use a separate directory with a permanent `mtc-client` marker
and bootstrap its out-of-band trust policy before issuance.

Use [generic-mtc-client.example.json](packaging/generic-mtc-client.example.json)
for the Bigfoot profile or [generic-mtc-policy-client.example.json](packaging/generic-mtc-policy-client.example.json)
for a separately approved MTC authority. The selected profile's `mtc*`
trust fields are required with `--mtc` and refused for the conventional
profile. The TLS CA root is separate
from the MTC trust policy. Bootstrap the public policy from an independently
authenticated file, exact version and SHA-256 digest:

```text
mtc-acme-cli acme bootstrap-trust --mtc \
  --config=/etc/mtc-acme-cli/mtc-client.json \
  --policy-file=/etc/mtc-acme-cli/public-policy.json \
  --policy-version=1 --policy-digest=PINNED_LOWERCASE_SHA256
```

For a subsequent policy or CRL update, obtain the new file, version and digest
through the same independent authenticated process, then run:

```text
mtc-acme-cli acme update-trust --mtc \
  --config=/etc/mtc-acme-cli/mtc-client.json \
  --policy-file=/etc/mtc-acme-cli/public-policy-next.json \
  --policy-version=2 --policy-digest=PINNED_LOWERCASE_SHA256
```

The trust state files must already exist. A same-version replay succeeds only
for identical policy bytes. An interrupted update may leave the high-water
anchor ahead of the policy data; repeat the exact authenticated update to
recover. This command makes no ACME request or background fetch.

The local `mtc issue` and `mtc resume` read each authorization and activate
HTTP-01 through the local web server control socket. Before an activation
request, they persist an intent bound to the exact order, account,
authorization, challenge and token. A lost response or interrupted poll leaves
that intent and the published proof in place. If a subsequent authorization
read is still pending, the CLI refuses another automatic activation; an
operator must investigate. A valid authorization clears the intent. DNS-01
and multiple DNS names are not yet supported by this local installation flow.
If the order has already advanced to `ready` or `valid`, the CLI reads the
recorded authorization before finalization or installation and clears the
intent only after it confirms `valid`.

## Separate RFC 8555 account commands

`acme account register|recover|show|update|deactivate|key-change` manages a conventional
ACME account independently of the MTC configuration, trust state, subject key
and web server socket. The separate [`acme revoke` command](REVOCATION.md)
revokes an explicitly supplied certificate. The generic `issue`, `order`,
`resume`, `authorization` and `challenge` code paths cover conventional ACME
orders and HTTP-01 or DNS-01 validation. `acme renew|rekey --config CONFIG
--csr CSR --previous-operation-id ID` uses a previously verified local order,
the same DNS identifiers, and respectively the same or a different subject
key. When ARI is advertised, the new order sends and verifies canonical
`replaces`. `acme renewal-info --config CONFIG --previous-operation-id ID`
reads the suggested window; a manual renewal does not depend on that read.
On resume, the signed CSR must still contain exactly the predecessor's DNS
identifiers. A changed set is refused before order finalization. For a
recorded MTC renewal or rekey, the previous certificate may have expired
since verification. Its recorded verification time must fall within its
validity period. The client checks the original digest, CSR, proofs, current
trust and revocation. The replacement must be valid now.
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
These paths have been built but have not been qualified against an external
CA.
For `acme issue|renew|rekey`, the first `finalize` POST reserves attempt 1
in the protected order state before transmission. `acme resume
--confirm-finalize-retry` reserves at most two more attempts, only after a
fresh read of the same order still shows `ready`. A marker created by an
older version without a trustworthy count has no retry budget. The CLI
refuses a new `finalize` attempt when that `ready` order has expired. It
continues to read `processing` or `valid` orders without another POST and
never creates a replacement order just because the budget is exhausted.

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
pair to identify the active generation; they must not guess the latest
filename. `retainGenerations` defaults to 2 (active and previous) and may
be set from 2 to 32. Generations tied to unfinished orders are protected
from automatic cleanup. A prepared generation interrupted before its
manifest may require explicit operator cleanup.
An existing active generation can be replaced automatically only by a
verified `renew` or `rekey` whose recorded predecessor is that active
operation. A new managed `issue` is refused before `newOrder` when the
installation directory already has an active generation. Reading an older
valid order never moves `current.json` back to
an older certificate; it still returns the verified PEM chain.
An independent managed issuance can use another explicit installation
directory. The CSR-only external-key export path does not inspect or change
an existing `current.json`.

For a CSR backed by an external or non-exportable key, omit `--subject-key`
and `--generate-p256`. The CLI verifies and returns the certificate chain
in `certificateChainPEM` without attempting to copy, export or manage that
private key. This mode does not update `current.json`. A transactional
external installer is not included in this release.

For `account`, each option may appear once, as `--name value` or
`--name=value`. Repeated options are rejected before the account state is
opened.

`authorization preauthorize|deactivate` records an intent before sending a
signed request. A well-formed ACME 4xx refusal releases that intent and reports
failure, except `userActionRequired`; a transport error, 408/429, 5xx or
malformed response keeps the intent for inspection. No authorization mutation
is repeated automatically after an uncertain outcome.

`authorization deactivate` also reads the exact authorization after the
mutation response. If that read fails or does not confirm `deactivated`, the
intent remains; `authorization show` can reconcile it without a second POST.

For account deactivation, a verified HTTP 200 response with `deactivated`
status for the selected account is final. The CLI does not send a signed
read after deactivation: an inactive account must no longer authenticate.
A lost or unusable response keeps the protected local state uncertain;
HTTP 401 alone does not establish that deactivation succeeded.

`acme order list --config CONFIG` lists up to 1,024 unarchived local operations.
At capacity, the client archives terminal orders under the owner-only
`completed-orders/` directory, preferring failed orders and then valid ones
in operation ID order. Listing can also move excess terminal records from an
older installation. Pending and uncertain orders remain in place. If there
is no slot, creation fails before `newOrder`. Resolve outstanding operations
before retrying. Keep operation IDs and back up the archive with the account.
Exact-ID lookups, including ARI predecessor references, still work. No records
are automatically deleted, so monitor disk use. These rules apply to both
generic profiles. The Linux filesystem must support atomic no-replace rename.
`acme order remote-list --config CONFIG` follows the RFC 8555 account
orders pages by signed POST-as-GET and prints `reportedOrderURLs`.
The same command accepts `--mtc` for the separate MTC account profile.
The CA may omit orders from this list; absence does not prove that a
`newOrder` request failed. After an uncertain creation, an operator can
inspect a reported order and use `acme resume --adopt --order-url URL` for
the exact local operation ID. Selection does not claim that the CLI has
identified the lost request automatically.

For a pending order, `acme order show --operation-id ID --config CONFIG`
returns its authorization and challenge URLs. Select one challenge by its
exact returned URL. `acme challenge prepare --config CONFIG
--operation-id ID --authorization-url URL --challenge-url URL --type http-01
--webroot PATH` writes the key authorization beneath an existing
`PATH/.well-known/acme-challenge` directory. The webroot and both nested
directories must be owned by the CLI user and must not be symlinks. Their
permission bits are not checked. A principal with write access to any of these
directories can replace the proof after local inspection; use a protected
webroot when that principal is not trusted. The proof file is public; the
durable challenge state stays in the owner-only ACME state directory.
The CLI writes a new proof privately, then sets its file mode to 0644
before reporting publication, independently of the process umask. An existing
exact proof keeps its original mode; the CLI does not verify that the HTTP
server can read it. If the HTTP server runs as another user, it must also have
search access to every webroot
directory; the CLI cannot grant that access automatically.
For a challenge bound to a local order, `publish` and `activate` reread that
exact order and require it to remain pending, unexpired and linked to the
authorization. Inspection and cleanup remain possible after the order changes
state; neither sends another validation request.
For DNS-01, omit `--webroot`, use `--type dns-01`, and publish the exact
`dnsName`/`dnsTXTValue` returned by `prepare`; preserve any other TXT records
at the same name. `acme challenge activate --config CONFIG --challenge-id ID
--confirm-dns-published` sends the signed challenge request only after the
operator confirms publication. HTTP-01 activation uses the same command
without that confirmation flag. `show` reads the exact authorization and
records a terminal result; `cleanup` removes only the HTTP file recorded by
this operation after a terminal authorization status, or requires
`--confirm-dns-removed` for DNS-01 after that status. A terminal result already
recorded as `cleanup-needed` can be cleaned while the CA is offline. `list`
locates durable challenge IDs after an interrupted command;
`publish --challenge-id ID`
resumes a prepared proof. If an interrupted HTTP publication left an exact
owner-controlled file but no recorded inode, `publish --adopt-existing`
requires an explicit choice before the CLI adopts it; a mismatched file is
refused. All these commands require `--config CONFIG`.
An uncertain activation is never repeated automatically. An explicit
`--confirm-retry` permits at most two further attempts against the same
challenge; DNS-01 also requires `--confirm-dns-published` on each attempt.
Cleanup of a published proof or uncertain activation requires the CA to report
a terminal authorization status. If the CA or account is unavailable before
that result is recorded, the proof remains published for operator
investigation. If the account has been deactivated before a terminal result
was recorded, the CLI cannot authenticate that read and does not remove the
proof automatically; the operator must investigate and retire the exact proof
outside this command.

The [`mtc revoke` command](REVOCATION.md) uses the same RFC 8555 revocation
flow with the MTC configuration and separate MTC account state.

Prepare a dedicated owner-only `0700` state directory and a separate `0600`
configuration based on
[generic-acme-account.example.json](packaging/generic-acme-account.example.json).
The example values are placeholders. Do not use the MTC state directory.
The generic account store, the MTC state root and its `account` subdirectory
have distinct permanent `.state-kind` markers. An incomplete marker after a
crash fails closed and needs operator inspection; neither profile changes the
directory type automatically.
`directoryURL` must be HTTPS. Additional resource origins are empty by
default and must be listed explicitly in
`allowedOrigins`. `rootCAFile` controls only the ACME HTTPS connection;
omitting it uses system TLS roots. For conventional certificates,
`certificateRootCAFile` independently selects an owner-only PEM file of
trusted issuing roots. If absent, certificate-chain verification uses system
roots. An explicit file is exclusive: an unreadable or invalid file fails
closed, and its certificates are not supplemented by system roots. A private
CA may require both fields, possibly pointing to different root files.
The `--mtc` profile rejects `certificateRootCAFile` and uses its authenticated
out-of-band MTC trust policy for certificate verification.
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
`contacts` is the desired array of RFC contact URIs; set it explicitly to
`[]` to clear contacts with `update`.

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
`creation-uncertain`; run `recover` to look up that **same key** with
`onlyReturnExisting`. An absent account or failed lookup does not trigger
another creation. An uncertain update remains blocked until `recover` confirms
the requested contacts. A confirmed `deactivated` or `revoked` account is
stored as inactive and cannot be mutated. An uncertain deactivation requires
operator investigation if `onlyReturnExisting` still reports a valid account;
the CLI does not repeat either mutation automatically. `show` for a locally
inactive account is marked `localOnly`, since the key might no longer
authenticate to the CA. `userActionRequired` displays only the validated HTTPS
terms and action URLs for a human to visit; it never sends a false terms
agreement.
`key-change` creates and syncs a second ES256 account key before sending the
RFC 8555 nested JWS. The previous key remains in the owner-only state until
the command or `recover` confirms that the new key authenticates to the same
account and the previous key is rejected. If the response or either lookup is
uncertain, the phase remains `rotation-uncertain`; run `acme account recover`
to probe both keys without repeating the key-change request. If only the
previous key is accepted, the phase becomes `rotation-retryable`: a new
explicit `key-change` command retries the **same** persisted candidate key.
An endpoint rejected before any POST leaves the previous key active. A typed
server refusal on the first attempt, followed by confirmation that only the
previous key works, also restores `active`. A response that might have reached
the server retains the candidate; a later failure before a retry POST cannot
discard that earlier uncertainty.
If both or neither key is accepted, the state stays blocked for operator
investigation. Back up both protected key slots and the record together;
restoring only one file can make
recovery impossible. The local `mtc account` workflow has no key-change
command; `acme account key-change --mtc` uses the separate MTC client store.
Outputs contain account metadata and local phase, never private keys or EAB
material. Preserve the owner-only state directory and key in protected backups.
Account network requests inherit SIGINT/SIGTERM cancellation and a context
deadline from the configured timeout. An interruption after a mutation was
prepared leaves the local phase uncertain; inspect that state before retrying.
The account path still requires independent review and a real CA trial before
deployment.

This Linux/amd64 CLI obtains a Merkle Tree Certificate for a subscriber's
DNS name from Bigfoot CA, verifies public CA/mirror evidence, and installs
it in the separate MTC web server through an authenticated local Unix socket.
The subscriber hosts their own RFC 8555 HTTP-01 challenge.
`mtc-demo.borealcryptosystems.com` is the intended public CA and project
site, not the subscriber's challenge host. No public CA/mirror or browser
interoperability PASS is claimed yet.

The ACME account has an ES256 key. The TLS subject key and CSR use ML-DSA-87,
which Bigfoot `mtctls` accepts. Bigfoot's separate SLH-DSA X.509 ACME path
is unrelated to this MTC server identity. Keys are unencrypted in owner-only
state; protect the dedicated UID, files and backups. The MTC account is
registered explicitly through the same RFC 8555 client used by the generic
account commands. No account is created by `mtc issue`, `renew` or `rekey`.
Review the CA's advertised terms and set `termsOfServiceURL` to that exact
HTTPS URL before registration; supply EAB only through protected configuration.
`contacts` are the account contact URIs sent on registration. An empty
`contacts` list on `mtc account update` clears the account contacts. The
`contacts` field must be present for update; omitting it is refused rather
than interpreted as a request to erase contacts. The
`acmeTimeout` applies to the whole account command as well as each ACME
request; if it expires after a signed mutation, inspect the durable account
phase and use `mtc account recover` rather than registering again.

```text
mtc-acme-cli mtc account register --config=/etc/mtc-acme-cli/config.json
mtc-acme-cli mtc account recover --config=/etc/mtc-acme-cli/config.json
mtc-acme-cli mtc account show --config=/etc/mtc-acme-cli/config.json
mtc-acme-cli mtc account update --config=/etc/mtc-acme-cli/config.json
mtc-acme-cli mtc account deactivate --config=/etc/mtc-acme-cli/config.json
```

The `account` subdirectory of the owner-only MTC state directory stores the
account key and durable RFC account phase. Its marker differs from the
independent `acme` profile. A legacy unreleased `account-key` in the MTC root
is refused; create a fresh MTC state directory instead of silently importing
it. MTC has no client mTLS configuration. Issuance requires the exact active
account URL, directory and key digest from this protected store, then confirms
the same account with `onlyReturnExisting` before an order mutation. A missing,
uncertain or inactive account blocks issuance.
`mtc account show` reports a locally deactivated or revoked account as
`localOnly`, without claiming a fresh CA response. This state cannot be
re-registered in place; a new account requires a new owner-only MTC state
directory and explicit registration. A legacy root `account-key` causes an
explicit error directing the operator to a fresh directory.

## Configuration and trust bootstrap

Copy [config.example.json](packaging/config.example.json) to an owner-only
`0600` file such as `/etc/mtc-acme-cli/config.json`. Replace placeholders,
choose the provisioner and subscriber DNS name, and review every explicit
resource bound and duration. Example bounds are not measured capacity or an
SLA. The CA TLS root PEM must be owner-only for the CLI UID. Its state
directory and the two trust state parents must be owner-only `0700` and
preserve high-water marks in independent backup domains.

The CLI and web server bootstrap separate trust state files from the same
independently authenticated generic CA policy. The policy has `DNSName:""`;
each program separately verifies the subscriber leaf hostname. Obtain the
policy JSON, monotonic version and SHA-256 digest through an authenticated
channel separate from the policy's download URL. Store it owner-only, then:

```text
mtc-acme-cli mtc bootstrap-trust --config=/etc/mtc-acme-cli/config.json \
  --policy-file=/etc/mtc-acme-cli/public-policy.json \
  --policy-version=VERSION --policy-digest=LOWERCASE-SHA256
```

Bootstrap rejects mismatched digest, identity, version, format and expiry;
it does not download initial trust. The landmark number and expiry come from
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

## Issue and automatic relative upgrade

Start the web server HTTP-01 listener and local socket. Enable the
[watcher systemd unit](packaging/systemd/mtc-acme-cli-watch.service) as part
of installation, before issuance, so a delayed landmark needs no later
manual action. Both programs must use the same Unix UID; socket and parent
directory must be owner-only.

```text
systemctl enable --now mtc-web-server.service mtc-acme-cli-watch.service
mtc-acme-cli mtc issue --config=/etc/mtc-acme-cli/config.json
```

`issue` persists the exact signed CSR DER, a protected creation intent before
`newOrder`, the known ACME order before challenge authorization, and the
installation intent before sending the key and standalone representation.
The server independently verifies and activates the standalone generation.
A repeated `issue` resumes a pending order and reuses the same operation ID
after an uncertain IPC response. Once complete, a fresh `issue` starts a new
ACME issuance. Use `mtc renew --config=...` to reuse the current subject key or
`mtc rekey --config=...` to create a new subject key. The optional
`mtcLifecycle: "bigfoot-v1"` configuration selects Bigfoot's experimental
old-key proof for renew/rekey only when the ACME directory advertises that
operation. Without this setting, renew/rekey use ordinary RFC 8555
finalization. The extension is not a general MTC protocol requirement.
When the ACME directory advertises renewal information, they also send the
previous verified certificate's ARI identifier as `replaces` and check it on
every order response. Use `mtc renewal-info --config=...` to inspect the CA's
suggested renewal window, bounded `retryAfter` interval and optional validated
HTTPS `explanationURL` without creating an order. Explicit renew and rekey
remain operator actions; they send and verify `replaces` but do not query ARI.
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

If a `newOrder` request has an uncertain outcome, including an
`alreadyReplaced` response or a lost response before the pending receipt is
durable, the creation intent remains on disk. Subsequent `issue`, `renew` or
`rekey` refuses to send another `newOrder`. A crash after saving the pending
order but before clearing the intent is reconciled only when both records
match. When a validated `Location` is available, the CLI stores its exact URL
even if the order body cannot be accepted. `mtc order --config=...` displays
the local phase, known order and account URLs, and the previous certificate's
expiry. This is local evidence, not a claim about the current CA status. The
ordinary error message omits the order URL because its query can carry an
opaque token; restrict access to the explicit `mtc order` output.
The CLI does not yet offer a safe command to select and attach an
existing order after a lost response; an operator must investigate the
account and protected state before recovery. Do not remove the intent merely
to retry. A renewal can remain blocked until the previous certificate expires.
Keep the account dedicated to the subscriber.
Before `finalize`, the CLI persists an intent bound to the order URL, account,
finalize URL and exact CSR DER. If finalization has an uncertain result, normal
`issue`, `renew` and `rekey` do not repeat the POST. A later read that shows the
order valid clears the marker; if it still shows ready, an operator can authorize
one retry of that same request using
`mtc-acme-cli mtc resume --confirm-finalize --config=...`. Confirm only after
inspecting the local `mtc order` result and checking the order and CA state.
The confirmation is accepted only for the recorded account, order URL,
finalize URL and CSR; it does not override a mismatched marker. Without server
idempotence, repeating finalize
can have a remote effect; unattended renewal may miss the previous certificate's
expiry while the result is uncertain.
The first finalize POST reserves attempt 1 before sending its JWS. At most
three attempts are reserved for the same account, order and CSR across CLI
restarts; attempts 2 and 3 require the explicit confirmation and a fresh
`ready` order read. Once the budget is exhausted, the CLI only reads the
order and can still recover a certificate already issued. An older marker
without a trustworthy attempt count has no retry budget. A crash after
reservation can consume an attempt that was never transmitted.
If the standalone certificate URL returns HTTP 202, the CLI stores the
earliest allowed retry time with that order and certificate URL, then exits
with a pending diagnostic. A resumed command does not fetch the certificate
before the stored time, including after restart. Without `Retry-After`, it
uses the configured polling interval; an invalid or unsaveable wait refuses
the fetch. A terminal invalid ACME order remains blocked in local state until
a reviewed recovery procedure is available.
`maxRetryAfter` is a required operator policy for automatic retries. The
example's `24h` is illustrative, not a measured service limit. A longer server
delay is never shortened: the exact earliest retry time remains in protected
state, automatic attempts stop, and `mtc order --config=...` reports the date
and `requiresOperatorAction`. Resume manually at or after that date; an earlier
attempt does not fetch the representation. This applies to standalone and
relative representations.
They refuse missing old key, invalid previous certificate or an unadvertised
CA capability. Their real CA/mirror behavior and interoperability with other
MTC implementations remain unqualified.

Resource URLs are taken from ACME responses rather than reconstructed from
Bigfoot path names. The CLI checks HTTPS and configured approved origins before
using a resource URL, preserves valid query and percent encoding, and resolves
relative order, authorization and challenge references against the response
URL. Literal and percent-encoded backslashes are refused because intermediaries
may treat them as path separators. The MTC workflow still implements one DNS
identifier and HTTP-01 through its configured local web server socket.
`allowedOrigins` applies to account, order, authorization, challenge and
certificate URLs in
the MTC profile. Unlisted origins are refused, including optional alternates.
Certificate properties are optional: when absent, the
CLI still requires its pinned trust policy, authenticated distribution proof,
exact certificate chain, subscriber name and key. Those limits prevent
an interop claim for an independent MTC CA.

The watcher performs `sync-relative` in short lock sessions. It follows the
same-order `acme-optional-alternate` links, honors pending HTTP 202 and
`Retry-After` (seconds or HTTP date), verifies the relative proof and active landmark, then attaches
it atomically to the running server. A new full TLS handshake selects that
form when the client announces the matching Trust Anchor ID. No reissuance
or server restart is required. A missing alternate URL leaves standalone
usable but prevents the relative demonstration. If the CA advertises several
alternatives, the CLI checks each under the pinned policy and accepts a
relative representation only when exactly one verifies. Several verified
alternatives are ambiguous and leave standalone active. Up to 16 advertised
alternatives are checked sequentially, so each synchronization attempt can
repeat CA and mirror distribution reads within the configured operation timeout.
On 202 without `Retry-After`, the configured retry interval applies. A long
server delay is kept in owner-only state across restarts; the CLI never
contacts the alternate before its stored earliest retry time. `sync-relative`
reports `status: pending` while standalone remains active and `status:
attached` only after a relative representation is installed. The watcher
does not emit a relative success event for a pending response. If the retry
time cannot be saved, the watcher stops and requires operator action.
The watcher also stops when a server delay exceeds `maxRetryAfter`; it does
not convert that condition into a successful relative attachment.
Temporary HTTP 408, 429 and 5xx representation reads use the same durable
wait. A permanent 4xx read requires operator action when no alternative remains
viable. Transport loss,
redirection or an interrupted response is an uncertain read and stops the
watcher without choosing a relative certificate. For an order read, the
pending order remains stored and no automatic retry follows a temporary or
uncertain response; resume explicitly after inspecting status and delay.
It stops and requires operator action when the local account is absent or
uncertain, or when the CA explicitly reports that the account no longer
exists or requires human action. A transient ACME account lookup failure is
reported and retried under the configured interval; it is never treated as
proof that the account was deactivated.
After an account-related stop, run `mtc account recover` to inspect the
protected account state and any validated human-action links; the watcher
does not log a remote problem detail or those links.
The watcher exits successfully after an operator-required stop, so the
supplied systemd unit with `Restart=on-failure` stays inactive. Resolve the
account or configuration issue, then restart the unit explicitly.
The MTC state format is version 2; older, unreleased state is refused rather
than silently imported.
The owner-only creation, pending order and installed receipt records retain
the approved origin list used when they were created. A record without that
list remains limited to the directory origin. A changed origin policy during
a pending order requires operator inspection; the CLI never uses an origin
from stored state unless the current configuration also approves it.

For a single diagnostic attempt:

```text
mtc-acme-cli mtc sync-relative --config=/etc/mtc-acme-cli/config.json
mtc-acme-cli mtc order --config=/etc/mtc-acme-cli/config.json
mtc-acme-cli mtc status --control-socket=/run/mtc-web-server/control.sock --timeout=5s
mtc-acme-cli mtc export-trust --config=/etc/mtc-acme-cli/config.json
```

Output includes operational order URLs and generation metadata, never
private keys. Protect journald retention accordingly. Trust, distribution
or installation failures preserve the previous accepted generation and do
not fall back to private mTLS distribution.

`export-trust` emits only diagnostic CA/landmark/group IDs, version, digest
and landmark expiry after a fresh CA/mirror check. The landmark number and
expiry are from the CA listing over pinned HTTPS, not checkpoint cosignatures.
This JSON is **not** a browser trust update: it lacks the authenticated
subtree proof. Boreal Chromium PQ must obtain and validate that proof through
its own C2SP synchronization interface before announcing the corresponding
Trust Anchor ID. Automatic browser synchronization is a separate component
dependency and has not been exercised here.

## Optional LDP retrieval for MTC

An independently authenticated generic MTC trust policy can set
`Distribution` to `ldp-amendment-v1` and provide `LDP` retrieval settings.
The settings pin the experimental extension OID, exact HTTPS base URIs,
destination CIDRs, optional DER TLS roots, resource limits and checkpoint
freshness. The client checks the certificate and locally reconstructs its
MTC source subtree before fetching, then verifies the CA-specific cosigner
quorum and every consistency proof. Network failure refuses the relative
representation; it does not invalidate an independently verified standalone
certificate. The client never follows redirects or an environment proxy.

The wire marker `LDPA0001` denotes a proposed amendment to LDP -00 with an
individual timestamp per cosignature and the C2SP MTC-TLOG landmark-list
profile. The LDP extension OID is experimental and must be configured on
both issuer and client. This is not a claim of compatibility with unmodified
LDP -00 servers. Standard ACME operation outside `-mtc` does not use LDP.

## Verification limits

Test cases cover local parsing, state, socket and command boundaries. Real CA/mirror issuance and TLS
interoperability are not yet qualified. Renewal/rekey commands have local
boundary tests but no real CA trial. Exact TLS `Certificate` message size
and the browser trust-sync integration remain open work.
