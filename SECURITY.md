# Security policy

Boreal ACME is a standalone ACME client for Linux x86-64. No supported
release lifetime or security response deadline is published.

Merkle Tree Certificate (MTC) support is experimental. Use the MTC
workflows only for research and interoperability testing. Do not deploy
MTCs in production.

## Report a vulnerability privately

Contact [Boreal Cryptosystems security](mailto:security@borealcryptosystems.com)
and identify **Boreal ACME** in the subject. Keep vulnerability details
out of public issues, pull requests and build logs. If the report concerns
a dependency, include its name and version when known.

Include the affected commit or release, platform, Go version if built from
source, command and profile, expected and observed behavior, and likely
impact. Prefer a minimal reproduction with synthetic identifiers and
disposable test credentials. Describe how to reproduce the issue without
sending credentials.

Never attach private keys, EAB secrets, challenge responses, live account
or order URLs, state directories, unredacted logs or production
configuration. If a key may have been exposed, use your incident process
and contact the issuing CA promptly. The [revocation guide](REVOCATION.md)
explains how to interpret uncertain requests.

## Security boundaries

Keep the client UID, key files, account state and backups private. Separate
test and verified workflows. Authenticate MTC trust policy bytes and their
version, digest and identity through an independent channel. Treat an
issuance-only result as unverified even if the CA completed the order.
Never install it as a trusted credential.

See the [threat model](THREAT_MODEL.md) and [operator guide](INSTALL.md)
for trust boundaries, recovery and deployment limits. Report ordinary,
non-sensitive defects in the
[issue tracker](https://github.com/BorealCryptosystems/boreal-acme/issues).
