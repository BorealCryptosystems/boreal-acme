# boreal-acme

> **Experimental software for research and interoperability testing only.**
> Do not use this client in production. The MTC protocols are still evolving.

Boreal ACME is a command-line client for requesting, renewing and revoking
certificates on Linux/amd64. The executable is named `mtc-acme-cli`. It supports
conventional ACME and experimental Merkle Tree Certificates (MTCs).

## Choosing a workflow

| Command | Use it when you want to |
| --- | --- |
| `acme` | Manage a conventional ACME account and certificate orders. |
| `acme … --mtc` | Submit a signed certificate request and retrieve verified MTC representations for your own application. |
| `mtc` | Issue and install an MTC for one DNS name on a local `mtc-web-server` instance. |

Each workflow keeps separate state. The generic MTC client supports HTTP-01
through a webroot and manual DNS-01. It can request certificates for multiple
DNS names. The local installer uses HTTP-01 and a Unix socket.
An explicitly configured issuance-only MTC test mode returns standalone bytes
labelled unverified when independent MTC trust is unavailable; see
[installation and configuration](INSTALL.md#choosing-a-client-profile).

## One issuance, two certificate representations

The client verifies the standalone representation against a trust policy
that the operator authenticates separately. If the CA offers a
landmark-relative representation, the client can retrieve it later and
verify that it belongs to the same issuance. This lets a server offer a
more compact certificate to a TLS client that already trusts the relevant
landmark subtree.

In the local workflow, the CLI sends the HTTP-01 challenge response to the
server. After issuance it sends the certificate material and the site's TLS
private key over the local socket. The ACME account key stays with the CLI.
The server independently verifies the installation. It can add the
landmark-relative representation without restarting.

## Renewal and recovery

The local `mtc renew-due` command stores the next ARI check separately from
the renewal time. It follows the CA's `Retry-After` interval and keeps a
local fallback when renewal advice is unavailable. A recorded renewal can
resume after the previous certificate expires, subject to current trust and
revocation checks. The replacement must be valid at installation.

Use `mtc update-trust` to revalidate the local issuance against an explicitly
pinned successor policy. The HTTPS server manages its trust independently.

The [operator guide](INSTALL.md) covers building the CLI against a pinned
[Bigfoot CA](https://github.com/BorealCryptosystems/bigfoot-ca) revision,
configuring each workflow, and resuming interrupted orders. End-to-end
interoperability with a live CA, an independent mirror and a browser still
requires separate verification.

## Documentation

- [Installation and operation](INSTALL.md)
- [Revoking a certificate](REVOCATION.md)
- [Interface contract and protocol references](INTERFACE_CONTRACT.md)
- [Threat model and operating assumptions](THREAT_MODEL.md)

## License

See the [Apache License, Version 2.0](LICENSE) and the
[source attribution record](PROVENANCE.tsv).
