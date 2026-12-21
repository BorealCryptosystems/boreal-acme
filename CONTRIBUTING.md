# Contributing to Boreal ACME

For a non-sensitive defect or proposal, use the
[issue tracker](https://github.com/BorealCryptosystems/boreal-acme/issues).
Include the affected command and profile, release or commit, Linux and
Go versions, expected behavior, actual behavior and a small, sanitized
reproduction. Follow the [security policy](SECURITY.md) for suspected
vulnerabilities.

## Build and check a change

Use Linux x86-64 and Go 1.27.5. Run these commands from the repository root
with a local Go toolchain and access to the modules pinned by `go.mod`
and `go.sum`.

```sh
export GOWORK=off GOTOOLCHAIN=local CGO_ENABLED=0
go version
go mod verify
go test -mod=readonly -count=1 ./...
go vet -mod=readonly ./...
go build -mod=readonly -trimpath -o mtc-acme-cli ./cmd/mtc-acme-cli
./mtc-acme-cli --help
git diff --check
```

The build and local tests require no CA checkout, external Go workspace,
running CA or HTTPS installer. Keep the module independently buildable.
Format changed Go files with `gofmt`. Preserve the [license](LICENSE),
source notices and [file-level provenance](PROVENANCE.tsv) for adapted
code. Explain any dependency or checksum change.

## Submit a focused pull request

Describe the behavior and why it changes. Include relevant success and
refusal cases, especially for signed requests, trust checks and recovery
after an interruption. Report the commands you ran, their results and
anything left unverified. Distinguish local tests from interoperability
observed with a real CA. Use only systems you are authorized to test.

Update the [operator guide](INSTALL.md), [interface contract](INTERFACE_CONTRACT.md)
and [threat model](THREAT_MODEL.md) when applicable. Call out changes to
configuration defaults, state compatibility, cryptographic algorithms or
wire formats. Identify the exact RFC or draft revision when changing
protocol behavior. Keep secrets, private state, raw logs and generated
binaries out of the pull request.
