# Contributing

## Before you open a pull request

Issues are open to everyone: bug reports, questions and ideas are welcome without any of the
steps below.

Pull requests are reviewed only from people on the vouched list,
[`.github/VOUCHED.md`](.github/VOUCHED.md). Pull requests from anyone else are closed without
review, however good the change. This is not a judgement of the change. The exporter reads a home
network's traffic, and its images are pulled straight into people's clusters, so the maintainer
needs to know who is behind every change before reading it.

To get on the list:

1. Open a **Request to contribute** issue. Say who you are, link to somewhere you exist beyond
   GitHub, say what you use the exporter for, and name the issue you want to work on (or propose
   one).
2. Answer a question or two about your setup or how you would test the change.
3. If the maintainer agrees, your handle is added to the list in a commit on `main`, and you can
   open pull requests from then on. If not, the issue is closed; no reason is owed either way.

Being on the list means your pull requests will be reviewed. It does not mean they will be
merged, it gives no write access, and CI on your pull requests still waits for the maintainer's
approval. The maintainer can remove anyone from the list at any time, for example for
undisclosed agent use or a change that does something its description does not say.

### AI agents

Agent-written changes are welcome from people on the list, on two conditions:

- say in the pull request that an agent wrote or helped write it, and which one;
- you answer for everything it submits, as if you had written it: you have read the whole
  change, run `devbox run check`, and can answer review comments yourself.

Automated or bulk-generated pull requests from people not on the list are closed without review.

## Setup

Tools are pinned in `devbox.json` (Go, golangci-lint, govulncheck, GoReleaser, cosign, syft,
kubeconform). Install [devbox](https://www.jetify.com/devbox), then run commands through it:

```sh
devbox run check
```

`check` is the quality gate that CI runs. It runs gofmt, `go vet`, golangci-lint,
`go test -race ./...`, govulncheck, the fixture privacy scan, the README option table check,
`goreleaser check` and kubeconform on the Kubernetes manifests. A change is ready when it exits 0.

## Tests

Tests use an in-process fake gateway (`internal/fakegw`) and never contact a real one. Do not
point a test at real hardware.

## No real network data

This is a public repository. Fixtures, tests, documentation and examples must use invented
values only:

- IP addresses from `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` or `10.0.0.0/8`;
- MAC addresses starting `02:00:00`;
- host names such as `example-laptop`, domains under `example.com` or `example.net`;
- no real passwords, tokens or keys, not even as examples: use obvious placeholders.

`scripts/check-fixtures.sh` enforces the address rules and runs as part of `devbox run check`.
It reads any run of four dot-separated numbers as an IPv4 address, so a four-part version number
(major, minor, patch and build, separated by dots) fails the scan: write versions with three parts,
or use a different example.
It recognises MAC addresses with colons or hyphens, in dotted groups of four and as twelve bare
hex digits.
Never paste output from your own gateway into an issue, pull request or fixture.

## The option table

The option table in `README.md` is generated from `internal/config`. After changing an option,
run `scripts/gen-readme-table.sh`; `scripts/gen-readme-table.sh --check` (part of the gate) fails
when the README is stale.

## Commits and pull requests

Releases are managed by Release Please, which reads commit messages on `main`. Commit messages
must be [conventional commits](https://www.conventionalcommits.org/) (`feat: ...`, `fix: ...`,
`docs: ...`, `chore: ...`; `!` or a `BREAKING CHANGE:` footer for a breaking change).

Pull requests are squash-merged, so the pull request title becomes the commit message on `main`:
give it a conventional title. CI checks the title. `CHANGELOG.md` is written by Release Please;
do not edit it by hand.

## Releases

Release Please keeps a release pull request open on `main`; merging it creates the tag and the
release, and the same workflow then builds and signs the artifacts. The `publish` job runs the full
check again on the tag before it builds anything.

GitHub does not always start workflows for a pull request that another workflow opened with its
own token. If the release pull request shows no checks, that is why: the commits it contains were
already checked on `main`. For the same reason, do not make the `ci` jobs required status checks
on `main` unless you have seen them run on a release pull request; otherwise it could wait for
them forever (or need an administrator to merge it).

## Dependencies

The program uses the Go standard library and `prometheus/client_golang`. A new dependency needs
a reason in the pull request.
