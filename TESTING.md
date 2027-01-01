# Testing

How this harness tests itself. What a consumer can run against the published
images is in [COVERAGE.md](COVERAGE.md); the operations every image serves are
in [docs/CONTAINER_CONTRACT.md](docs/CONTAINER_CONTRACT.md).

## Prerequisites

| Tool | Used by | When it is missing |
|------|---------|--------------------|
| Docker | `make images`, `smoke`, `interop`, `pubsub`, `documents` | `scripts/lib.sh` stops with "missing required tool" (exit 2) |
| `jq`, `python3`, `openssl` | the self-test scripts (`openssl` for the test PKI of `certs/generate.sh` and the certificate cases of `scripts/features.sh`) | same |
| `jsonschema` (Python) | `make validate`, `make documents` | the validator runs in a `python:3.12-slim` container instead |
| `shellcheck` | `make lint` | runs in the `koalaman/shellcheck` container instead |

A missing tool fails the run; nothing is skipped silently. A case whose
`needs` (column 5 of [tests/cases.tsv](tests/cases.tsv)) an adapter does not
declare is reported as unsupported, not as a pass.

## Tiers

| Command | What it runs |
|---------|--------------|
| `make validate` | `scripts/check-versions.sh`, the RELEASE.md notes of the newest version, the Python unit tests (`scripts/test_*.py`), and every fixture against its schema and the cross-field rules |
| `make lint` | shellcheck over `scripts/*.sh` and `certs/generate.sh` |
| `make images` | builds every adapter image for the host architecture; the Dockerfiles of milo, async-opcua, asyncua, node-opcua, o6-python and the own image run their unit tests in the build (open62541, dotnet and dotnet-gds have none of their own); every image's `test` command runs in `make smoke` |
| `make smoke` | the container-contract smoke test of each adapter against itself (`scripts/smoke.sh`) |
| `make interop` | every client against every server (`scripts/interop.sh`; `INTEROP_ADAPTERS` leaves out `dotnet-gds`) |
| `make pubsub` | the PubSub self-tests of the open62541 set and the UA-.NETStandard set, with a Mosquitto broker |
| `make documents` | `smoke`, `interop` and `pubsub` keeping every document in `reports/`, then validates them against `schemas/` |
| `make ci` | `validate lint images documents` |

To work on one adapter: `make smoke ADAPTERS=milo`.

The cases are data: [tests/cases.tsv](tests/cases.tsv),
[tests/secure-cases.tsv](tests/secure-cases.tsv) and
[tests/codec-cases.tsv](tests/codec-cases.tsv), each with the expected exit
code and a `jq` expectation on the result document. A check that needs more
than one client lives in `scripts/features.sh`.

## Known upstream deviations

An adapter is published on the latest upstream release, also when that release
has a bug. The bug is listed in [tests/known-bugs.tsv](tests/known-bugs.tsv) for
the version it names and described in [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).
A case an entry covers counts as a known difference only when the document
matches that deviation's signature. A deviation that no longer reproduces fails
the run, and so does any version the entry does not name.

## Results

`scripts/write-results.py` turns the records of a run into interop-result-v1
(`results.json`). A run fails on a fail or infra-error, on a waiver that no
longer reproduces, or when nothing passed.

## The own image

`own/go-opcua` is not part of a harness release ([own/go-opcua/README.md](own/go-opcua/README.md)).
Its Go tests run with `go test ./...` in that directory. The image and its
self-tests against the reference images of the latest harness release:
`make -f own/go-opcua/Makefile image check`. The Own go-opcua workflow
(`own-go-opcua.yml`, dispatched by hand) builds the image with the latest
go-opcua release and runs the self-tests of the latest harness tag, not those
of `main`. When only a self-test was wrong in that tag and is corrected since,
its input `selftests-of-this-commit` takes them from the commit it runs on; the
reference images stay those of the tag.

## Coverage and fuzzing

The harness has no Go code of its own outside `own/go-opcua`, so there is no
coverage floor and no fuzz target here. What the self-tests exercise between
stacks is listed per service category in [COVERAGE.md](COVERAGE.md).

## CI

[CONTRIBUTING.md](CONTRIBUTING.md) says which workflow runs on which event.
Both architectures are built and self-tested natively, on an amd64 and an
arm64 runner.
