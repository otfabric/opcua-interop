# opcua-interop Releases

## How a release is made

1. `make ci` on the commit to release (validates fixtures, builds the adapter images,
   runs the adapter unit tests, the single-adapter, cross-stack and PubSub
   smoke tests and the graceful-shutdown checks). The `CI` workflow runs
   the same gate on every push and pull request.
2. Set the version everywhere it is reported — `make check-release
   VERSION=vX.Y.Z` lists what does not match:
   - `adapters/open62541/src/main.c` (`adapter.version`)
   - `adapters/milo/src/main/java/io/otfabric/opcuainterop/CapabilitiesCommand.java`
     (`adapter.version`)
   - `adapters/milo/src/main/java/io/otfabric/opcuainterop/ServerCommand.java`
     (`BuildInfo` software version)
   - `adapters/async-opcua/src/common.rs` (`ADAPTER_VERSION`) and
     `adapters/async-opcua/Cargo.toml` (crate `version`)
   - `adapters/dotnet/src/Capabilities.cs` (`AdapterVersion`, also the server's
     `BuildInfo` software version)
3. Set `interop_version` in versions.yaml and write the section `## vX.Y.Z` below, with its **Date**; `make release-notes
   VERSION=vX.Y.Z` prints what the GitHub release will say. Commit and push
   to `main`.
4. Run the `Release` workflow on `main` (Actions → Release → Run workflow)
   with the bump: `patch` (default), `minor` or `major`, or tag that commit
   `vX.Y.Z` and push the tag. From the command line:

   ```bash
   gh workflow run release.yml --repo otfabric/opcua-interop --ref main -f bump=minor
   ```

   The workflow
   - on a manual run derives the next version from the latest `vX.Y.Z` tag and
     the bump, and stops if that tag exists; on any run it stops if
     versions.yaml or the adapters report another version, or if this file has
     no dated section for it (`scripts/check-release.sh`); it validates the
     fixtures,
   - builds the adapter images natively on an amd64 and an arm64 runner, runs the
     adapter unit tests, the smoke tests (single-adapter, cross-stack, PubSub)
     and the shutdown checks on exactly those images, and pushes them as
     `<image>:vX.Y.Z-amd64` / `-arm64`,
   - joins them into the multi-arch `<image>:vX.Y.Z`, `:vX.Y` and `:vX`,
   - on a manual run creates the git tag `vX.Y.Z` on the released commit, and
     creates the GitHub release with this file's section as notes, the image digests,
     `manifest.json` (upstream pins and digests) and `checksums.txt`.

   On a manual run the tag is created last: a failed run leaves no tag, fix
   and run again.
5. Consumers pin the digests from the release (`manifest.json`). For go-opcua:
   update `defaultOpen62541Image` / `defaultMiloImage` (and, from v0.9.0,
   `defaultAsyncOpcuaImage` in `interop/asyncopcua_harness_test.go` and
   `defaultDotnetImage` in `interop/dotnet_harness_test.go`) in
   `interop/harness_test.go`, `.github/workflows/interop.yml`, `INTEROP.md` and
   `interop/BUCKET_B.md`, then run its interop suite against the published
   images:

   ```bash
   OPCUA_INTEROP_REQUIRE_CAPABILITIES=1 go test -count=1 -tags=interop -timeout 60m ./interop/...
   ```

The notes are the body of the GitHub release, followed by the image digests:
everything after the heading `## vX.Y.Z` up to the next line that is exactly
`---` (`scripts/release-notes.sh vX.Y.Z` prints it; without a version it
prints the newest section). This is the format of every otfabric repository
and the rule of the shared release workflow, so: one section per version,
newest first, each ending with a `---` line, and no `---` line inside a
section. `make validate` (and CI) fails when the newest section is missing,
empty or not closed, and the Release workflow checks the section of the new
version before anything is built.

Tags are immutable. A fix is a new version; a published tag is never moved
(`:vX.Y` and `:vX` follow the latest release of their line).

| What changed | Version |
|--------------|---------|
| Command contract, result envelope or fixture format changed incompatibly | major (minor while 0.x) |
| New command, flag, result field, capability, fixture node or reference-stack feature | minor |
| Upstream pin, base image or bug fix with unchanged contract | patch |

Upstream pins: `open62541/Dockerfile` (`ARG OPEN62541_COMMIT`, the tag, and `ARG OPEN62541_SHA`, its commit),
`milo/pom.xml` (`milo.version`), `adapters/async-opcua/Cargo.toml` (`async-opcua =
"=X.Y.Z"`, with `Cargo.lock`), `dotnet/Dockerfile` (`ARG OPCUA_VERSION`, the
`OPCFoundation.NetStandard.Opc.Ua.*` NuGet version; `ARG DOTNET_SDK_VERSION` /
`DOTNET_RUNTIME_VERSION` for .NET), the MQTT broker `eclipse-mosquitto:2.0.22` by
digest (`Makefile`, `compose.yaml`, `scripts/pubsub-smoke.sh`).

---

## v0.29.1

**Date:** 2027-01-01
**Previous release:** v0.29.0

### Changed

- Eclipse Milo 1.2.1 and node-opcua 2.199.3 (with `node-opcua-server-configuration` 2.199.3, `node-opcua-types` 2.199.2, `node-opcua-factory` and `node-opcua-extension-object` 2.199.0). The two known deviations of the node-opcua server on SecureChannel renewal (`node-opcua-renewal-old-token`, also with the o6-python client) are still in 2.199.3: on a None channel a response keeps the token of its request. Every other pin is the latest upstream release.
- `own/go-opcua`: go-opcua v1.98.0. The workflow of the own image can take the self-tests of the commit it runs on (`selftests-of-this-commit`); by default it takes those of the latest release.

### Fixed

- o6-python client: `endpoints`, `find-servers`, `find-servers-on-network` and `register-server` without message security, and the endpoint check before every other command, reach a server that offers no SecurityPolicy None endpoint. They failed with `BadIdentityTokenRejected`, as the open62541 client did before v0.27.0 (reported and fixed there by @MatthewReed303, #95 and #94): o6 has the same open62541 core, which selects an Endpoint for the client's own SecurityPolicies before any service. The adapter configures the None Endpoint for discovery, where a server answers whatever Endpoints it offers (OPC 10000-4 §5.5.1 to §5.5.4). A session still selects its Endpoint, so that the comparison with the CreateSession response (§5.7.2) remains.
- node-opcua client: the same four commands stopped at the adapter's own check ("no endpoint with SecurityPolicy=None") against such a server. Without a session and message security they no longer need a None endpoint in the list of the server. The new self-test below found it.
- The self-test `history.raw-empty-range` asks for a range before the samples. Its range was 2027-01-01, in the future when the case was written, and had a value on that day.

### Added

- Self-test `run_no_none`: every client against the open62541 server without a None endpoint (GetEndpoints, FindServers, FindServersOnNetwork, a secured read, and no session over None); it was the open62541 client alone.
- Known deviation `open62541-reverse-discovery-without-none`: on a reverse connection the open62541 client ignores a configured Endpoint, so `endpoints` and `find-servers` stop with `BadIdentityTokenRejected` against such a server. adapters/open62541/README.md said that the client selects no Endpoint there.

### Documentation

- FindServers and FindServersOnNetwork are cited by their own clauses (§5.5.2, §5.5.3). docs/CAPABILITIES.md: the ECC policies of the Milo adapter, the ECC policies of node-opcua, and the transports Milo 1.2.1 removed. docs/CONTAINER_CONTRACT.md: `--no-none-endpoint` came with adapter 0.27.0.

The contract (1.2), the fixtures and the fixture schema (1.0) are unchanged. Every adapter reports version 0.29.1 (`make check-release VERSION=v0.29.1`).

---

## v0.29.0

**Date:** 2026-12-31
**Previous release:** v0.28.0

### Added

- `history-read --modified`, `--at-time`, `--aggregate` and the client operation `history-update-data` (insert, replace, update, delete of a range or of times), client feature `history-data`, in the Milo and awcullen adapters.
- `transfer-subscriptions --republish-available true` and `--notifications <n>` (with `--timeout-ms <n>`), client feature `transfer-recovery`: in the session that took the subscription over, the stack calls Republish (OPC 10000-4 §5.14.6) for each sequence number that the TransferResult (§5.14.7) lists, then Publish until `n` values have arrived. The result has the messages as the stack decoded them (`republished`, `notifications`), so a consumer can compare a retransmitted message with the one that was sent and see that the subscription goes on delivering. open62541, Milo, async-opcua, UA-.NETStandard, node-opcua, asyncua and awcullen; the o6-python binding has no Republish or TransferSubscriptions call.
- The o6-python server declares `percent-deadband`: the open62541 core that o6 3.1.2 bundles takes the band from the EURange Property.
- The Milo adapter offers `ECC_nistP256_AesGcm` and `ECC_nistP256_ChaChaPoly` in both roles, the server with `--ecc-dir`; `certs/generate.sh` issues ECC certificates to `milo-server` and `milo-client`. Eclipse Milo 1.2.0 has the ECC policies that name their cipher and not those of 1.05 without one.
- The open62541 and Milo servers use the issuer certificates and revocation lists of `--pki-dir` (`issuers/certs`, `issuers/crl`, and open62541 also `trusted/crl`), so that a certificate of an intermediate CA and a revoked one can be tested.
- `read` of open62541, Milo and UA-.NETStandard reports the `serverTimestamp` it received, as the other adapters do; the contract documents `read --timestamps`.

### Changed

- `schemas/client-result.schema.json` and `schemas/capabilities.schema.json` accept the new operation, members and features. The contract stays at 1.2: the flags and members are additive, and nothing changes without them.
- Dependencies of the async-opcua adapter: tokio 1.55.1, async-trait 0.1.95.
- Policy pin 1.12.
- CI checks the two Go modules (`adapters/awcullen`, `own/go-opcua`) for known vulnerabilities; Dependabot covers the second one too.

### Fixed

- The Milo adapter leaves out a timestamp that the server did not send; it reported 1601-01-01T00:00:00Z.
- `adapters/async-opcua/README.md` no longer lists two deviations that async-opcua 0.20.1 does not have (a Write of a String to an Int32 variable, Browse of an unknown NodeId).
- AGENTS.md names every reference stack; `scripts/check-versions.sh` compares the list with versions.yaml.

The fixtures and the fixture schema (1.0) are unchanged. Every adapter reports version 0.29.0 (`make check-release VERSION=v0.29.0`).

---

## v0.28.0

**Date:** 2026-12-31
**Previous release:** v0.27.3

### Added

- A new reference stack, **awcullen** ([awcullen/opcua](https://github.com/awcullen/opcua) **v1.5.0**, commit `e3c6e300c58bb8dd84d7fa7aff16237c65cb6b29`, MIT), client and server, image `ghcr.io/otfabric/opcua-interop-awcullen` ([adapters/awcullen/README.md](adapters/awcullen/README.md)). awcullen/opcua is an independent Go implementation of OPC UA — its own secure-channel, session, subscription and address-space code, not a fork of gopcua/opcua or of any other stack here — so it is a real independent peer (`versions.yaml` `independent_engine: true`, no `engine:` key). The base image is pinned by digest; the image builds natively for linux/amd64 and linux/arm64.
- What it offers: the RSA policies (None; Basic256Sha256 Sign and SignAndEncrypt; Aes128_Sha256_RsaOaep and Aes256_Sha256_RsaPss SignAndEncrypt); Anonymous, UserName and **X.509 user tokens** on both sides; read, write, browse, translate, call, register-nodes, node management (as a client), subscriptions and their lifecycle, `republish`, `transfer-subscriptions`, events, deadband (absolute), history read of data and of events on its server (`history-events`, read only — awcullen has no HistoryUpdate), find-servers, and **reverse connect** in both directions. Refused with exit 2 and a reason (never faked): `codec`, `push`, `gds-pull`, `query`, `find-servers-on-network`, `register-server`; opc.https / opc.wss; the ECC policies and ECC user tokens; `--application-uri`; `node-management`, HistoryUpdate, `--lds` / mDNS, PubSub, push management and GDS on the server. On a reverse connection its client does no discovery: `endpoints` is refused there, and so is a secured read with `--trust-list`; without a trust list the secured read runs.
- Test PKI: the `awcullen-server` / `awcullen-client` identities (`certs/generate.sh --add-awcullen`; `scripts/lib.sh` adds them to an older PKI).
- `tests/secure-cases.tsv`: awcullen as server (references and the own stack as clients, X.509 user tokens from the own client, untrusted and bad-CA certificates) and as client (against open62541, Milo, async-opcua, node-opcua, asyncua, o6-python and the own server; X.509 user tokens, method call, wrong password, untrusted certificate).
- `scripts/features.sh`: the `reverse` scenarios run for awcullen in both directions; its client runs the secured read over a reverse connection without `--trust-list`.
- Release workflow, `manifest.json` (`upstream."awcullen-opcua"`, `images.awcullen`), the Upstream workflow (`scripts/latest-upstream.py`: the module proxy's `@latest`; `make candidate-awcullen` points go.mod at the candidate and verifies the module's origin commit), the own-stack workflow's references, Dependabot (gomod and docker for `adapters/awcullen`), `scripts/check-versions.sh` and `scripts/check-release.sh`.

### Changed

- Dependencies of the adapters: logback 1.6.10, jackson-databind 2.23.1 and maven-surefire 3.7.0 (milo), tokio 1.55.0 (async-opcua), typescript 7.1.2 (node-opcua). The pins of the other stacks are those of v0.27.3.

### Known deviations

- `awcullen-percent-deadband`: a percent deadband on a node without EURange is accepted Good and then every change is reported (the server does not compute the band); a percent deadband "applies only to AnalogItems with an EURange Property" (OPC 10000-8 v1.05 §7.2). The server therefore does not declare `percent-deadband`.
- `awcullen-event-whereclause-equals-oftype-only`: the event-filter WhereClause supports only Equals and OfType; combining OfType with a severity bound (`GreaterThanOrEqual`) selects nothing, so `events.of-type-and-severity` delivers no event against the awcullen server.
- `awcullen-reverse-no-discovery`: on a reverse connection the stack serves no GetEndpoints, so `reverse.endpoints` is refused (exit 2), and a secured reverse read cannot check the server certificate against a trust list: it is refused with `--trust-list` and runs without.
- `awcullen-thumbprint-of-certificate-chain`: the ReceiverCertificateThumbprint of the server's OpenSecureChannel response is the hash of the whole SenderCertificate of the request. A client that sends its certificate followed by its issuer, as UA-.NETStandard does by default, refuses the response, because the thumbprint is that of the client certificate alone (OPC 10000-6 v1.05 §6.7.2.3). `verify-endpoints.tcp-basic256sha256-signandencrypt-read` with the dotnet client shows it.

The fixtures, the fixture schema (1.0) and the container contract (1.2) are unchanged; the contract lists `"awcullen"` as an adapter name.

Every adapter reports version 0.28.0 (`make check-release VERSION=v0.28.0`).

---

## v0.27.3

**Date:** 2026-12-24
**Previous release:** v0.27.2

### Fixed

- The asyncua adapter's `client push` and `client gds-pull` failed on every operation that looks up a TrustList or one of its Methods, with `TypeError: get_child takes a ua.RelativePath`: v0.27.2 moved to opcua-asyncio 3.0.1, which no longer takes a BrowseName there. No reference server here offers push management, so the cross-stack self-test did not run it; the lookup has a unit test now, which the image build runs.

### Changed

- The other adapters, the pins and the fixtures are those of v0.27.2.

---

## v0.27.2

**Date:** 2026-12-24
**Previous release:** v0.27.1

### Changed

- open62541 v1.5.11 (was v1.5.10). The adapter's backports still apply.
- Eclipse Milo 1.2.0 (was 1.1.8): the adapter is ported to its certificate, certificate group and monitored item API. A Value the AccessLevel does not allow is answered with `BadNotReadable` / `BadNotWritable`: the known difference `milo-access-status` is gone. Milo 1.2.0 also has ECC policies, a GDS pull client and a Conditions runtime, which the adapter does not offer.
- async-opcua 0.20.1 (was 0.19.0). The same access status codes (`async-opcua-access-status` is gone), and both roles take a certificate chain (`async-opcua-sender-certificate-chain` is gone).
- UA-.NETStandard 2.0.4 (was 2.0.3), `dotnet` and `dotnet-gds`. The client keeps one WebSocket for its wss-json requests, so the pair opens a wss-json session again: `dotnet-wss-json-socket-per-request` is gone.
- node-opcua 2.198.5 (was 2.192.0). Its ECC policies are experimental and not offered.
- opcua-asyncio 3.0.1 (was 2.2.0): the adapter is ported to its immutable NodeId, ExpandedNodeId and ExtensionObject.
- o6-python 3.1.2 (was 3.1.1), with open62541 `7a932c1d` of its master.
- Base images debian:bookworm-slim, eclipse-temurin:25-jre-jammy and golang:1.27.5-trixie at their current digests.
- The contract (1.2) and the fixtures are unchanged.

---

## v0.27.1

**Date:** 2026-12-17
**Previous release:** v0.27.0

### Changed

- own/go-opcua: builds against go-opcua v1.96.3 (was v1.96.0). v1.96.3 starts a client's reads of the server state only once Connect has read the namespace table; v1.96.1 and v1.96.2 change documentation and tests only. The go-opcua file:line citations in `own/go-opcua/README.md` are in files these releases do not change.

---

## v0.27.0

**Date:** 2026-12-17
**Previous release:** v0.26.3

### Fixed

- open62541 client: `client endpoints`, `client find-servers`, `client find-servers-on-network` and `client register-server` without message security, and the endpoint check before every other client command reach a server that offers no SecurityPolicy None endpoint. Before, they failed with `Bad_IdentityTokenRejected` before GetEndpoints returned: without a configured Endpoint, open62541's connect first selects one of the server's Endpoints for the client's own SecurityPolicies (None only for discovery) and stops when none matches (`ua_client_connect.c`, v1.5.10). The discovery client now configures the server's None Endpoint, on which a server answers GetEndpoints and FindServers whatever Endpoints it offers (Part 4 §5.5.1, §5.5.4). A reverse connection is unchanged. Contributed by @MatthewReed303 (#94).

### Added

- open62541 server: `--no-none-endpoint` (`serverFeatures` `no-none-endpoint`, needs `--certificate`): no Endpoint with SecurityPolicy None; a None SecureChannel serves GetEndpoints, FindServers and FindServersOnNetwork only and refuses every other service with `Bad_SecurityPolicyRejected`. The contract stays 1.2 (docs/CONTAINER_CONTRACT.md lists the flag there).
- Self-test `run_no_none` (`scripts/features.sh`, in `make smoke-open62541` and `make interop`): against that server the open62541 client gets the Endpoints (none with SecurityPolicy None), the servers and the servers on the network (the server is an LDS too) without message security, reads over Basic256Sha256 / SignAndEncrypt, finds no None endpoint for a session, and the server answers RegisterServer2 over None with `Bad_SecurityPolicyRejected`, which proves the server, not the client, refuses other services there.
- `schemas/capabilities.schema.json`: `no-none-endpoint` among the `serverFeatures`.

### Documentation

- adapters/open62541/README.md: why the discovery client configures the None Endpoint. docs/CAPABILITIES.md, docs/CONTAINER_CONTRACT.md: the flag and the feature. COVERAGE.md: the new coverage.

Every adapter reports version 0.27.0 (`make check-release VERSION=v0.27.0`).

---

## v0.26.3

**Date:** 2026-12-17
**Previous release:** v0.26.2

### Changed

- The Milo image runs as the non-root user `opcua` (uid 10001), as every other image does, and its build runs the adapter's 31 JUnit tests (alarms, push, structures, history events, fixture loader); they were skipped before (`-DskipTests`). The fixture loader test reads the baseline fixture, which the build stage now has.
- `compose.yaml` publishes the reference servers (4840–4847) and the MQTT broker (1883) on `127.0.0.1` only, as the README and REQUIREMENTS R7.2 say; before they were on every interface.
- `scripts/lib.sh` requires `openssl` with `docker`, `jq` and `python3`: the test PKI and the certificate cases need it.
- `scripts/check-versions.sh`, `scripts/pubsub-smoke.sh`: `grep -q` / `grep -m1` no longer read from a pipe under `pipefail`, where their early exit could fail the pipeline (shellcheck SC2337).
- `scripts/retry.sh` retries a push that the registry answers with `unknown blob`: GHCR says so while a shared base layer mounted from another image of the organisation is still being committed, which failed the arm64 push of the asyncua and o6-python images.
- versions.yaml: `dotnet-gds` names its engine (`engine: "UA-.NETStandard"`), as `o6-python` does.

### Documentation

A review of every document against the code and configuration:

- TESTING.md: which images run unit tests in their build; `openssl` among the prerequisites; the Own go-opcua workflow runs the self-tests of the latest harness tag. CONTRIBUTING.md lists that workflow, and says how flag-only additions to the contract are recorded.
- README.md, docs/FIXTURES.md: only the fixtures that exist (`baseline`, `gds`, `pubsub`); every adapter builds the baseline; image tags of the current release.
- SECURITY.md: the servers are on loopback; all bundled stacks; every image runs as a non-root user.
- own/go-opcua/README.md, REQUIREMENTS.md R1.1: how `tests/` names the own stack; X.509 user tokens and reverse connect peers; the flags others have too; the go-opcua version and citations at v1.96.0.
- PLAN.md: the status of v0.26.3.
- COVERAGE.md: asyncua serves reverse connect (with a cross-stack self-test) and absolute deadbands.
- docs/CAPABILITIES.md, docs/CONTAINER_CONTRACT.md, docs/COMPATIBILITY.md, node-opcua README: the pinned stack versions (UA-.NETStandard 2.0.3, node-opcua 2.192.0, asyncua 2.2.0); `pubsub-discover` among the subcommands; the adapters of `--application-uri`, `--reverse-listen`, `--reverse-connect`, `--pubsub-config`; the test directions with o6-python and the GDS; versioning without a stale tag list; `may-pass` entries.
- adapters/asyncua/README.md: adapter version, the Python of the lock refresh, the port of `make run-asyncua`.
- REQUIREMENTS.md R2.1: o6-python, and what "independent engine" means for dotnet-gds.

The fixtures, the fixture schema (1.0) and the container contract (1.2) are unchanged. No adapter behaviour changed apart from the user the Milo image runs as.

Every adapter reports version 0.26.3 (`make check-release VERSION=v0.26.3`).

---

## v0.26.2

**Date:** 2026-12-17
**Previous release:** v0.26.1

### Changed

- The own go-opcua image (`own/go-opcua`) builds with go-opcua v1.96.0 (was v1.53.0). Across these releases the go-opcua server runs the application's callbacks off its own locks with deadlines, and keeps admission capacity for audit events. The image's command line, capabilities and results format are unchanged.
- Adapter dependency updates: async-opcua adapter chrono 0.4.46, env_logger 0.11.13, serde 1.0.230, serde_json 1.0.157 and rand 0.10.5; node-opcua adapter @types/node 24.19.5.
- The repository follows otfabric/engineering policy 1.11 (was 1.9). TESTING.md describes the test tiers, the own image, coverage and CI.

The fixtures, the fixture schema (1.0) and the container contract (1.2) are unchanged. No adapter behaviour changed.

Every adapter reports version 0.26.2 (`make check-release VERSION=v0.26.2`).

---

## v0.26.1

**Date:** 2026-12-10
**Previous release:** v0.26.0

### Fixed

- Cause of the dotnet client's failed Basic256Sha256 SignAndEncrypt channels to async-opcua and asyncua in v0.26.0 (`verify-endpoints.tcp-basic256sha256-signandencrypt-read`): the UA-.NETStandard 2.0.3 client sends its certificate followed by its issuer, the test CA, in the OpenSecureChannel SenderCertificate and in the CreateSession clientCertificate (`SecurityConfiguration.SendCertificateChain` is true by default; the adapter keeps the default). OPC 10000-6 (v1.05) 6.2.6 lets an application send a chain wherever it passes a Certificate and requires the receiver to accept one in any field with a DER encoded Certificate; 6.7.2.3 lets the SenderCertificate carry the chain. The async-opcua 0.19.0 server parses the SenderCertificate as exactly one certificate and closes the connection with `BadCertificateInvalid` ("Transport error"); the asyncua 2.2.0 server takes the chain on the channel but parses the CreateSession clientCertificate as one certificate, and the exception becomes a `BadInternalError` ServiceFault. Neither is the endpoint check, the host name or the test PKI: the same client identity establishes the channel with open62541, milo, node-opcua and o6-python. Both are known deviations now (below).
- `scripts/features.sh` `run_verify_endpoints`: the SignAndEncrypt read runs against every server again, not only against an own server and the client's own stack.
- `scripts/lib.sh`: a failed case of `run_secure_cases` or `run_verify_endpoints` prints the last 25 lines of the server container's log, so the server's side of a refused connection is in the CI log.

### Tests

- `tests/secure-cases.tsv`: `secure.basic256sha256-signandencrypt-read` with the dotnet client against open62541, node-opcua, async-opcua, asyncua and o6-python (until now milo only).

### Known deviations

- Added: `async-opcua-sender-certificate-chain` (async-opcua 0.19.0 server: an OpenSecureChannel request whose SenderCertificate is a chain is refused with `BadCertificateInvalid`) and `asyncua-create-session-certificate-chain` (asyncua 2.2.0 server: a CreateSession whose clientCertificate is a chain fails with `BadInternalError`), each for the dotnet client. docs/COMPATIBILITY.md.

The fixtures, the fixture schema (1.0) and the container contract (1.2) are unchanged. No adapter behaviour changed.

Every adapter reports version 0.26.1 (`make check-release VERSION=v0.26.1`).

---

## v0.26.0

**Date:** 2026-12-10
**Previous release:** v0.25.0

### Added

- `dotnet` client: `--verify-server-endpoints` (`clientFeatures` `verify-server-endpoints`, a presence flag). The adapter gives the Session the GetEndpoints list it selected its endpoint from, and UA-.NETStandard 2.0.3 compares it with the serverEndpoints of CreateSession (OPC 10000-4 5.7.2.2; [UA-.NETStandard#5061](https://github.com/OPCFoundation/UA-.NETStandard/pull/5061), [#5093](https://github.com/OPCFoundation/UA-.NETStandard/pull/5093)): the endpoints of the channel's transport profile, by SecurityMode, SecurityPolicyUri, TransportProfileUri, SecurityLevel and UserIdentityTokens. A difference is exit 3, `BadSecurityChecksFailed`. Without the flag nothing changes: the adapter selects by `--security-policy` / `--security-mode`, and the list is not compared. The operations without a Session and `gds-pull` refuse the flag (exit 2). docs/CONTAINER_CONTRACT.md §9.
- `scripts/features.sh` `run_verify_endpoints`: scenarios `verify-endpoints.tcp-none-read`, `verify-endpoints.tcp-basic256sha256-signandencrypt-read`, `verify-endpoints.https-read-username`, `verify-endpoints.wss-read-username` (where both sides have the transport) and `verify-endpoints.endpoints-is-refused`. `scripts/interop.sh` runs them for every client that declares the feature: against an own server in a run with an own stack, else against every reference server of the run; `scripts/smoke.sh` runs the dotnet client against its own server. A reference server is reached by its adapter name, which its certificate carries, as the client compares the host name of a TLS certificate. The SignAndEncrypt read runs against an own server and the client's own stack only: in the CI of this change the dotnet client's Basic256Sha256 SignAndEncrypt channel to async-opcua (`BadCertificateInvalid` from the server) and asyncua (`BadInternalError`) failed independently of the endpoint check, and the cause is not analysed; it is verified against milo only (`tests/secure-cases.tsv`).
- `dotnet` server and client: **X.509 user tokens** (`clientFeatures` and `serverFeatures` `x509-user-token`, `userTokenTypes` `X509`). A server with `--certificate` / `--private-key` offers an X.509 user token policy and registers the stack's `X509Authenticator` on the Users trust list (`trustedUser` / `issuerUser`, filled from `<pki-dir>/trusted` and `<pki-dir>/issuers`). 2.0.3 validates the user certificate against that list without auto-accepting it and checks the token signature ([UA-.NETStandard#5055](https://github.com/OPCFoundation/UA-.NETStandard/pull/5055)); an X.509 user is authenticated without fixture roles. The client takes `--user-certificate` / `--user-private-key` (both or neither, not with `--username`: exit 2; a certificate or key it cannot use: exit 6) and signs the token with that key.
- `tests/secure-cases.tsv`: `secure.x509-user-token-basic256sha256`, `-aes256_sha256_rsapss` and `-untrusted-is-rejected` with the dotnet server (own and dotnet clients) and the dotnet client (own server). No ECC rows: the adapter has no ECC policy.
- The `dotnet` self-test checks the new flags and capabilities. `schemas/capabilities.schema.json` accepts the client feature `verify-server-endpoints`.

### Not added

- An IssuedToken (JWT) policy on the dotnet server ([UA-.NETStandard#5115](https://github.com/OPCFoundation/UA-.NETStandard/pull/5115)). It needs more than adapter wiring: a JWT issuer and signing key in the test PKI, an audience, tokens with an expiry, and a client flag for issued tokens that neither the contract nor any adapter has.

The fixtures, the fixture schema (1.0) and the container contract (1.2) are unchanged; the contract documents `--user-certificate` / `--user-private-key` and `--verify-server-endpoints`.

Every adapter reports version 0.26.0 (`make check-release VERSION=v0.26.0`).

---

## v0.25.0

**Date:** 2026-12-09
**Previous release:** v0.24.1

### Changed

- Reference stacks moved to the latest upstream releases ([#91](https://github.com/otfabric/opcua-interop/issues/91)):
  - **UA-.NETStandard 2.0.3** (`dotnet`, `dotnet-gds`; was 2.0.2). It contains [UA-.NETStandard#5220](https://github.com/OPCFoundation/UA-.NETStandard/pull/5220): over HTTPS the client keeps the JSON mapping after CreateSession (docs/CONTAINER_CONTRACT.md §9). The GDS adapter's `PinnedStackVersion` follows.
  - **node-opcua 2.192.0** (was 2.189.0), with `node-opcua-types` and `node-opcua-factory` 2.190.0, `node-opcua-extension-object` 2.190.0 and `node-opcua-server-configuration` 2.192.0, the versions node-opcua 2.192.0 depends on or the newest release of the sub-package up to it (lerna publishes unchanged sub-packages without a new version).
  - **opcua-asyncio 2.2.0** (`asyncua`; was 2.1.0), on CPython 3.15.
- `asyncua` client: `browse` sends asyncua's own `ua.ViewDescription()`, which is the null view (Part 4 §7.45) since 2.2.0 ([FreeOpcUa/opcua-asyncio#2119](https://github.com/FreeOpcUa/opcua-asyncio/pull/2119)); the adapter's workaround that set the Timestamp to the null DateTime is gone, and a unit test checks the stack default encodes as the null view.
- `scripts/candidate.sh` (node-opcua): a pinned sub-package that node-opcua does not depend on (`node-opcua-server-configuration`) takes its newest release up to the candidate version, instead of failing.

### Added

- `asyncua` server: **reverse connect** (`--reverse-connect`, repeatable, and `--reverse-connect-interval-ms`; `serverFeatures` `reverse-connect`), with asyncua 2.2.0's `ReverseConnectManager` (Part 6 §7.1.3). The interval is also asyncua's wait after a refused connection. A URL that is not `opc.tcp://<host>[:<port>]` or an interval of 0 or less is exit 2. `scripts/interop.sh` runs the reverse cases with the open62541 client listening and the asyncua server dialling, and with an own client against the asyncua server.
- `asyncua` server: `serverFeatures` `deadband`. asyncua 2.2.0 compares the absolute deadband with the last reported value (Part 4 §7.22.2; [b78b303fa6](https://github.com/FreeOpcUa/opcua-asyncio/commit/b78b303fa6)), so `deadband.absolute` runs against it. `percent-deadband` stays undeclared.

### Known deviations

- `node-opcua-renewal-old-token`, `node-opcua-renewal-old-token-o6-python` (may pass) apply to node-opcua 2.192.0. Since 2.190.0 a secured channel answers with the newest token the client has used, but on a None channel a response still names the token of its request, so after a renewal the open62541 and o6-python clients can still drop a late Publish response and stall (Part 6 6.7.4). Evidence at the 2.192.0 tag.
- New: `dotnet-wss-json-socket-per-request`. The UA-.NETStandard 2.0.3 client sends each wss-json request on a new WebSocket, and the 2.0.3 server now gives every WebSocket its own SecureChannel. CreateSession and the first ActivateSession arrive on different channels, and the server refuses the ActivateSession with `BadSecureChannelIdInvalid`, as Part 4 5.7.3.2 requires. The dotnet client and server can't open a wss-json session with each other (`transport.wss-json-read`, `-write`, `-subscribe`); https-json is not affected. docs/CONTAINER_CONTRACT.md §9 says so.
- Removed: `asyncua-write-status`. asyncua 2.2.0 answers `BadNotWritable` to a Write the AccessLevel does not allow ([39e89a5252](https://github.com/FreeOpcUa/opcua-asyncio/commit/39e89a5252)).
- `asyncua-percent-deadband`, `asyncua-no-history-update`, `asyncua-history-no-continuation` apply to asyncua 2.2.0, with evidence at its tag.
- The asyncua README marks the go-opcua-found deviations whose code 2.2.0 changed (Read timestamps, IndexRange, refused writes, Browse paging, Sampling mode, ModifySubscription, Republish); the go-opcua suite rechecks them.

The fixtures, the fixture schema (1.0) and the container contract (1.2) are unchanged; the contract documents the asyncua `--reverse-connect`.

Every adapter reports version 0.25.0 (`make check-release VERSION=v0.25.0`).

---
## v0.24.1

**Date:** 2026-12-03
**Previous release:** v0.24.0

### Fixed

- Test PKI (`certs/generate.sh`): the untrusted certificates are well-formed application instance certificates (OPC 10000-6 §6.2.2 Table 50) that no trust list holds, so the rejection cases test trust and not a malformed certificate. Until now `untrusted/cert.crt` and `untrusted/ecc-nistp256/cert.crt` were self-signed CAs (critical `CA:TRUE`) without KeyUsage or Extended Key Usage. Now they are `CA:FALSE` with a critical KeyUsage (RSA: `digitalSignature, nonRepudiation, keyEncipherment, dataEncipherment, keyCertSign`; ECC: `digitalSignature, keyCertSign`; Table 50 asks for `keyCertSign` on a self-signed certificate, and it does not make one a CA), Extended Key Usage `serverAuth, clientAuth` and the SAN `URI:urn:otfabric:opcua-interop:client:untrusted, DNS:localhost, IP:127.0.0.1`. Subject, ApplicationUri and file paths are unchanged.
- Test PKI: the Ed25519 and Ed448 application certificates (`ecc-curve25519/`, `ecc-curve448/`) no longer have `keyAgreement`, which RFC 8410 §5 does not allow for those keys; they keep `digitalSignature, nonRepudiation`. The other ECC certificates are unchanged.
- `certs/generate.sh --add-untrusted` (new) regenerates only `untrusted/`. On a `certs/test-pki` generated before this release, `scripts/lib.sh` runs it and `--add-ecc` once; the CA and the RSA identities stay as they are.
- Adapter unit-test certificates (public certificates only, no keys): `self-signed.crt` of asyncua and o6-python has `keyCertSign`; the async-opcua `leaf.crt` / `leaf.der` has the Table 50 KeyUsage and Extended Key Usage (with a new test CA, `ca.crt`, since the old CA's key was not kept); `other.crt` of async-opcua and node-opcua, a self-signed CA, has KeyUsage `keyCertSign, cRLSign` (Table 52, RFC 5280 §4.2.1.3). Each keeps its role in its tests.

### Known deviations

- Removed: `o6-python-addcertificate-keyusage` and `o6-python-removecertificate-not-added`. They were caused by the fixture, not by o6: the open62541 core of o6 refused the old untrusted certificate in push AddCertificate with BadCertificateUseNotAllowed because it had no KeyUsage, and RemoveCertificate then did not find it. The conforming certificate is added and removed on the o6 server (`push.add-certificate`, `push.remove-certificate`, own client against o6-python). docs/COMPATIBILITY.md and the o6-python README say so.

The fixtures, the fixture schema (1.0) and the container contract (1.2) are unchanged.

Every adapter reports version 0.24.1 (`make check-release VERSION=v0.24.1`).

---

## v0.24.0

**Date:** 2026-12-03
**Previous release:** v0.23.2

### Added

- A new reference stack, **o6-python** (o6 Automation GmbH) 3.1.1, image `ghcr.io/otfabric/opcua-interop-o6-python`, client and server (`adapters/o6-python/README.md`). It is built from the AGPL source ([o6-automation/o6-python-agpl](https://github.com/o6-automation/o6-python-agpl) at the commit of tag v3.1.1, with its submodules open62541, UA-Nodeset, mdnsd and MQTT-C pinned by commit and checked), never from the commercial PyPI wheel `o6`. The base image is pinned by digest; the image builds natively for linux/amd64 and linux/arm64.
- Licence: `adapters/o6-python/` and the image are **AGPL-3.0-or-later**; the rest of the repository stays MIT. The image carries the Corresponding Source (`/usr/src/o6-python`, `/usr/src/opcua-interop-o6-python`) and the licence texts of o6, open62541, mdnsd, MQTT-C, UA-Nodeset, numpy and OpenSSL (`/licenses`). See THIRD_PARTY_NOTICES.md.
- o6 is a Python layer over open62541 (master `c100bd57`, after v1.5.10), so o6-python against the `open62541` adapter is not evidence between independent engines (versions.yaml `engine: open62541`). The adapter README attributes every finding to the open62541 core or to o6's Python layer.
- What it offers: the RSA policies (None; Basic256Sha256 Sign and SignAndEncrypt; Aes128_Sha256_RsaOaep, Aes256_Sha256_RsaPss SignAndEncrypt); Anonymous, UserName and **X.509 user tokens** on both sides (`x509-user-token`, until now declared by the own stack only); read, write, browse, translate, call, subscriptions and their lifecycle, events, deadband (absolute), history read with the server's history backend, register-nodes, node management (served), discovery (`--register-with`, `find-servers-on-network`, RegisterServer2), **push management** on its server, and **reverse connect** in both directions. Refused with exit 2 and a reason: `codec`, `republish`, `transfer-subscriptions`, event history, `alarms`, `push` and `gds-pull` clients, `query`, opc.https / opc.wss, PubSub, LDS / mDNS, auditing. Issued tokens are not offered.
- Test PKI: the `o6-python-server` / `o6-python-client` identities (`certs/generate.sh --add-o6-python`; `scripts/lib.sh` adds them to an older PKI).
- `tests/secure-cases.tsv`: o6-python as server (references and the own stack as clients, X.509 user tokens from the own client, untrusted certificates) and as client (against open62541, Milo, async-opcua and the own server, X.509 user token against the own server).
- `scripts/features.sh`: `--register-with` runs for o6-python too (scenario `lds.o6-python-registered`); the asyncua scenario id is unchanged.
- Release workflow, `manifest.json` (`upstream."o6-python-agpl"`, `images."o6-python"`), the Upstream workflow (`scripts/latest-upstream.py`: GitHub releases of the AGPL repository; `make candidate-o6-python` resolves the tag's commit and submodule commits), the own-stack workflow's references, Dependabot (docker and pip for `adapters/o6-python`), `scripts/check-versions.sh` and `scripts/check-release.sh`.

### Known deviations

- `o6-python-addcertificate-keyusage`, `o6-python-removecertificate-not-added` (open62541 core): push AddCertificate refuses the harness's untrusted test certificate, which is self-signed with CA:TRUE and no KeyUsage, with BadCertificateUseNotAllowed (Part 6 6.2.2), so RemoveCertificate of it answers BadInvalidArgument. A CA-issued certificate is added and removed.
- `async-opcua-null-session-nonce-o6-python`: the o6 client, like the open62541 client, refuses async-opcua's null ActivateSession nonce on None/None. Over a secured channel the pair interoperates.
- `node-opcua-renewal-old-token-o6-python` (may pass, depends on timing): after a SecureChannel renewal the node-opcua server answers with the old token; the o6 client, the open62541 core client, drops the late response once the old token has expired and its subscription stalls, as with the open62541 client. The adapter now reports a cleanup request that o6 cannot send (a RuntimeError of DeleteSubscriptions or DeleteMonitoredItems) as BadUnexpectedError and keeps the outcome of the command, so the case ends in a timeout, not exit 6.

The fixtures, the fixture schema (1.0) and the container contract (1.2) are unchanged; the contract lists `"o6-python"` as an adapter name.

Every adapter reports version 0.24.0 (`make check-release VERSION=v0.24.0`).

---

## v0.23.2

**Date:** 2026-12-03
**Previous release:** v0.23.1

### Changed

- Contract §16.4 (new): what the GDS of the own image does. It is a lab GDS whose CertificateAuthority approves every certificate request, and the section says why it has to approve them itself since go-opcua v1.50.0. The reference adapters, the fixtures, the fixture schema (1.0) and the container contract (1.2) are unchanged.

### Own image (`own/go-opcua`, not part of this release)

These reach users with the next manual build of `opcua-interop-otfabric`:

- go-opcua v1.50.0 (was v1.47.0).
- The GDS approves every certificate request with `GDS.ApproveRequest`, within 20 ms, and logs each approval as `gds: approved request <id> of <ApplicationUri>`. Since go-opcua v1.50.0, `AutoApprove` approves only the renewal of a certificate that was approved before. It holds every other request, an application's first one included. Without the approver, the `gds-pull` scenarios against the own server would have polled FinishRequest until `--finish-timeout-ms` and failed. `AutoApprove` stays on, so a renewal is still approved when it is made.
- The secure server keeps its trust list from `<pki-dir>`, managed by push (contract §15). The stricter default of go-opcua v1.50.0 for servers without a trust list does not apply to it.

Every adapter reports version 0.23.2 (`make check-release VERSION=v0.23.2`).

---

## v0.23.1

**Date:** 2026-12-02
**Previous release:** v0.23.0

### Tests

- `scripts/pubsub-smoke.sh`, own server only: it starts with the baseline fixture plus the user `pubsub-admin` (AuthenticatedUser, ConfigureAdmin, SecurityKeyServerAdmin, SecurityKeyServerPush). The scenarios sks-push and infomodel call the PubSub and SKS Methods of an own server as that user, and check that the anonymous user and `test-user` are refused with BadUserAccessDenied (OPC 10000-14 §8.8, §8.5.2, §9.1.3.4, §9.1.10.2). AddSecurityGroup over None is checked as `pubsub-admin`, so only the channel refuses it (BadSecurityModeInsufficient, §8.5.2). An own subscriber in sks-push names the pushing SKS in `SecurityKeyServices` (§9.1.3.3). The reference adapters run as before; the fixtures, the fixture schema (1.0) and the container contract (1.2) are unchanged.

### Own image (`own/go-opcua`, not part of this release)

These reach users with the next manual build of `opcua-interop-otfabric`:

- go-opcua v1.47.0 (was v1.46.0). Fixture users can have the roles SecurityKeyServerAdmin, SecurityKeyServerPush and SecurityKeyServerAccess; SetSecurityKeys is authorized by go-opcua itself (the role, and the caller's ApplicationUri named in `SecurityKeyServices`), no longer by the adapter for any user. Contract §14.14 describes the role requirements.

Every adapter reports version 0.23.1 (`make check-release VERSION=v0.23.1`).

---

## v0.23.0

**Date:** 2026-12-02
**Previous release:** v0.22.1

### Changed

- Fixtures: the MQTT publishers and subscribers of `fixtures/pubsub` request the delivery guarantee AtLeastOnce (`RequestedDeliveryGuarantee` 2) on the WriterGroup and the DataSetReader, where it was NotSpecified. NotSpecified is not allowed on either (OPC 10000-14 §6.4.2.3.4, §6.4.2.6.4). The fixture schema (1.0) and the container contract (1.2) are unchanged; every reference adapter runs the changed fixtures.
- Contract §9: over HTTPS, UA-.NETStandard 2.0.2 can leave the UA JSON mapping after CreateSession ([UA-.NETStandard#5219](https://github.com/OPCFoundation/UA-.NETStandard/issues/5219)).
- node-opcua adapter: `@types/node` updated (development dependency).

### Tests

- Push certificate management, own server: CreateSelfSignedCertificate for a certificate slot that has a certificate is refused with BadInvalidState; a new one is created for the HTTPS group after DeleteCertificate and ApplyChanges emptied its slot (OPC 10000-12 §7.10.6). ResetToServerDefaults is no longer followed by ApplyChanges: it leaves nothing pending (§7.10.13).
- The PubSub scenario RawData bounds the strings and arrays of its data set (`MaxStringLength` 64, `ArrayDimensions` [3]): RawData fields have a fixed length (OPC 10000-14 §7.2.4.5.11).

### Own image (`own/go-opcua`, not part of this release)

These reach users with the next manual build of `opcua-interop-otfabric`:

- go-opcua v1.46.0 (was v1.34.0). Trust lists are read with their certificate revocation lists, event history reads select their fields, and the Address of a DatagramWriterGroupTransport2DataType is applied by go-opcua itself (contract §14.14 no longer lists it as a difference).

Every adapter reports version 0.23.0 (`make check-release VERSION=v0.23.0`).

---
## v0.22.1

**Date:** 2026-11-30
**Previous release:** v0.22.0

### Changed

- The container contract (1.2) and the fixtures are unchanged.
- node-opcua: 2.189.0 (was 2.187.32), with `node-opcua-types`, `node-opcua-server-configuration`, `node-opcua-extension-object` and `node-opcua-factory` 2.189.0. Of the upstream changes, these can reach a consumer of the image: `UpdateCertificate` of the application group answers `BadCertificateUriInvalid` when the application URI of the certificate is not the server's, and a TrustList change no longer closes a SecureChannel that the server is refusing, so the client receives the refusal. The known deviation `node-opcua-renewal-old-token` still reproduces: `server_secure_channel_layer.ts` is unchanged, and the waiver and its evidence now name 2.189.0.
- Base images, the same tags at their current digests: `debian:bookworm-slim` and `eclipse-temurin:25-jre-jammy`.
- THIRD_PARTY_NOTICES.md names the pinned versions of node-opcua and UA-.NETStandard (2.0.2).

### Own image (`own/go-opcua`, not part of this release)

This reaches users with the next manual build of `opcua-interop-otfabric`:

- `debian:bookworm-slim` at its current digest.

Every adapter reports version 0.22.1 (`make check-release VERSION=v0.22.1`).

---

## v0.22.0

**Date:** 2026-11-30
**Previous release:** v0.21.0

### Added

- Container contract 1.2 (additive, was 1.1): `schemaVersion` is `"1.2"` in every document of every image, and the schemas accept `"1.0"`, `"1.1"` and `"1.2"`. The result documents are otherwise unchanged; the fixture schema stays `1.0`.
- dotnet client: `--transport-encoding json` uses the UA JSON mapping of `opc.wss` / `opc.https` for the Session (the `wss-uajson` / `https-uajson` endpoint; clientFeatures `transport-wss-json`, `transport-https-json`). GetEndpoints stays binary. Every other adapter takes `binary` only and refuses `json` (exit 2), as does dotnet on `opc.tcp` and for the operations without a Session (contract §1, §9).
- dotnet PubSub: every running connection, group, writer and reader is an Object below `PublishSubscribe` with the `Status` / `State` of the stack's state machine (Part 14 §9.1.10, `pubsub.componentStatus`). It has no Methods, and `informationModel` stays false. open62541 declares `componentStatus` too: its information model has had these nodes before.

### Changed

- Contract §14.13 no longer says that the dotnet server has no `PublishSubscribe` object: it has the one of the NodeSet, without Methods.

### Tests

- UA JSON over `opc.https` and `opc.wss` (dotnet against itself), the refusal of `--transport-encoding json` over `opc.tcp` for every pairing, and the PubSub scenario `reader-status` (the State of a DataSetReader with a `MessageReceiveTimeout`; dotnet).

### Own image (`own/go-opcua`, not part of this release)

These reach users with the next manual build of `opcua-interop-otfabric`:

- Contract 1.2, `--transport-encoding` (`binary` only) and `pubsub.componentStatus`.

Every adapter reports version 0.22.0 (`make check-release VERSION=v0.22.0`).

---

## v0.21.0

**Date:** 2026-11-30
**Previous release:** v0.20.0

### Added

- Container contract 1.1 (additive, was 1.0): `schemaVersion` is `"1.1"` in every document of every image, and the schemas accept `"1.0"` and `"1.1"`. The fixture schema stays `1.0`.
- Structured values (contract §7.1, clientFeatures `structured-values`): an ExtensionObject that the peer stack decoded has the member `structure`, with the DataType and every field by its specification name: nested structures and arrays, null and empty apart, enumerations with their number and, where the stack has one, their name, absent optional fields left out, and the discriminator of a union (`switchValue`). open62541, Milo, UA-.NETStandard, node-opcua and asyncua declare it; Milo, node-opcua and asyncua also load a server's own types. async-opcua does not: the fields of what it decodes cannot be enumerated.
- `endpoints` reports `serverCertificate`, the Base64 of the DER, `null` when the server sent none.

### Changed

- An ExtensionObject leaves out `typeId`, `encoding` or `body` when the adapter cannot establish it. Before, dotnet and async-opcua printed an empty body after a failed encoding, and node-opcua the typeId `i=0` for a structure its stack did not decode. Every adapter that decoded a structure prints `dataTypeName`; async-opcua prints the type name without its Rust path.
- open62541: a Variant that holds a decoded structure is an ExtensionObject (`builtInType` 22) with its body; before it was `null` with `builtInType` 0.

### Fixed

- node-opcua: `client --trust-list` refuses a server whose certificate is not covered by the list. Up to 0.20.0 the check was skipped and every server was accepted.

### Tests

- A refusal case (a server certificate that is not trusted) for the node-opcua, open62541, Milo, async-opcua and UA-.NETStandard clients, next to the one of asyncua; a case that reads `ServerStatus` as a structured value; the `endpoints` case expects `serverCertificate`.

Every adapter reports version 0.21.0 (`make check-release VERSION=v0.21.0`).

---

## v0.20.0

**Date:** 2026-11-20
**Previous release:** v0.19.2

### Changed

- open62541: v1.5.10 (was v1.5.9). Its Local Discovery Server serves RegisterServer and RegisterServer2 only on a channel with a client certificate, and only when that certificate's application URI is the registered serverUri: otherwise `BadSecurityModeInsufficient` or `BadCertificateUriInvalid` (upstream security fix, advisory open62541-SA-2026-0051). The adapter no longer patches `checkConditionRefreshArguments`: v1.5.10 accepts the IntegerId SubscriptionId of ConditionRefresh(2) itself, and `fix_condition_refresh_args.py` is gone. The other source preparations still apply to v1.5.10 unchanged.
- Secure registration with an LDS (container contract, additive). With `--certificate` / `--private-key`, `server --register-with` of the open62541, Milo and asyncua adapters registers over Basic256Sha256 / SignAndEncrypt with the server's application certificate, and checks the LDS certificate against the `--pki-dir` trust list; without them it registers over None / None as before. `client register-server` and `client find-servers-on-network` of these three adapters secure their channel with the global security flags (the open62541 adapter did so already). The async-opcua, UA-.NETStandard and node-opcua adapters still register over None / None.
- The LDS scenarios (`scripts/features.sh`) start the registering servers with their server identity of the test PKI and register made-up servers under the URI of the client certificate the channel is secured with (`urn:otfabric:opcua-interop:client:<adapter>`), as an open62541 v1.5.10 LDS requires.
- The known deviation `open62541-access-status` is gone: v1.5.10 no longer answers a Value the AccessLevel does not allow with BadUserAccessDenied.
- node-opcua: 2.187.32 (was 2.187.31), with `node-opcua-types` and `node-opcua-server-configuration` 2.187.32. The known deviation `node-opcua-renewal-old-token` still reproduces: `server_secure_channel_layer.ts` is unchanged, and the waiver and its evidence now name 2.187.32.
- Adapter dependencies: async-opcua `arc-swap` 1.9.5 (was 1.9.3) and `log` 0.4.35 (was 0.4.34); Milo `jackson-databind` 2.23.0 (was 2.22.4).

Every adapter reports version 0.20.0 (`make check-release VERSION=v0.20.0`).

---

## v0.19.2

**Date:** 2026-11-19
**Previous release:** v0.19.1

### Changed

- The container contract (1.0) and the fixtures are unchanged.
- dotnet and dotnet-gds: UA-.NETStandard 2.0.2 (was 2.0.1). 2.0.2 hosts application node managers only through the `InitialFactories` of `MasterNodeManager`: a preconstructed manager stops the server with "Hosted application NodeManagers must be registered through InitialFactories". The dotnet server now registers its fixture node manager with a factory.
- node-opcua: 2.187.31 (was 2.187.12), with `node-opcua-types` 2.187.28 and `node-opcua-server-configuration` 2.187.31. The known deviation `node-opcua-renewal-old-token` still reproduces: the code that answers with the token of the request is unchanged, and the waiver and its evidence now name 2.187.31.
- Base images, the same tags at their current digests: `debian:bookworm-slim`, `eclipse-mosquitto:2.0.22`, `eclipse-temurin:25-jre-jammy` and `golang:1.27.2-trixie`.
- open62541 stays at v1.5.9. v1.5.10 serves RegisterServer and RegisterServer2 only on a channel that authenticates the client with a certificate, and only when that certificate's application URI is the registered serverUri (upstream security fix, advisory open62541-SA-2026-0051). The LDS scenarios register over SecurityMode None today, and go-opcua's interop suite does the same, so moving to v1.5.10 needs secure registration in the adapters and in go-opcua first. In the v1.5.10 candidate, the deviation `open62541-access-status` no longer reproduces.

### Own image (`own/go-opcua`, not part of this release)

These reach users with the next manual build of `opcua-interop-otfabric`:

- go-opcua v1.34.0 (was v1.33.0).

Every adapter reports version 0.19.2 (`make check-release VERSION=v0.19.2`).

---

## v0.19.1

**Date:** 2026-11-16
**Previous release:** v0.19.0

### Changed

- The container contract (1.0), the fixtures and what the reference images do are unchanged.
- open62541: the Dockerfile records the commit of the v1.5.9 tag (`ARG OPEN62541_SHA`, `tag_commit` in versions.yaml), and the build stops when the tag names another commit. `scripts/candidate.sh` builds a candidate tag without that check.
- `scripts/check-versions.sh` (`make validate`, CI) fails on a `FROM` line without a digest, and when `tag_commit` and `ARG OPEN62541_SHA` differ.
- Release workflow: the digest step runs with pipefail, and `scripts/check-digests.sh` wants exactly one sha256 digest for every adapter of `ADAPTERS`; the manifest step refuses an image reference without a digest.
- The workflows and the Makefile's container fallbacks install `jsonschema==4.26.0` instead of the newest release.
- versions.yaml and THIRD_PARTY_NOTICES.md give the licence of opcua-asyncio as `LGPL-3.0-or-later`, as upstream states it.
- SECURITY.md says how the base images and open62541 are pinned; docs/COMPATIBILITY.md says that its go-opcua lines are scenarios of go-opcua's interop suite and links go-opcua's own evidence; CONTRIBUTING.md says what the release workflow runs.

### Own image (`own/go-opcua`, not part of this release)

These reach users with the next manual build of `opcua-interop-otfabric`:

- `read` and `register-nodes`: a response with another number of results than requested nodes is reported as an internal failure (exit 6), a result without a DataValue as `BadUnknownResponse`, and a Good `register-nodes` read without a value has the type Null, as in `read`.
- An unexpected failure inside a command ends as an internal failure (exit 6), with its result document.
- `alarms` keeps the events of one notification in a list of its own and hands them out in the server's order, before those of the next notification.
- The PubSub state-change log keeps the components in Error under a lock: go-opcua calls it from several goroutines.
- Exit codes and categories now as docs/CONTAINER_CONTRACT.md says (§3, §5, §8, §10):
  - only a namespace URI the server does not have is input (exit 2); a failure to read the NamespaceArray is classified like any other request (timeout 7, transport 3, service 4);
  - `pubsub-discover` reports a socket failure with the category `transport` of the schema, not `connection`;
  - a word that is not a flag is refused with exit 2, by the client and the server, instead of the flags after it being ignored;
  - in `alarms`, a failed ConditionRefresh or method call keeps its class (transport 3, timeout 7) instead of becoming a service failure (exit 4);
  - the server removes the ready file of a previous run on startup, before it loads the fixture.

Every adapter reports version 0.19.1 (`make check-release VERSION=v0.19.1`).

---

## v0.19.0

**Date:** 2026-11-02
**Previous release:** v0.18.2

### Changed

- The repository has the structure of the other OT Fabric interop harnesses: the adapters are in `adapters/<name>/`, the PubSub fixtures in `fixtures/pubsub/`, the case tables in `tests/` (`cases.tsv`, `secure-cases.tsv`, `codec-cases.tsv`, `known-bugs.tsv`), the scripts in `scripts/`, and the contract in `docs/CONTAINER_CONTRACT.md`, `docs/CAPABILITIES.md`, `docs/COMPATIBILITY.md` and `docs/FIXTURES.md`. Image names, `certs/` and the container contract (1.0) are unchanged.
- `schemas/client-result.schema.json` accepts what the released images send: `anyOf` for the result kinds, `securityLevel` and `userIdentityTokens` of an endpoint, `serverTimestamp` of a value, a read item without a value, the `continue` scenario of history-read, and the adapter name `otfabric`.
- The Policy job skips Dependabot pull requests, which get no secrets; it runs on `main` after the merge. The upstream check uses otfabric/.github v3.2.0.

### Added

- `access.read-write-only` and `access.write-read-only`: reading `Access.WriteOnly` must answer `BadNotReadable`, writing `Access.ReadOnly` `BadNotWritable` (Part 4). open62541 1.5.9, Milo 1.1.8 and async-opcua 0.19.0 answer `BadUserAccessDenied` to both, asyncua 2.1.0 to the write; each is a known deviation in `tests/known-bugs.tsv` and `docs/COMPATIBILITY.md`.
- Cases and fixtures for what the own go-opcua adapter now covers, run across every pair that declares the capability: history, alarms and events, ECC, X.509 user tokens, reverse connect, opc.https and opc.wss, codec, certificate push and trust lists, GDS pull, and PubSub (UDP, MQTT 3.1.1 and 5, UADP and JSON, security, SKS, delta frames).
- `make documents` runs every adapter (`-k`) instead of stopping at the first that fails.

### Evidence

CI on `main` at 0a83599, amd64 and arm64. The own image (not part of these releases) on go-opcua v1.29.5 against these references: smoke 120 passed, 0 failed; interop 802 passed, 0 failed, 13 known deviations, 152 skipped where a capability is not declared; PubSub 117 passed, 0 failed.

---

## v0.18.2

**Date:** 2026-11-01
**Previous release:** v0.18.1

### Changed

- The `Release` workflow also publishes on a pushed `vX.Y.Z` tag. The adapters, the container contract and the fixtures do not change.

---

## v0.18.1

**Date:** 2026-10-31
**Previous release:** v0.18.0

### Changed

- Policy 1.2: build output in `bin/` and `release/`, and shared CI at v3.3.0.

---

## v0.18.0

**Date:** 2026-10-30

**Previous release:** v0.17.0

## Summary

Smoke results as the organisation's interop-result-v1; known deviations are no longer counted as passes.

## Changes

### Added

- **`reports/results.json`** ([interop-result-v1](schemas/interop-result-v1.schema.json)): `scripts/smoke.sh` and `scripts/pubsub-smoke.sh` write it when `REPORT_DIR` is set; several scripts with one `REPORT_DIR` are one run (`make results`). Only `pass` counts as passing; a run with no pass, or with a waiver that no longer reproduces, fails. Existing reports keep their shape.
- **`tests/known-differences.tsv`**: the five deviations the smoke knew, each with its waiver. They are now reported as known, not as passed, so `Results: N passed` is lower by those checks.

---

## v0.17.0

**Date:** 2026-10-25
**Previous release:** v0.16.0

### Summary

Historical events (OPC UA Part 11): two new client operations, `history-read-events` (HistoryRead with ReadEventDetails) and `history-update-events` (HistoryUpdate with UpdateEventDetails / DeleteEventDetails), on all six adapters, and the server fixture `s=History.Events` with five seeded events. The UA-.NETStandard server serves it for read and update, and CLIENT_CONTRACT.md §17 records what the stacks do with it.

### Added

- **`client history-read-events`** (CLIENT_CONTRACT.md §1 flags, §4 result, §17; clientOperations `history-read-events`): one or more `--node`, `--start` / `--end` (null DateTime when omitted), `--num-values`, `--select` (browse paths from BaseEventType, default EventId, EventType, SourceNode, SourceName, Time, ReceiveTime, Message, Severity), `--of-type` / `--min-severity` (WhereClause `[And(1, 2), OfType, GreaterThanOrEqual]` when both are given), `--continuation-point`, `--release-continuation-point`, `--timestamps`, and `--scenario continue` with `--max-pages`, which follows the continuation points per node and then releases and reuses the last one. Each result has the event fields by SelectClause, in the §7 encodings.
- **`client history-update-events`** (clientOperations `history-update-events`): `--perform insert|replace|update` with `--select` and `--event` (a JSON object keyed by select path, values `{"type", "value"}`), or `--perform delete` with `--event-id`. The result has the node StatusCode and the OperationResults as the server returns them.
- Both operations in the **dotnet** adapter (raw HistoryRead / HistoryUpdate on the session) and the **node-opcua** adapter (raw requests with the node-opcua-types details).
- **Event history fixture** `s=History.Events` (fixtures/baseline/README.md "History (events)", CLIENT_CONTRACT.md §17.1). It is built in code and Organizes from `s=History`, with EventNotifier SubscribeToEvents | HistoryRead (| HistoryWrite). Five events are seeded from `2026-07-24T10:00:00Z`, 5 s apart, `hist-evt-0` … `hist-evt-4`, Severity 100 … 500; `hist-evt-3` is a SystemEventType. The method `s=History.ResetEvents` restores the seed.
- **UA-.NETStandard server** (serverFeatures `history-events`, `history-events-update`, serverServices `HistoryUpdate`): the fixture is served by the stack's historian dispatcher on an `InMemoryHistorianProvider` (`EventReadWrite`). The stack evaluates the WhereClause, projects the SelectClauses, pages with continuation points, and runs insert / replace / update / delete.
- Both operations in the **asyncua** adapter (ReadEventDetails built by hand; UpdateEventDetails / DeleteEventDetails), the **async-opcua** adapter (the generic HistoryRead / HistoryUpdate of async-opcua 0.19), the **open62541** adapter (the raw HistoryRead / HistoryUpdate services, because `UA_Client_HistoryRead_events` stops on `GoodNoData`; checked under ASan/UBSan) and the **Milo** adapter (the generic HistoryRead / HistoryUpdate). The open62541 `test` subcommand now runs the helper unit tests; open62541/README.md is new.
- **asyncua server** (serverFeatures `history-events`): the fixture is created in code with EventNotifier SubscribeToEvents | HistoryRead and the seed in the history storage. The adapter's storage adds the WhereClause and NumValuesPerNode paging with a continuation point, which asyncua 2.1.0 leaves out. asyncua has no HistoryUpdate, so there is no `history-events-update` and no `ResetEvents` (CLIENT_CONTRACT.md §17.4, asyncua/README.md "Historical events").
- `schemas/capabilities.schema.json`: the serverFeatures `history-events` and `history-events-update`. `schemas/client-result.schema.json`: the operations `history-read-events` and `history-update-events` and their results.
- `scripts/smoke.sh`:
  - `dotnet` runs the history-events checks of §17.1 against its own server (forward, reverse, pages 2-2-1, OfType, Severity, both, insert / replace / update / delete, ResetEvents).
  - `node-opcua` checks that the node-opcua server has no event history.
  - `asyncua` runs the read checks against its own server and pins its HistoryUpdate answer (`BadUserAccessDenied`); `async-opcua`, `open62541` and `milo` check their capabilities and the result envelope.
  - `cross-dotnet` takes the node-opcua image as an optional fourth argument and runs the same checks from every client whose `print-capabilities` lists `history-read-events`. The Makefile, CI and Release workflows pass the image.

### Notes

- UA-.NETStandard 2.0.1 (CLIENT_CONTRACT.md §17.2):
  - The time range includes StartTime and excludes EndTime. Null StartTime and EndTime together are `BadInvalidTimestampArgument`.
  - The WhereClause applies after a page is cut, so a filtered page can hold fewer events than `--num-values` and still have a continuation point.
  - An `And` element placed after its operands is `BadEventFilterInvalid`.
  - Continuation points belong to their session.
  - An inserted event keeps only the fields it was given. Delete reports `Good`.
  - When every operation of an update fails, the node StatusCode is that Bad status, so the command exits 4.
- asyncua 2.1.0 (§17.4): OfType matches the exact event type only; continuation points are stateless (release and reuse are `Good`); both range ends are inclusive and an empty range is `Good`; HistoryUpdate is `BadUserAccessDenied`.
- node-opcua 2.187.12 historizes variables only. Its server answers a HistoryRead with ReadEventDetails with the service fault `BadHistoryOperationInvalid` and does not serve HistoryUpdate (`BadServiceUnsupported`), so it has no `s=History.Events` and declares neither feature (§17.3).

---

## v0.16.0

**Date:** 2026-10-25
**Previous release:** v0.15.0

### Summary

asyncua connects over Sign / SignAndEncrypt to UA-.NETStandard 2.0.1 servers again, which send their certificate with its issuer chain, and its `client browse` works against UA-.NETStandard and async-opcua servers. The `dotnet` and `dotnet-gds` servers get `--no-certificate-chain` for clients that take no chain, and CLIENT_CONTRACT.md §16.3 records which client stacks take one.

### Added

- **`--no-certificate-chain`** server flag of `dotnet` and `dotnet-gds` (CLIENT_CONTRACT.md §11, §16.1): GetEndpoints and CreateSession return the server certificate alone (`SecurityConfiguration.SendCertificateChain = false`). The default is unchanged: the certificate followed by its issuers, as Part 6 §6.2.3 allows. No new `serverFeatures` string.
  - `scripts/smoke.sh dotnet-gds` runs `gds-pull` against such a server too.
  - `scripts/smoke.sh dotnet` reads over Basic256Sha256 / SignAndEncrypt from a CA-signed dotnet server with and without the chain. `scripts/smoke.sh cross-dotnet` adds the open62541 client: it reads from the `--no-certificate-chain` server, and gets the known `BadCertificateInvalid` from the chained one.

### Fixed

- **asyncua client against UA-.NETStandard 2.0.1 servers** (`dotnet`, `dotnet-gds`) with a CA-signed certificate: every secure command, `gds-pull` included, stopped with `cannot use the client certificate / key: error parsing asn1 value: ParseError { kind: ExtraData }`. The adapter handed the endpoint's ServerCertificate, a chain, to `Client.set_security`, which reads one certificate. It now passes the leaf. opcua-asyncio 2.1.0 itself takes chains.
- **asyncua `client browse`** against UA-.NETStandard and async-opcua servers answered `BadViewTimestampInvalid`: asyncua 2.1.0's `ua.ViewDescription()` sets its Timestamp to the current time, which a null ViewId does not allow (Part 4 §7.45). The adapter sends the null ViewDescription (asyncua/README.md). `scripts/smoke.sh cross-asyncua` with the async-opcua and dotnet images passes.
- **async-opcua `--trust-list` check** (`src/pki.rs` `validate_against`) validates the first certificate of a chained ServerCertificate instead of logging `server certificate not trusted: … trailing data`. async-opcua 0.19.0 itself still rejects the chain (async-opcua README deviation 10).

### Notes

- CLIENT_CONTRACT.md §16.3 lists the client stacks against the 2.0.1 server's certificate chain:
  - open62541 v1.5.9 fails with `BadCertificateInvalid` after CreateSession, because it compares the response's ServerCertificate with the leaf byte for byte (`src/client/ua_client_connect.c:1694`). It connects with `--no-certificate-chain`.
  - async-opcua 0.19.0 cannot parse a chain at all (`X509::from_der`, async-opcua README deviation 10). The 2.0.1 server always sends the chain in the OpenSecureChannel response, so `--no-certificate-chain` does not help.
  - UA-.NETStandard, Milo 1.1.8 and go-opcua take the chain.

---

## v0.15.0

**Date:** 2026-10-25
**Previous release:** v0.14.0

### Summary

Push management and the GDS pull model reach more clients: `client push` (with the Part 12 1.05 flags) is now on node-opcua, asyncua, async-opcua, Eclipse Milo, open62541 and UA-.NETStandard, and `client gds-pull` on asyncua, async-opcua, Milo, open62541 and UA-.NETStandard. A new `client query` runs the Query service set (node-opcua, async-opcua). The node-opcua alarm fixture gains condition branches and an audible sound. The UA-.NETStandard server gets the Part 9 1.05 alarm fixture, server auditing, an empty certificate slot and PubSub multicast loopback; the `dotnet-gds` adapter moves to UA-.NETStandard 2.0.1.

### Added

- **node-opcua `client push`** (CLIENT_CONTRACT.md §1 "push flags", §4 `push`, §15):
  - `--group Application|Https|UserToken` and `--certificate-type-id` select the certificate group and type (clientFeatures `push-groups`).
  - `--get-certificates`, `--create-self-signed` (`--subject`, `--dns`, `--ip`, `--lifetime-days`, `--key-size`), `--delete-certificate`, `--update-certificate` with `--update-private-key` (PEM or PFX, `--private-key-format`) and `--issuer-certificate`, `--reset-to-defaults` and `--cancel` (clientFeatures `push-certificates`). Without `--apply`, a created or deleted certificate is cancelled with CancelChanges on the same session.
  - `--transaction-diagnostics` reads ServerConfiguration.TransactionDiagnostics after ApplyChanges (clientFeatures `push-transaction-diagnostics`).
  - The result gains `certificateGroupId` and a status and values for each new step; the existing keys are unchanged.
- **`client query`, node-opcua** (clientOperations `query`, §1 "query flags", §4 `query`): QueryFirst for one NodeTypeDescription. `--data-to-return` takes a Part 4 Annex A.2 relative path plus `#<attribute>`; `--max-data-sets` and `--max-references` are also accepted. QueryNext then follows the continuation points, or releases the first one with `--release-continuation-point`.
- **node-opcua alarm fixture** (fixtures/baseline/README.md "Alarms"):
  - The method `s=Alarms.Clear` returns InteropAlarm to normal, and the stack keeps the unacknowledged state in a condition branch (serverFeatures `alarms-branches`). `s=Alarms.Reset` drops the branches.
  - InteropAlarm has AudibleEnabled and AudibleSound, an AudioVariableType with ListId (serverFeatures `alarms-audible`).
- **asyncua `client push` and `client gds-pull`** (clientOperations `push`, `gds-pull`; clientFeatures `push-groups`, `push-certificates`, `push-transaction-diagnostics`): opcua-asyncio 2.1.0 has neither a push nor a GDS client, so the adapter builds both on plain Calls. `push` takes every flag of §1 "push flags" and returns the §4 `push` result; it calls the standard ServerConfiguration NodeIds and reads the group's TrustList with OpenWithMasks / Read / Close. `gds-pull` runs the steps of §16.2 against the Directory of the GDS namespace, with a hand-encoded ApplicationRecordDataType and an RSA 2048 or ECC P-256 CSR from `cryptography`.
- **async-opcua `client push`** (clientOperations `push`; clientFeatures `push-groups`, `push-certificates`, `push-transaction-diagnostics`): every flag of §1 "push flags", as plain Calls on the standard NodeIds of ServerConfiguration and of the group's TrustList, because async-opcua 0.19 has no push client.
- **async-opcua `client gds-pull`** (clientOperations `gds-pull`, §16.2): the GDS pull model as plain Calls on the GDS Directory. The adapter encodes ApplicationRecordDataType itself and makes the PKCS #10 request with a fresh RSA 2048 or ECC P-256 key.
- **async-opcua `client query`** (clientOperations `query`): QueryFirst / QueryNext sent on the session's secure channel with the session's request header, because the async-opcua Session has no Query API.
- **Eclipse Milo `client push` and `client gds-pull`** (§1 "push flags", §4 `push`, §15, §16.2; clientOperations `push`, `gds-pull`, clientFeatures `push-groups`, `push-certificates`, `push-transaction-diagnostics`). Milo 1.1.8 has neither a push nor a GDS client, so both commands are plain Calls on one session: the ServerConfiguration methods on their standard NodeIds, the TrustList found by TranslateBrowsePaths and decoded with Milo's TrustListDataType codec, the GDS Directory methods in the namespace `http://opcfoundation.org/UA/GDS/`, a hand-encoded ApplicationRecordDataType and a Bouncy Castle CSR (RSA 2048 / ECC P-256). The certificates, CSRs and keys in these results are plain Base64 strings (§7).
- **open62541 `client push`** (clientOperations `push`; clientFeatures `push-groups`, `push-certificates`, `push-transaction-diagnostics`): every flag of §1 "push flags", as `UA_Client_call` requests on the standard NodeIds of ServerConfiguration and of the group's TrustList on one session, because open62541 v1.5.9 has no push client API. The adapter decodes TransactionErrorType itself.
- **open62541 `client gds-pull`** (clientOperations `gds-pull`, §16.2): the GDS pull model as `UA_Client_call` requests on the GDS Directory. The adapter encodes ApplicationRecordDataType itself and makes the PKCS #10 request with OpenSSL (a fresh RSA 2048 or ECC P-256 key).
- **UA-.NETStandard (dotnet) `client push` and `client gds-pull`** (§1 "push flags", §4 `push`, §15, §16.2; clientOperations `push`, `gds-pull`, clientFeatures `push-groups`, `push-certificates`, `push-transaction-diagnostics`). `client push` is plain Calls on the adapter's one session: the ServerConfiguration methods on their standard NodeIds (the 1.05 GetCertificates, CreateSelfSignedCertificate, DeleteCertificate, ResetToServerDefaults and CancelChanges included), the group's TrustList found by TranslateBrowsePaths, read with OpenWithMasks / Read / Close and decoded as a TrustListDataType, and the TransactionDiagnostics variables in one Read. The stack's ServerPushConfigurationClient is not used: it opens a session of its own, and a push transaction is the session's. `client gds-pull` is the `dotnet-gds` client, the stack's GlobalDiscoveryServerClient (NuGet `OPCFoundation.NetStandard.Opc.Ua.Gds.Client` 2.0.1, now a dependency of the dotnet adapter). Absent String / ByteString arguments are sent as `""` and an empty ByteString, not as null Variants. The certificates, CSRs and keys in these results are plain Base64 strings (§7).
- **Alarms (1.05) fixture** of the dotnet server (serverFeatures `alarms-105`, fixtures/baseline/README.md "Alarms (1.05)"): `s=Alarms.ExtAlarm` with SuppressedState, OutOfServiceState, SilenceState, LatchedState, ShelvingState, AudibleEnabled / AudibleSound and their methods; the dialog `s=Alarms.Dialog`; the alarm group `s=Alarms.Group`; the fixture methods `ResetExt`, `Deactivate` and `Branch`.
- **`--auditing`** server flag of the dotnet adapter (serverFeatures `auditing`, CLIENT_CONTRACT.md §11): it turns server auditing on, so the AuditCondition*Events of the alarm methods reach SignAndEncrypt sessions.
- **Empty certificate slot:** a secure dotnet server (`--certificate`) also lists RsaMinApplicationCertificateType in the CertificateTypes of its DefaultApplicationGroup, with no certificate in it. UA-.NETStandard runs CreateSelfSignedCertificate only for an empty slot, and it refuses to delete its only application certificate.
- **PubSub multicast loopback** of the dotnet server (serverFeatures `pubsub-multicast-loopback`, CLIENT_CONTRACT.md §14.13): `UdpTransportOptions.MulticastLoopback` is on, so a subscriber on the publisher's host receives its multicast.
- `schemas/capabilities.schema.json`: eight new feature strings (clientFeatures `push-groups`, `push-certificates`, `push-transaction-diagnostics`; serverFeatures `alarms-branches`, `alarms-audible`, `alarms-105`, `auditing`, `pubsub-multicast-loopback`), and the `transport-https` / `transport-wss` strings the dotnet adapter has declared since 0.11.0. `schemas/client-result.schema.json`: the operations `push`, `query` and `gds-pull`, the adapter `dotnet-gds` and the `gds-pull` result (§16.2).

### Changed

- **node-opcua alarm fixture:** the Retain override of Confirm, which keeps an active alarm retained, now applies to the condition itself only. A confirmed branch is not retained, and node-opcua deletes it.
- **dotnet-gds** now runs on UA-.NETStandard 2.0.1, with `Opc.Ua.Gds.Server` / `Opc.Ua.Gds.Client`, the 2.0 names of the `*.Common` packages. CLIENT_CONTRACT.md §16.3 records the differences:
  - The ECC CA's CRL is well formed.
  - CheckRevocationStatus answers BadCertificateRevoked from the GDS CRL.
  - The GDS namespace indexes are swapped: ns=2 is GDS, ns=3 is applications.
  - Certificate requests need SignAndEncrypt.
  - FindApplications is open to Anonymous. The smoke test now checks that an anonymous RegisterApplication is refused.
  - RequestIds are no longer reused.

### Not supported

- The node-opcua server serves neither the Query service set nor the Part 12 1.05 methods that the new `push` flags call. The flags are for servers that implement them, such as go-opcua.

### Notes

- In the UA-.NETStandard 2.0.1 server, TimedShelve2 / OneShotShelve2 / Unshelve2 and Respond2 have no handler, so the fixture has none of them.

---

## v0.14.0

**Date:** 2026-10-25
**Previous release:** v0.13.0

### Summary

The GDS pull model (Part 12 §6 and §7.9): a new adapter, `dotnet-gds`, has a Global Discovery Server and a GDS pull client. It is built on UA-.NETStandard 1.5.378.182, whose GDS packages have no 2.0.x release.

### Added

- **dotnet-gds adapter** (image `ghcr.io/otfabric/opcua-interop-dotnet-gds`, compose port 4846), with every Opc.Ua.* package pinned to 1.5.378.182:
  - The server runs a GDS (serverFeatures `gds-pull`): Directory, CertificateDirectory, request approval and revocation.
  - The client has the pull operations (clientOperations `gds-pull`): register an application, StartSigningRequest, StartNewKeyPairRequest, FinishRequest, read the trust list, and revoke.
  - CLIENT_CONTRACT.md §16 lists the flags and results.
- **CI and release:** the adapter is built, smoke-tested and released with the others.

### Notes

- CLIENT_CONTRACT.md §16.3 records three behaviours of UA-.NETStandard 1.5.378:
  - The CRL of its ECC CA names sha256WithRSAEncryption inside the TBSCertList but ecdsa-with-SHA256 outside, which RFC 5280 §5.1.1.2 forbids.
  - Its GDS client reads a TrustList through the FileType methods of the type.
  - Its new key pairs come as PFX.

---

## v0.13.0

**Date:** 2026-10-25
**Previous release:** v0.12.0

### Summary

Certificate management by the Part 12 push model: the UA-.NETStandard, node-opcua and open62541 servers carry it (serverFeatures `push-management`), and the node-opcua client has a `push` command.

### Added

- **Push management (serverFeatures `push-management`) in the UA-.NETStandard, node-opcua and open62541 servers:** ServerConfiguration with the DefaultApplicationGroup TrustList, UpdateCertificate, CreateSigningRequest, GetRejectedList and ApplyChanges, for a SecurityAdmin session over SignAndEncrypt (open62541 checks no roles). CLIENT_CONTRACT.md §15 lists the flags, the results and how each stack behaves.
- **node-opcua `client push`:** `--add-certificate`, `--remove-certificate`, `--issuer`, `--csr` and `--apply` against a server's push interface.
- **UA-.NETStandard server:** fixture users get the well-known roles of their `roles`, SecurityAdmin among them.
- **open62541:** the image is built with `UA_ENABLE_GDS_PUSHMANAGEMENT`; `amalgam/fix_gds_amalgamation.py` renames two static functions that clash in the amalgamation.

### Not supported

- No push client for UA-.NETStandard (Gds.Client.Common has no 2.0.1 release), open62541 v1.5.9 (no push client API), Eclipse Milo, asyncua or async-opcua; Milo, asyncua and async-opcua servers do not declare `push-management`.

---

## v0.12.0

**Date:** 2026-10-25
**Previous release:** v0.11.0

### Summary

Alarms & Conditions (Part 9): every adapter client has the `alarms` operation, and the UA-.NETStandard, node-opcua and open62541 servers carry an alarm fixture.

### Added

- **`alarms` client operation, all six adapters:** subscribes to events of `--node`, runs ConditionRefresh and reports the retained conditions; `--condition-name`, `--acknowledge`, `--confirm`, `--add-comment`, `--disable` / `--enable` call the Part 9 methods with the condition's latest EventId. CLIENT_CONTRACT.md §1 describes the flags and the result.
- **Alarm fixture (serverFeatures `alarms`) in the UA-.NETStandard, node-opcua and open62541 servers:** an AlarmConditionType condition `s=Alarms.InteropAlarm` with ConfirmedState on the source `s=Alarms.Source`, and the method `s=Alarms.Reset` that makes it active, unacknowledged and enabled again (fixtures/baseline/README.md "Alarms").
- **open62541:** the image is built with `UA_ENABLE_SUBSCRIPTIONS_ALARMS_CONDITIONS` (experimental in 1.5.9), and `amalgam/fix_condition_refresh_args.py` patches v1.5.9's ConditionRefresh argument check to accept the SubscriptionId the Call service converts to IntegerId.

### Not supported

- Eclipse Milo 1.1.8 has no condition state machine, asyncua 2.1.0 has no Acknowledge / Confirm / AddComment / Enable / Disable handlers, and no async-opcua server fixture was attempted: those servers do not declare `alarms`.

---

## v0.11.0

**Date:** 2026-10-25
**Previous release:** v0.10.1

### Summary

The UA-.NETStandard adapter serves and dials the HTTPS (`opc.https`, Part 6 §7.4) and WebSocket (`opc.wss`, Part 6 §7.5) transports.

### Added

- **dotnet server:** `--https-port` and `--wss-port` open `opc.https` (https-uabinary) and `opc.wss` (wss-uasc-uabinary) listeners next to `opc.tcp`. Both need `--certificate` and `--private-key`. The capabilities list the server features `transport-https` and `transport-wss`, and the transports `opc.https` and `opc.wss`.
- **dotnet client:** an `--endpoint` of `opc.https://…` or `opc.wss://…` selects the endpoint with that transport profile (client features `transport-https`, `transport-wss`).
- CLIENT_CONTRACT.md §9, §11 and §13 describe the transports.

### Changed

- **dotnet:** the runtime image is `mcr.microsoft.com/dotnet/aspnet` (Kestrel hosts the HTTPS and WebSocket listeners), and it exposes 4840, 4843 and 4844.

---

## v0.10.1

**Date:** 2026-10-24
**Previous release:** v0.10.0

### Summary

Build dependency and base image updates; the command contract, the fixtures and the reference stack versions are unchanged.

### Changed

- **asyncua**: base image `python:3.15.0-slim-trixie` (was 3.14.9).
- **milo**: `maven-compiler-plugin` 3.16.0 (was 3.15.0), `jackson-databind` 2.22.4 (was 2.22.3).
- **node-opcua**: TypeScript 7.0.2 (was 5.9.3); the compiled output is unchanged.
- **async-opcua**: `base64` 0.23.1 (was 0.22.1).
- Dependabot keeps `@types/node` on the major of the Node.js runtime (24) instead of proposing newer type definitions than the runtime provides.

---

## v0.10.0

**Date:** 2026-10-24
**Previous release:** v0.9.0

### Summary

PubSub on the UA-.NETStandard adapter: the second reference stack with PubSub, after open62541, and the first one with chunked NetworkMessages and UADP discovery.

### Added

- **PubSub on the UA-.NETStandard adapter** (`dotnet/`): `server --pubsub-config` runs the Opc.Ua.PubSub runtime of UA-.NETStandard 2.0.1 (NuGet `OPCFoundation.NetStandard.Opc.Ua.PubSub`, `.PubSub.Udp`, `.PubSub.Mqtt`) from the same file as the open62541 adapter: PublishedDataItems read the fixture `PubSub.*` variables, TargetVariables write them. UDP unicast and multicast, MQTT (top-level `mqtt.protocolVersion` `"5.0"` (default), `"3.1.1"` or `"3.1"`; publishing needs 5.0), UADP and JSON, Variant / DataValue / RawData, Sign and SignAndEncrypt (PubSub-Aes128-CTR / -Aes256-CTR) with static keys, chunked NetworkMessages from the WriterGroup `MaxNetworkMessageSize`, and answers to UADP discovery probes (DataSetMetaData, DataSetWriterConfiguration) in the .NET layout. `serveSks` and `sksClient` are refused; there is no PublishSubscribe information model. Contract §14.13 lists the adaptations and limits.
- `codec pubsub-uadp-encode` / `-decode` / `pubsub-json-encode` / `-decode` on the dotnet adapter (stack coders; differences from open62541 in §14.13), and the client operation `pubsub-discover` (UADP discovery probe).
- `print-capabilities`: the dotnet adapter declares `pubsub` (`serverFeatures` `pubsub`, `clientFeatures` `codec-pubsub`); the schema gains `pubsub.mqttVersions`, `pubsub.chunking` and `pubsub.discovery`. `schemas/client-result.schema.json`: operation `pubsub-discover`.
- `make smoke-pubsub-dotnet` (part of `make smoke`) and the CI job `pubsub-dotnet`: `scripts/pubsub-smoke.sh` takes any adapter image and gains a `discovery` scenario.
- `docker run <dotnet image> test` checks the PubSub capabilities and re-encodes the §14.9 UADP example byte for byte.

### Fixed

- dotnet: UDP datagrams of the Opc.Ua.PubSub transport carried TTL 1 (the stack's `UdpTransportOptions.Ttl` also applies to unicast) and were dropped on the way to the Docker host; the adapter uses 64.

---

## v0.9.0

**Date:** 2026-10-24
**Previous release:** v0.8.2

### Added

- **async-opcua (Rust) adapter** (`async-opcua/`, image `ghcr.io/otfabric/opcua-interop-async-opcua`), on the [async-opcua](https://github.com/FreeOpcUa/async-opcua) crate 0.19.0 (pinned with `=` in `Cargo.toml` and `Cargo.lock`; RustCrypto, no OpenSSL; linux/amd64 and linux/arm64). Server mode with the baseline fixture: dynamic values, the six methods, events, raw HistoryRead with continuation points, AddNodes / DeleteNodes, DataChangeFilter (absolute and percent deadband, trigger), `--reverse-connect`, `--register-with`, ready file, SIGTERM → exit 0. Client operations `endpoints`, `find-servers`, `read`, `write`, `browse`, `translate`, `call`, `subscribe`, `subscription-lifecycle`, `event-subscribe`, `history-read`, `republish`, `transfer-subscriptions`, `register-nodes`, `node-management`, `register-server`, `find-servers-on-network`, with `--reverse-listen`, `--channel-lifetime-ms` and `--application-uri`. Security profiles declared: None, Basic256Sha256 (Sign, SignAndEncrypt), Aes128_Sha256_RsaOaep and Aes256_Sha256_RsaPss (SignAndEncrypt); Anonymous and UserName tokens.
- Declared as not provided in `print-capabilities` and refused with exit 2: ECC security policies (none in async-opcua 0.19), the LDS / mDNS server (`--lds`, `--mdns-name`: the stack answers RegisterServer / FindServersOnNetwork with `BadServiceUnsupported`), PubSub (`--pubsub-config`, `pubsub.supported: false`) and `codec` (the stack's JSON Variant encoding is the 1.04 `Type` / `Body` form, its XML Variant encoding the NodeSet2 value form without the Part 6 `<Value>` element).
- The adapter's unit tests (`cargo test`) run in the image build; `docker run <image> test` checks every mounted fixture against what the server builds and the capabilities against the dispatched operations.
- Stack deviations found by the go-opcua suite and the cross-stack smoke are listed in `async-opcua/README.md`. One affects other stacks: over SecurityPolicy None async-opcua answers ActivateSession with a null ServerNonce, which the open62541 1.5.9 client rejects (`BadSecurityChecksFailed`); open62541 ↔ async-opcua is verified over secured channels.
- Test PKI: `async-opcua-server` / `async-opcua-client` identities. async-opcua trusts certificates by exact match only, so `async-opcua-server/pki/trusted/certs` lists the consumer and adapter client certificates; the other servers trust the async-opcua client certificate. `certs/generate.sh --add-async-opcua` adds them to an existing PKI.
- `make image-async-opcua`, `test-async-opcua`, `smoke-async-opcua`, `shutdown-async-opcua`, `run-async-opcua` (port 4842), `compose.yaml` service `async-opcua`; CI and Release build, test and publish the third image (manifest.json records the async-opcua pin). `scripts/smoke.sh async-opcua <image>`; `smoke.sh cross` takes the async-opcua image as an optional third argument and then also runs the open62541 and Milo clients against it, the async-opcua client against all three servers, and secured channels (Basic256Sha256, Aes128 / Aes256, UserName, untrusted certificate).
- `Upstream candidates` workflow: an async-opcua job compares the `Cargo.toml` pin with the latest crates.io release, builds the adapter at that release (Cargo.toml / Cargo.lock edited in the job checkout only) and runs the smoke; Dependabot covers the `async-opcua/` Dockerfile and the adapter's other crates (the `async-opcua` crate itself is ignored there, its pin is exact).
- `schemas/client-result.schema.json`: `adapter` may be `async-opcua`.
- **UA-.NETStandard (C#) adapter** (`dotnet/`, image `ghcr.io/otfabric/opcua-interop-dotnet`), on the OPC Foundation UA-.NETStandard stack 2.0.1 (NuGet `OPCFoundation.NetStandard.Opc.Ua.Server`, `.Client`, `.Configuration`) on .NET 10; multi-stage image (portable IL built on the build platform, no compilation under emulation for arm64; .NET runtime on Alpine as the non-root user `app`; linux/amd64 and linux/arm64). The same command contract as the open62541 and Milo adapters: `server`, the eighteen `client` operations, `codec`, `validate-fixture`, `print-capabilities`, `test`. The server serves the baseline fixture (all node classes, dynamic values, methods, events, raw history with continuation points, AnalogItems with EURange, AddNodes / DeleteNodes, DataChangeFilter with absolute and percent deadband), the RSA security profiles (Basic256Sha256 Sign / SignAndEncrypt, Aes128_Sha256_RsaOaep, Aes256_Sha256_RsaPss), Anonymous and UserName tokens, `--register-with` and the trust lists of `--pki-dir`. Monitored items are sampled at their revised sampling interval (the node manager uses the stack's sampling groups; event-driven reporting would send every value change). The client covers all eighteen operations, including `--channel-lifetime-ms`, DataChangeFilter deadbands, `register-server` / `find-servers-on-network` and `codec` JSON (compact and verbose) and XML.
- Declared as not provided in `print-capabilities`: reverse connect, ECC (2.0.1 refuses the test PKI's ECC certificates, which the RSA test CA issues), LDS / mDNS and PubSub (the stack has a PubSub runtime, the adapter does not wire it).
- `docker run <image> test` for the dotnet adapter: in-process checks of the capability document, literal parsing and the OPC UA Binary encodings it produces, and a binary round trip of every Variable value of the mounted fixture.
- Test PKI: `dotnet-server` / `dotnet-client` identities (RSA), trusted by the other server identities (async-opcua's by exact certificate) and trusting the other clients. `certs/generate.sh --add-dotnet` adds them to an existing PKI without regenerating the CA or the other certificates.
- `make image-dotnet`, `buildx-dotnet`, `test-dotnet`, `smoke-dotnet`, `smoke-cross-dotnet`, `shutdown-dotnet`, `run-dotnet` (port 4843), `compose.yaml` service `dotnet`; `image`, `test`, `smoke`, `shutdown`, `publish-*` and `digests` include the dotnet adapter. `scripts/smoke.sh dotnet <image>` and `scripts/smoke.sh cross-dotnet <dotnet> <open62541> <milo>`: the dotnet client against the open62541 and Milo servers, both reference clients against the dotnet server, and codec documents of each stack decoded by the other.
- CI builds the dotnet image once per run, runs its unit tests, smoke and shutdown check in the adapter matrix and the dotnet cross-stack smoke in its own job; on `main` it builds the arm64 image as well. The Release workflow builds, tests and publishes the dotnet image with the others (`manifest.json`: `images.dotnet`, `upstream.opcfoundation-uanetstandard`). The `Upstream candidates` workflow probes the latest NuGet release of the stack.
- `schemas/client-result.schema.json`: `adapter` may be `dotnet`.
- **node-opcua (TypeScript / Node.js) adapter** (`node-opcua/`, image `ghcr.io/otfabric/opcua-interop-node-opcua`), on [node-opcua](https://github.com/node-opcua/node-opcua) 2.187.12 (pinned exactly in `package.json` and `package-lock.json`, `npm ci`; Node.js 24.22.1 on Alpine 3.24, base image pinned by digest; linux/amd64 and linux/arm64). Server mode with the baseline fixture: dynamic values, the six methods, events, raw HistoryRead with continuation points, DataChangeFilter (absolute and percent deadband, trigger), `--reverse-connect`, `--register-with`, ready file, SIGTERM → exit 0. Client operations `endpoints`, `find-servers`, `read`, `write`, `browse`, `translate`, `call`, `subscribe`, `subscription-lifecycle`, `event-subscribe`, `history-read`, `republish`, `transfer-subscriptions`, `register-nodes`, `node-management`, `register-server`, `find-servers-on-network`, with `--reverse-listen`, `--channel-lifetime-ms` and `--application-uri`. Security profiles declared: None, Basic256Sha256 (Sign, SignAndEncrypt), Aes128_Sha256_RsaOaep and Aes256_Sha256_RsaPss (SignAndEncrypt); Anonymous and UserName tokens. Trust is CA-based (`trusted/certs` and `trusted/crl`), like open62541 and Milo.
- Declared as not provided in `print-capabilities` and refused with exit 2: ECC security policies (none in node-opcua), the `node-management` server feature (the node-opcua server answers AddNodes / DeleteNodes with `BadServiceUnsupported`; the client operation is provided), the LDS / mDNS server (`--lds`, `--mdns-name`, `--mdns-capability`: node-opcua's LDS is a separate `OPCUADiscoveryServer` without the fixture address space), PubSub (`--pubsub-config`, `pubsub.supported: false`; node-opcua has no open-source PubSub) and `codec` (no Part 6 XML Variant encoding; the 1.05 JSON encoder `node-opcua-json` is not wired into the adapter).
- The adapter's unit tests (`npm test`, `node --test`) run in the image build; `docker run <image> test` builds the address space of every mounted fixture in a server that is not started and checks the capabilities against the dispatched operations. Stack deviations are listed in `node-opcua/README.md`. One affects other stacks: after a SecureChannel renewal the node-opcua server answers requests sent under the old token with that token, also after the client has moved to the new one; the open62541 1.5.9 client drops such a late response once the old token has expired and its subscription stalls (`smoke.sh cross` reports it as a known deviation).
- Test PKI: `node-opcua-server` / `node-opcua-client` identities; `certs/generate.sh --add-node-opcua` adds them to an existing PKI.
- `make image-node-opcua`, `test-node-opcua`, `smoke-node-opcua`, `shutdown-node-opcua`, `run-node-opcua` (port 4844), `compose.yaml` service `node-opcua`; CI and Release build, test and publish the fourth image (manifest.json records the node-opcua pin). `scripts/smoke.sh node-opcua <image>`; `smoke.sh cross` takes the node-opcua image as an optional fourth argument and then runs the open62541, Milo (and async-opcua) clients against it, the node-opcua client against the other servers, and secured channels (Basic256Sha256, Aes128 / Aes256, UserName, untrusted certificate).
- `Upstream candidates` workflow: a node-opcua job compares the `package.json` pin with the latest npm release, builds the adapter at that release (with the matching `node-opcua-types`, lockfile regenerated in the job checkout only) and runs the smoke; Dependabot covers the `node-opcua/` Dockerfile and the adapter's other npm packages (`node-opcua` and `node-opcua-*` are ignored there, their pins are exact).
- `schemas/client-result.schema.json`: `adapter` may be `node-opcua`.
- **opcua-asyncio (Python) adapter** (`asyncua/`, image `ghcr.io/otfabric/opcua-interop-asyncua`), on [opcua-asyncio](https://github.com/FreeOpcUa/opcua-asyncio) (PyPI `asyncua` 2.1.0, hash-locked `requirements.txt`, wheels only) on CPython 3.14.9 (`python:3.14.9-slim-trixie`, pinned by digest; non-root, linux/amd64 and linux/arm64). Server and client implement the CLI contract with every client operation except `codec`, the RSA security profiles, Anonymous and UserName, and `--register-with`.
- Declared as not provided in `print-capabilities` and refused with exit 2: ECC security policies and reverse connect (neither exists in asyncua 2.1.0), `codec` (no Part 6 JSON / XML DataEncoding), the LDS / mDNS server options, and PubSub (`asyncua.pubsub` is experimental and not wired). The `deadband` / `percent-deadband` server features are not declared: asyncua compares the absolute deadband with the previous sample and accepts a percent deadband without applying it. Server node management is refused with `BadUserAccessDenied`, because asyncua serves it only to its Admin role, which also bypasses Write's AccessLevel checks.
- The adapter loads the test PKI itself (`*.crt` / `*.crl`, issuers as intermediates) and hands it to asyncua's CertificateValidator: asyncua's TrustStore reads only `*.der` / `*.pem` and has no issuer list. The unit tests (`unittest`) run in the image build; `docker run <image> test` checks every mounted fixture and the capabilities against the dispatched operations. The stack deviations found by the go-opcua suite and the cross-stack smoke are listed in `asyncua/README.md`, among them: TimestampsToReturn and IndexRange are ignored, Browse and HistoryRead return no continuation points, ModifySubscription / ModifyMonitoredItems / MonitoringMode Sampling are not applied, Republish of an unknown message answers Good, and TransferSubscriptions checks no identity.
- Test PKI: `asyncua-server` / `asyncua-client` identities (RSA), trusted by the other server identities (async-opcua's by exact certificate) and trusting the other clients; `certs/generate.sh --add-asyncua` adds them to an existing PKI without regenerating the CA.
- `make image-asyncua`, `buildx-asyncua`, `test-asyncua`, `smoke-asyncua`, `smoke-cross-asyncua`, `shutdown-asyncua`, `run-asyncua` (port 4845), `compose.yaml` service `asyncua`. CI and Release build, test and publish the sixth image (manifest.json records the opcua-asyncio pin). `scripts/smoke.sh asyncua` / `cross-asyncua` cover the asyncua client and server against open62541 and Milo (and async-opcua / dotnet when given), with secured channels, untrusted certificates and LDS registration.
- `Upstream candidates` workflow: an asyncua job compares the `requirements.in` pin with the latest PyPI release, builds the adapter at that release and runs the smoke. Dependabot covers the `asyncua/` Dockerfile and pip dependencies (except `asyncua` itself).
- `schemas/client-result.schema.json`: `adapter` may be `asyncua`.

### Changed

- **Milo adapter:** the server no longer applies Milo's per-address connection rate limit (`Stack.ConnectionLimits`: at most 4 connection attempts per second per remote address). Test clients reach the server through the Docker gateway, all from one address; the async-opcua client, which opens GetEndpoints and the session on separate connections, had connections closed before the Acknowledge.
- All adapters report `0.9.0` (`print-capabilities` → `adapter.version`, the servers' BuildInfo); `scripts/check-release.sh` checks the async-opcua and dotnet adapters too.

### Docs

- README: the async-opcua and UA-.NETStandard stacks in the reference-stack and feature tables, the images, make targets, test PKI and test directions.
- README, `certs/README.md` and CLIENT_CONTRACT: the opcua-asyncio adapter (feature-table column, image, make targets, PKI identities and trust, `--application-uri`).
- CLIENT_CONTRACT §4: the UA-.NETStandard column of the codec stack limits. Its XmlDecoder reads namespace-qualified elements only, so the open62541 XML documents (no namespace) fail with `BadDecodingError`; the cross-stack smoke checks exactly that instead of a round trip.

---

## v0.8.2

**Date:** 2026-10-24
**Previous release:** v0.8.1

### Fixed

- **open62541 adapter, PubSub error recovery:** open62541 puts a WriterGroup and its PubSubConnection into Error when a send fails (an MQTT publish before the broker has accepted the connection) and leaves them there, so a publisher started just before its broker was ready published nothing for good. This made the go-opcua `mqtt-json` interop test fail intermittently. The adapter now re-enables a connection, WriterGroup or ReaderGroup that its configuration enabled and that is in Error, also when a re-enable itself fails (Error to Error reports no state change). The first retry comes after 200 ms, then the delay doubles up to 5 s and only starts over after 10 s without an error. Components disabled on purpose, through the information model, are left alone.
- **open62541 adapter, crash when the MQTT broker refuses connections:** open62541 v1.5.9 double-frees an MQTT topic connection when its broker connection drops while the topic connection is already shutting down (a refused or lost broker while a WriterGroup goes to Error); the server aborted with `double free or corruption`. The build applies the delayed-removal fix of upstream master (`open62541/amalgam/backport_mqtt_teardown.py`).

### Tests

- PubSub smoke scenario `mqtt-late-broker`: the publisher starts while the broker refuses connections (the name resolves, nothing listens), must enter Error without crashing, and must recover and deliver data to a subscriber once the real broker is up.

---

## v0.8.1

**Date:** 2026-10-24
**Previous release:** v0.8.0

### Changed

- **Milo adapter dependencies:** jackson-databind 2.17.2 → 2.22.3, logback-classic 1.5.6 → 1.6.5, slf4j-api 2.0.18 → 2.0.20, junit-jupiter 6.1.2 → 6.1.3, maven-surefire-plugin 3.3.1 → 3.6.0.

### Docs

- CLIENT_CONTRACT §14.6, open62541 information-model methods, corrected from the go-opcua interop tests: AddDataSetReader cannot target an existing variable (the reader's writes fail with `BadNodeIdUnknown`); a ReaderGroup added to a running connection receives nothing until the connection is disabled and enabled again; RemoveDataSetReader fails with `BadInternalError` while its ReaderGroup is enabled.

---

## v0.8.0


**Date:** 2026-10-23
**Previous release:** v0.7.0

### Summary

OPC UA PubSub (Part 14) in the open62541 adapter, for the go-opcua PubSub
implementation: publishers and subscribers over UDP and MQTT with the UADP and
JSON message mappings, message security with static keys and a Security Key
Service, the PubSub information model with its configuration methods, and a
NetworkMessage codec. Eclipse Milo 1.1.8 has no PubSub; the Milo adapter says
so in `print-capabilities` and refuses the PubSub flags. Backward compatible:
existing commands, flags and result shapes are unchanged, and the fixture only
gains nodes.

### Added

- **open62541 build with PubSub** — the v1.5.9 amalgamation now has
  `UA_ENABLE_PUBSUB`, `UA_ENABLE_PUBSUB_INFORMATIONMODEL`,
  `UA_ENABLE_PUBSUB_SKS`, `UA_ENABLE_PUBSUB_FILE_CONFIG` and `UA_ENABLE_MQTT`.
  Three adapter-side additions make that work on v1.5.9:
  `open62541/amalgam/inline_mqtt.py` inlines MQTT-C, which the amalgamation
  drops; `open62541/amalgam/backport_json_reader.py` backports upstream's
  DataSetReader matching, without which v1.5.9 rejects every JSON
  NetworkMessage; `open62541/src/pubsub_security.c` ports PubSub-Aes128-CTR /
  PubSub-Aes256-CTR to OpenSSL (v1.5.9 has them for mbedTLS only). Both
  scripts patch only the exact v1.5.9 code and warn otherwise.
- **Server `--pubsub-config <file>`** (open62541) — a
  `PubSubConfigurationDataType` in the OPC UA 1.05 JSON encoding plus
  `securityGroups` (static keys), `serveSks` (this server is the SKS),
  `sksClient` (pull keys from a remote SKS) and `deltaFrames`. UDP unicast and
  multicast and MQTT connections, UADP and JSON writer groups,
  PublishedDataItems, DataSetReaders with TargetVariables, message receive
  timeouts, Sign and SignAndEncrypt. The fields honoured per structure are
  listed in [docs/CONTAINER_CONTRACT.md](docs/CONTAINER_CONTRACT.md) §14.3; worked
  examples are in `pubsub/examples/`.
- **PubSub information model** (open62541) — `PublishSubscribe` is browsable
  and configurable through its methods, also without `--pubsub-config`;
  AddSecurityGroup / RemoveSecurityGroup are bound by the adapter (v1.5.9 has
  no callback for them). Method argument conventions: CLIENT_CONTRACT §14.6.
- **Codec** (open62541) — `client codec pubsub-uadp-encode|pubsub-uadp-decode|pubsub-json-encode|pubsub-json-decode`
  with a canonical JSON description of a NetworkMessage and `--metadata` for
  RawData (CLIENT_CONTRACT §14.9). The standalone v1.5.9 API has no message
  security; signed and encrypted messages are covered by the live path.
- **Fixture** — a `PubSub` folder in the baseline fixture with writable
  `PubSub.Boolean`, `.Int32`, `.Int64`, `.UInt64`, `.Double`, `.String`,
  `.DateTime`, `.ByteString`, `.Int32Array` and `.DoubleArray` variables.
- **MQTT broker** — `eclipse-mosquitto:2.0.22` pinned by digest with
  `mqtt/mosquitto.conf` (anonymous, port 1883), compose service `mosquitto`,
  `make run-mosquitto`.
- **Networking contract** for UDP between the host and containers, verified on
  macOS / Docker Desktop (README, PubSub section); multicast container to
  container only.
- **Capabilities** — `pubsub` section (`supported`, transports, encodings,
  security policies, SKS, information model, codec), `serverFeatures`
  `pubsub`, `clientFeatures` `codec-pubsub`; Milo reports
  `pubsub.supported: false`. `adapter.version` = `0.8.0`.
- **Smoke** — `scripts/pubsub-smoke.sh` (`make smoke-pubsub`, part of
  `make smoke` and CI): codec, UDP unicast and multicast, MQTT with UADP and
  JSON, SignAndEncrypt with static keys, SKS pull and push, information model.

### Release process

- `RELEASE.md` replaces `PUBLISH.md`: the release procedure and the notes of
  every release.
- The `Release` workflow is started by hand with a `patch` / `minor` / `major`
  bump, like the other otfabric repositories. It derives the version, checks
  it against the adapter versions and this file first, builds each
  architecture natively, runs the full test gate on exactly the images it
  pushes, and only then creates the tag and the release with these notes, the
  image digests, `manifest.json` and `checksums.txt`.
- `make check-release`, `make release-notes`, `make publish-arch`,
  `make publish-manifest`, `make digests`; `make release` is replaced by
  `make publish` (multi-arch under emulation, for a manual fallback).

### Known limits of open62541 1.5.9 (recorded for consumers)

- No events, chunked NetworkMessages, discovery / metadata messages or
  SubscribedDataSetMirror; message security for UADP only.
- Delta frames are off unless `deltaFrames: true`: v1.5.9 alternates key and
  delta frames even with KeyFrameCount 1, and its own reader discards them.
- MQTT: 3.1.1, QoS 0, no TLS, messages below about 1000 bytes; JSON
  subscribers accept key frames only and sequence numbers up to 65535.
- A DataSetReader that hit its MessageReceiveTimeout stays in Error until it is
  disabled and enabled again.
- GetSecurityKeys returns a negative TimeToNextKey (wall clock minus monotonic
  clock); use KeyLifetime.
- AddReaderGroup through the information model keeps only the name.

---

## v0.7.0

**Date:** 2026-10-11
**Previous release:** v0.6.0

### Summary

Filters, reverse connect, ECC, discovery and data encodings, for go-opcua
v1.6.0. Optional features are declared per adapter in `print-capabilities`
(`clientFeatures`, `serverFeatures`, `codec`, `securityProfiles`); an
unsupported feature flag is refused, never ignored.

### Added

- **DataChangeFilter** (both adapters) — `subscribe --deadband-absolute`,
  `--deadband-percent`, `--trigger`; results report the monitored item status,
  filter, filter result and revised sampling interval / queue size. Fixture
  AnalogItems `Analog.Level` (ramp) and `Analog.Setpoint` (writable) with
  `EURange` 0..100.
- **Reverse connect** (open62541) — server `--reverse-connect <url>`; client
  `--reverse-listen <port>`, `--reverse-timeout-ms`, `--reverse-server-uri`.
- **ECC security policies** (open62541, now on the OpenSSL backend) —
  `ECC_nistP256`, `ECC_nistP384`, `ECC_brainpoolP256r1`, `ECC_brainpoolP384r1`,
  `ECC_curve25519`, `ECC_curve448`, `ECC_nistP256_AesGcm`,
  `ECC_nistP256_ChaChaPoly`; server `--ecc-dir`; ECC certificates in the test
  PKI (`certs/generate.sh --add-ecc`).
- **Discovery** — open62541 server `--lds` (RegisterServer / RegisterServer2,
  FindServers, FindServersOnNetwork, mDNS) and `--mdns-name`; both adapters
  `--register-with`; client `find-servers-on-network` and `register-server`.
- **JSON / XML DataEncoding** — client `codec` in both adapters: encode
  literals of all built-in types, arrays and matrices or a node's value, decode
  a document, Binary encoding as Base64 for bit-exact comparison.
- Value literals for all built-in types in `write`, `call` and `codec`.
- Smoke covers every new feature in each adapter-to-adapter direction both
  ends support. `adapter.version` = `0.7.0`; eighteen client operations.

---

## v0.6.0

**Date:** 2026-10-11
**Previous release:** v0.5.1

### Summary

Upstream refresh to open62541 v1.5.9 and Eclipse Milo 1.1.8, SecureChannel
renewal and the node services.

### Added

- `register-nodes` — RegisterNodes, Read through the aliases, UnregisterNodes.
- `node-management` — AddNodes (Int32 variable), Read, DeleteNodes, Read.
- Global client flag `--channel-lifetime-ms` to force SecurityToken renewals
  during a command (use at least 5000 ms).
- Smoke: `register-nodes` and a subscribe across channel renewals in every
  adapter-to-adapter direction. `adapter.version` = `0.6.0`; fifteen client
  operations.

### Changed

- open62541 `v1.5.5` → `v1.5.9`, Eclipse Milo `1.1.5` → `1.1.8`.

### Known limits

- The Milo reference server has no NodeManagement service set (AddNodes →
  `BadNotSupported`), and Milo does not pass ReleaseContinuationPoints to the
  history backend.

---

## v0.5.1

**Date:** 2026-07-25
**Previous release:** v0.5.0

Tag only, without a GitHub release. `adapter.version` = `0.5.1` and
documentation updates (README, PLAN, REQUIREMENTS, contract, PKI and fixture
READMEs); the adapters behave as in v0.5.0.

---

## v0.5.0

**Date:** 2026-07-25
**Previous release:** v0.4.0

### Summary

Events, history, Republish and TransferSubscriptions (go-opcua WP1B).

### Added

- `event-subscribe` — EventFilter with the BaseEvent SelectClauses (EventId,
  EventType, SourceName, Message, Severity, Time); collect *N* events or time
  out (exit 7).
- `history-read` — ReadRawModifiedDetails with `--start`, `--end`,
  `--num-values`, `--continuation-point`, `--release-continuation-point`,
  `--return-bounds`, `--timestamps`.
- `republish` and `transfer-subscriptions`.
- `find-servers` and `translate` (TranslateBrowsePathsToNodeIds).
- Reference servers emit BaseEvents and serve raw history for
  `History.Temperature`.
- `adapter.version` = `0.5.0`; thirteen client operations.

---

## v0.4.0

**Date:** 2026-07-24
**Previous release:** v0.3.0

### Added

- `subscribe` reports the revised CreateSubscription fields
  (`subscriptionId`, `revisedPublishingInterval`, `revisedLifetimeCount`,
  `revisedMaxKeepAliveCount`).
- `subscription-lifecycle` with the scenarios `revise`, `publishing-mode`,
  `monitoring-mode` and `delete`.
- `adapter.version` = `0.4.0`; seven client operations.

---

## v0.3.0

**Date:** 2026-07-24
**Previous release:** v0.2.1

### Added

- `subscribe --timestamps` (`Source`, `Server`, `Both`, `Neither`) and
  `serverTimestamp` in the subscribe result.
- `--index-range` for `read` and `write`.

---

## v0.2.1

**Date:** 2026-07-22
**Previous release:** v0.2.0

### Changed

- Fixture and adapter hardening for method, DataValue metadata, access level,
  array, browse and subscription queue scenarios; Aes128_Sha256_RsaOaep and
  Aes256_Sha256_RsaPss in the fixture and documentation.

---

## v0.2.0

**Date:** 2026-07-22
**Previous release:** v0.1.1

### Added

- Basic256Sha256 Sign and SignAndEncrypt and username authentication verified
  in all four client/server directions; certificate trust rejection per server
  stack.

### Fixed

- open62541 client: argument order of `UA_ExtensionObject_setValueCopy`.

---

## v0.1.1

**Date:** 2026-07-22
**Previous release:** v0.1.0

### Added

- Test PKI (CA, server and client identities per stack, consumer, Go server,
  untrusted identities).
- Server flags `--certificate`, `--private-key`, `--pki-dir`; secure endpoints
  from the fixture's `securityProfiles`; trust list validation; username /
  password validation and a username token policy on None endpoints.

---

## v0.1.0

**Date:** 2026-07-21

### Summary

First release: open62541 and Eclipse Milo reference adapters, each as a server
and a client behind one command contract, serving one deterministic fixture.

### Added

- UA-TCP, OPC UA Binary, SecureChannel None, anonymous sessions.
- GetEndpoints, Browse, Read, Write, Call, CreateSubscription,
  CreateMonitoredItems, Publish.
- Baseline fixture with scalar types, methods and dynamic values; cross-stack
  smoke test.

---
