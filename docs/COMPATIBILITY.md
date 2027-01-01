# Compatibility

Which upstream versions the adapters are built on, what the reference stacks
were verified to do against each other, and what was found on the way.

Everything here is about the reference stacks. It makes no statement about
any library that consumes the images.

## Pinned upstreams

The rule is the latest upstream release, also when it has a bug: the bug is
listed in [tests/known-bugs.tsv](../tests/known-bugs.tsv) and described
below, and the cases it explains count as known differences instead of failures.

| Adapter | Upstream | Pinned | Pin | Engine |
|---------|----------|--------|-----|--------|
| `open62541` | [open62541](https://github.com/open62541/open62541) | v1.5.11 | commit in `adapters/open62541/Dockerfile` | independent, C |
| `milo` | [Eclipse Milo](https://github.com/eclipse-milo/milo) | 1.2.1 | Maven Central, `adapters/milo/pom.xml` | independent, Java |
| `async-opcua` | [async-opcua](https://github.com/FreeOpcUa/async-opcua) | 0.20.1 | crates.io, `adapters/async-opcua/Cargo.lock` | independent, Rust |
| `dotnet` | [UA-.NETStandard](https://github.com/OPCFoundation/UA-.NETStandard) | 2.0.4 | NuGet, `adapters/dotnet/src/*.csproj` | independent, C# |
| `dotnet-gds` | the same, GDS packages | 2.0.4 | NuGet, `adapters/dotnet-gds/src/*.csproj` | the engine of `dotnet` |
| `node-opcua` | [node-opcua](https://github.com/node-opcua/node-opcua) | 2.199.3 | npm, `adapters/node-opcua/package-lock.json` | independent, TypeScript |
| `asyncua` | [opcua-asyncio](https://github.com/FreeOpcUa/opcua-asyncio) | 3.0.1 | PyPI, hashed `adapters/asyncua/requirements.txt` | independent, Python |
| `o6-python` | [o6-python](https://github.com/o6-automation/o6-python-agpl) (AGPL edition) | 3.1.2 | commit of the tag and its submodule commits in `adapters/o6-python/Dockerfile`, built from source (never the commercial PyPI wheel) | Python layer of its own over open62541 (master `7a932c1d`, after v1.5.10): not independent of `open62541` |
| `awcullen` | [awcullen/opcua](https://github.com/awcullen/opcua) | v1.5.0 | `github.com/awcullen/opcua` in `adapters/awcullen/go.mod` (origin commit checked by the Dockerfile) | independent, Go (its own engine; not a fork of gopcua/opcua) |

The pins live in the build files and are mirrored in
[versions.yaml](../versions.yaml); `scripts/check-versions.sh` keeps them in
step. The **Upstream** workflow (`.github/workflows/upstream.yml`, daily and on
demand) resolves the latest release of each stack (`scripts/latest-upstream.py`),
builds the adapters on those that are newer than the pin, runs the smoke and
cross-stack self-tests and reports pin versus latest in its job summary and in an
issue. It never changes a pin.

## Known deviations

[tests/known-bugs.tsv](../tests/known-bugs.tsv) has one line per deviation, with
the pair, the pinned version, the signature it must show and pinned evidence. A
case it explains is reported as `known-difference`, never as a pass. A signature
that does not match is a failure, and so is an entry that no longer reproduces,
except the entries marked `may-pass`, which depend on timing.

| Waiver | Stack | What happens | Specification |
|--------|-------|--------------|---------------|
| `async-opcua-null-session-nonce` | async-opcua 0.20.1 server | A None/None session of the open62541 client is refused: null ActivateSession nonce. [Evidence](https://github.com/FreeOpcUa/async-opcua/blob/4529aa373cb0a73eba872cce3ce5a7d04378db14/async-opcua-crypto/src/security_policy.rs#L179-L184) | OPC 10000-4 (v1.05) 5.7.3 ActivateSession |
| `async-opcua-null-session-nonce-o6-python` | async-opcua 0.20.1 server | The same with the o6-python client, whose open62541 core rejects the null nonce. [Evidence](https://github.com/FreeOpcUa/async-opcua/blob/4529aa373cb0a73eba872cce3ce5a7d04378db14/async-opcua-crypto/src/security_policy.rs#L179-L184) | OPC 10000-4 (v1.05) 5.7.3 ActivateSession |
| `asyncua-create-session-certificate-chain` | asyncua 3.0.1 server | A CreateSession whose clientCertificate is a chain (as the UA-.NETStandard client sends it) fails with BadInternalError: the channel takes the chain, CreateSession parses one certificate. [Evidence](https://github.com/FreeOpcUa/opcua-asyncio/blob/84cb627bd22d82a8a5807583bdd6888a01b00e34/asyncua/server/internal_session.py#L116-L119) | OPC 10000-6 (v1.05) 6.2.6 Certificate Chains |
| `node-opcua-renewal-old-token` | node-opcua 2.199.3 server | On a None channel responses keep the token of the request across a SecureChannel renewal (secured channels switch since 2.190.0); the open62541 subscription can stall. Depends on publish timing. [Evidence](https://github.com/node-opcua/node-opcua/blob/9ff3a7448d306c0589f2316b710c293c71a00999/packages/node-opcua-secure-channel/source/server/server_secure_channel_layer.ts#L1684-L1687) | OPC 10000-6 (v1.05) 6.7.4 |
| `node-opcua-renewal-old-token-o6-python` | node-opcua 2.199.3 server | The same with the o6-python client: its open62541 core drops the late response ("SecurityToken timed out"). Depends on publish timing. [Evidence](https://github.com/node-opcua/node-opcua/blob/9ff3a7448d306c0589f2316b710c293c71a00999/packages/node-opcua-secure-channel/source/server/server_secure_channel_layer.ts#L1684-L1687) | OPC 10000-6 (v1.05) 6.7.4 |
| `awcullen-percent-deadband` | awcullen 1.5.0 server | A percent deadband on a node without EURange is accepted Good and every change is reported; the server does not compute the band. [Evidence](https://github.com/awcullen/opcua/blob/e3c6e300c58bb8dd84d7fa7aff16237c65cb6b29/server/server_service_set.go) | OPC 10000-8 (v1.05) §7.2 PercentDeadband |
| `awcullen-event-whereclause-equals-oftype-only` | awcullen 1.5.0 server | The event-filter WhereClause evaluates only Equals and OfType; OfType combined with a severity bound (GreaterThanOrEqual) selects no event, so the client times out. [Evidence](https://github.com/awcullen/opcua/blob/e3c6e300c58bb8dd84d7fa7aff16237c65cb6b29/server/event_monitored_item.go) | OPC 10000-4 (v1.05) §7.4.4 ContentFilter |
| `awcullen-reverse-no-discovery` | awcullen 1.5.0 client | On a reverse (ReverseHello) connection the client serves no GetEndpoints, so `reverse.endpoints` is refused (exit 2) and a secured reverse read runs without `--trust-list` (the server certificate cannot be fetched to validate it there). Reverse read and subscribe work. [Evidence](https://github.com/awcullen/opcua/blob/e3c6e300c58bb8dd84d7fa7aff16237c65cb6b29/client/client.go) | OPC 10000-6 (v1.05) §7.1.3 ReverseHello |
| `awcullen-thumbprint-of-certificate-chain` | awcullen 1.5.0 server | A client that sends its certificate with its issuer in the OpenSecureChannel request (as the UA-.NETStandard client does) refuses the response: its ReceiverCertificateThumbprint is the hash of the whole chain instead of the client certificate. A client that sends its certificate alone connects. [Evidence](https://github.com/awcullen/opcua/blob/e3c6e300c58bb8dd84d7fa7aff16237c65cb6b29/server/server_secure_channel.go#L510-L513) | OPC 10000-6 (v1.05) §6.7.2.3 Security Header |
| `open62541-chain-leaf-compare` | open62541 v1.5.11 client | The client compares the CreateSession server certificate with the leaf byte for byte, so it refuses a server that sends its chain ([contract 16.3](CONTAINER_CONTRACT.md)). [Evidence](https://github.com/open62541/open62541/blob/0efcedd79fde32de822acac48d1fc38007cea9ea/src/client/ua_client_connect.c#L1694-L1698) | OPC 10000-6 (v1.05) 6.2.6 Certificate Chains |
| `open62541-reverse-discovery-without-none` | open62541 v1.5.11 client | On a reverse connection `endpoints` and `find-servers` stop with `BadIdentityTokenRejected` against a server without a None Endpoint: the client selects an Endpoint for its own SecurityPolicies (None only for discovery) before the service, and ignores a configured Endpoint there. [Evidence](https://github.com/open62541/open62541/blob/0efcedd79fde32de822acac48d1fc38007cea9ea/src/client/ua_client_connect.c#L1454-L1460) |
| `asyncua-percent-deadband` | asyncua 3.0.1 server | A percent deadband on a node without EURange is accepted ([adapter README](../adapters/asyncua/README.md)). [Evidence](https://github.com/FreeOpcUa/opcua-asyncio/blob/84cb627bd22d82a8a5807583bdd6888a01b00e34/asyncua/server/monitored_item_service.py#L352-L354) | OPC 10000-8 (v1.05) 7.2 PercentDeadband |
| `asyncua-no-history-update` | asyncua 3.0.1 server | HistoryUpdate is refused: the server has no handler for it ([adapter README](../adapters/asyncua/README.md)). [Evidence](https://github.com/FreeOpcUa/opcua-asyncio/blob/84cb627bd22d82a8a5807583bdd6888a01b00e34/asyncua/server/uaprocessor.py#L660-L662) | |
| `milo-history-release` | milo 1.2.1 server | A released history continuation point stays valid: the adapter checks a set of released points that it never fills, because the HistoryRead handler does not see the release. An adapter defect, not one of Milo. [Evidence](https://github.com/otfabric/opcua-interop/blob/a40bdc22fd45412ef9ddf1eeb435c5dbb4e80ce8/adapters/milo/src/main/java/io/otfabric/opcuainterop/InteropNamespace.java#L831-L843) |
| `asyncua-history-no-continuation` | asyncua 3.0.1 server | NumValuesPerNode cuts the result without a continuation point: the rest of the samples cannot be read. The history storage only returns a point for its own response limit. [Evidence](https://github.com/FreeOpcUa/opcua-asyncio/blob/84cb627bd22d82a8a5807583bdd6888a01b00e34/asyncua/server/history.py#L197-L203) |
| `open62541-event-fields` | open62541 1.5.11 client | The event-subscribe of the adapter prints strings and numbers only: EventId, EventType, Message and Time come out as null with every server (docs/CONTAINER_CONTRACT.md asks for them). An adapter defect. [Evidence](https://github.com/otfabric/opcua-interop/blob/a40bdc22fd45412ef9ddf1eeb435c5dbb4e80ce8/adapters/open62541/src/client.c#L3029-L3075) |

Each adapter README lists the deviations of its stack found by its consumers.

The Milo client spells status names with an underscore (`Bad_UserAccessDenied`), as
Milo does; the others have none (`BadUserAccessDenied`). The numeric `code` is the
same. The cases compare `serviceResult.name` without the underscore.

## Cross-stack matrix

`make interop` runs every client against every server for the cases of
[tests/cases.tsv](../tests/cases.tsv), with the secured channels of
[tests/secure-cases.tsv](../tests/secure-cases.tsv), and the `codec` documents of
[tests/codec-cases.tsv](../tests/codec-cases.tsv) between the stacks that declare
them. What a pair cannot do by its capabilities is reported as `unsupported`,
never as a pass. Each CI run uploads the result as `results.json`.

## Consumer integration

```
opcua-interop
    ├── deterministic reference servers
    ├── reference client commands
    ├── shared fixtures
    └── container lifecycle

go-opcua
    ├── starts selected compat container
    ├── runs Go client/server tests
    ├── evaluates results
    ├── owns regressions
    └── publishes compatibility claims
```

Test directions:

| Direction | Owner |
|---|---|
| Go client → open62541 server | go-opcua |
| Go client → Milo server | go-opcua |
| Go client → UA-.NETStandard server | go-opcua |
| open62541 client → Go server | go-opcua |
| Milo client → Go server | go-opcua |
| Go client → async-opcua server | go-opcua |
| async-opcua client → Go server | go-opcua |
| UA-.NETStandard client → Go server | go-opcua |
| Go client → node-opcua server | go-opcua |
| node-opcua client → Go server | go-opcua |
| Go client → opcua-asyncio server | go-opcua |
| opcua-asyncio client → Go server | go-opcua |
| Go client → o6-python server | go-opcua |
| o6-python client → Go server | go-opcua |
| Go GDS pull client → UA-.NETStandard GDS (`dotnet-gds`) | go-opcua |

## Versioning

| Version type | Location |
|---|---|
| Repository release | Git tag and image tag, e.g. **`v0.29.1`** |
| Adapter capabilities version | `print-capabilities` → `adapter.version`, the same for every adapter (must match the tag) |
| Upstream stack version | Image label and `print-capabilities` → `stack.version` |
| Fixture schema version | `schemaVersion` field in every fixture |

The released tags are on the [releases](https://github.com/otfabric/opcua-interop/releases)
page; what each one changed is in [`RELEASE.md`](../RELEASE.md). Every change to the
adapter surface gets a new tag; published tags are not moved. Release notes and the release procedure: [`RELEASE.md`](../RELEASE.md).

## Security verification

The test PKI (`certs/test-pki/`) landed in v0.1.1; Basic256Sha256 / username verification
completed in v0.2.0; Aes128 / Aes256 profiles followed in v0.2.1; SecureChannel renewal
(`--channel-lifetime-ms`) is exercised cross-stack as of v0.6.0. v0.7.0 moves the
open62541 adapter to the OpenSSL crypto backend and adds the ECC security policies.

**What is implemented and verified:**

The lines that name go-opcua are scenarios that go-opcua's interop suite runs against
these images. Whether go-opcua is compatible is go-opcua's claim, with its evidence in
its own [`INTEROP.md`](https://github.com/otfabric/go-opcua/blob/main/INTEROP.md): the
consumer owns the compatibility claims of a library (REQUIREMENTS.md R1).

- Full test PKI with CA, seventeen identities (including go-server and, since v0.9.0, the async-opcua, dotnet, node-opcua and asyncua server / client pairs; since v0.24.0 the o6-python pair), and OPC UA PKI directory layout
- Server `--certificate`, `--private-key`, `--pki-dir` flags on all adapters
- Secure endpoint advertisement driven by fixture `securityProfiles`
- Trust list validation via open62541 `UA_ServerConfig_setDefaultWithSecurityPolicies`
- Trust list validation via Milo `FileBasedTrustListManager` + `DefaultServerCertificateValidator`
- node-opcua (v0.9.0): trust by the CA in `<pki-dir>/trusted/certs` with its CRL; RSA profiles and UserName tokens, no ECC in the adapter
- async-opcua (v0.9.0): the stack trusts exact certificates only, so the server trusts the certificates listed in `<pki-dir>/trusted/certs` and the client checks the server certificate against `--trust-list` itself (exact match or issued by a listed CA); RSA profiles and UserName tokens verified in both directions against go-opcua, ECC not available in async-opcua 0.20.1
- UA-.NETStandard (v0.9.0): trust list validation via the stack's directory certificate stores (`--pki-dir`
  `trusted/` / `issuers/`, rejected certificates under `rejected/`)
- opcua-asyncio (v0.9.0): trust list validation with the stack's `TrustStore` / `CertificateValidator`
  (`--pki-dir` `trusted/` anchors, `issuers/` only to complete a chain, CRLs, rejected certificates under
  `rejected/`); the adapter loads the test PKI's `*.crt` / `*.crl` files itself, which the stack skips
- Username/password authentication on both None/None and secure endpoints
- Basic256Sha256 / Sign — all four directions: go-opcua client ↔ adapter servers; adapter clients ↔ go-opcua server
- Basic256Sha256 / SignAndEncrypt — all four directions
- Aes128_Sha256_RsaOaep / SignAndEncrypt — all four directions
- Aes256_Sha256_RsaPss / SignAndEncrypt — all four directions
- Untrusted certificate rejection — go-opcua client vs. all adapter servers
- Username valid/invalid — all four directions (go-opcua client ↔ adapter servers; adapter clients ↔ go-opcua server)
- OpenSecureChannel with asymmetric encryption from the adapter clients to a go-opcua server (Part 6 §6.7.4); the conformance fix this scenario found was in go-opcua
- open62541 client `UA_ExtensionObject_setValueCopy` argument-order fix (data first, type second)
- ECC (open62541 ↔ open62541, verified by `make smoke`): `ECC_nistP256`, `ECC_nistP384`,
  `ECC_brainpoolP256r1`, `ECC_brainpoolP384r1`, `ECC_curve25519`, `ECC_curve448`,
  `ECC_nistP256_AesGcm`, `ECC_nistP256_ChaChaPoly` — SecureChannel, username/password as
  EccEncryptedSecret, wrong password and untrusted certificate rejected. The server takes
  the ECC certificates from `--ecc-dir`; ECC endpoints are opt-in, so servers started
  without it advertise exactly the RSA endpoints of v0.6.0
- The open62541 client sends the certificate's SAN URI as its ApplicationUri (an
  open62541 server rejects a mismatch with `BadCertificateUriInvalid`); override with
  `--application-uri`

**Test PKI runtime note:** PKI directories must be writable at container runtime because rejected certificates may be quarantined. The go-opcua test harness copies the PKI tree to a writable temporary directory before mounting it.
