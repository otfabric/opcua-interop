# Capabilities

What each adapter can do. `print-capabilities` is the source: a consumer reads the
image, not this page. A feature is declared only when the self-tests exercise it
for that adapter, or the image's own unit tests do; what a stack lacks is declared
absent and refused with exit code 2, never faked.

```sh
docker run --rm ghcr.io/otfabric/opcua-interop-<adapter>:<tag> print-capabilities
```

Section numbers are those of [CONTAINER_CONTRACT.md](CONTAINER_CONTRACT.md).

## Reference stacks

| Adapter | Language | Stack | Why included |
|---|---|---|---|
| open62541 | C | open62541 v1.5.11 (OpenSSL crypto backend, mDNS via mdnsd, PubSub with MQTT and SKS) | Native/embedded diversity, OPC UA Binary, certified example-server history |
| Eclipse Milo | Java | Eclipse Milo v1.2.1 (+ `milo-encoding-json`, `milo-encoding-xml`) | JVM/enterprise diversity, independent serialization and security code paths |
| async-opcua | Rust | async-opcua 0.20.1 (crates.io, RustCrypto) | Memory-safe Rust stack, independent encoder/decoder and crypto (no OpenSSL); see [`adapters/async-opcua/README.md`](../adapters/async-opcua/README.md) |
| UA-.NETStandard (`dotnet`) | C# | OPC Foundation UA-.NETStandard 2.0.4 (NuGet `OPCFoundation.NetStandard.Opc.Ua.*`) on .NET 10 | The OPC Foundation reference implementation, the stack most commercial servers and clients build on |
| node-opcua | TypeScript | node-opcua 2.199.3 (npm, Node.js 24 / OpenSSL) | JavaScript ecosystem stack, independent encoder/decoder and session/subscription engine; see [`adapters/node-opcua/README.md`](../adapters/node-opcua/README.md) |
| opcua-asyncio (`asyncua`) | Python | opcua-asyncio 3.0.1 (PyPI `asyncua`, `cryptography`) on CPython 3.15 | The most used Python stack, independent encoder/decoder and security code; see [`adapters/asyncua/README.md`](../adapters/asyncua/README.md) |
| o6-python (`o6-python`) | Python | o6-python 3.1.2 (o6 Automation GmbH), AGPL edition built from [source](https://github.com/o6-automation/o6-python-agpl), on CPython 3.15; its protocol core is a bundled open62541 (master `7a932c1d`, after v1.5.10) with OpenSSL | A Python API with its own address-space, access-control and subscription layer over open62541; the only reference that serves push certificate management, reverse connect and X.509 user tokens from Python. Not an independent engine from open62541; AGPL-3.0-or-later image. See [`adapters/o6-python/README.md`](../adapters/o6-python/README.md) |
| awcullen (`awcullen`) | Go | awcullen/opcua v1.5.0 (MIT), built with the Go toolchain; its own secure-channel, session, subscription and address-space code | An independent Go OPC UA stack, not a fork of gopcua/opcua or another stack here. Client and server over opc.tcp (RSA policies only), X.509 user tokens, reverse connect, read-only history of data and events. See [`adapters/awcullen/README.md`](../adapters/awcullen/README.md) |
| UA-.NETStandard GDS (`dotnet-gds`) | C# | OPC Foundation UA-.NETStandard 2.0.4 with `Opc.Ua.Gds.Server` / `Opc.Ua.Gds.Client` on .NET 10 | The reference Global Discovery Server and GDS client (Part 12 pull model, §16); a separate image (the GDS packages had no 2.0.x release until v0.14.0) |

Feature support differs per stack and is declared by `print-capabilities`:

| Feature | open62541 | Eclipse Milo | async-opcua | UA-.NETStandard | node-opcua | opcua-asyncio | o6-python | awcullen |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| DataChangeFilter (absolute / percent deadband, trigger) — client and server | ✓ | ✓ | ✓ | ✓ | ✓ | client ✓; server absolute deadband / trigger ✓ (since asyncua 2.2.0), percent — (accepted but not applied) | client ✓; server absolute deadband / trigger ✓, percent on AnalogItems with EURange ✓ (adapter 0.29.0) | client ✓; server absolute deadband / trigger ✓, percent — (accepted but not applied) |
| Reverse connect (server `--reverse-connect`, client `--reverse-listen`) | ✓ | — (no ReverseHello in Milo 1.2.1) | ✓ | — (not wired in the adapter) | ✓ | server ✓ (asyncua 3.0.1); client — (not wired in the adapter) | ✓ | ✓ |
| ECC security policies | ✓ | `ECC_nistP256_AesGcm`, `ECC_nistP256_ChaChaPoly` (Milo 1.2.1 has the policies that name their cipher, not those of 1.05; the two are those of the fixture) | — (none in async-opcua 0.20.1) | — (2.0.4 refuses the test PKI's ECC certificates issued by the RSA CA) | — (experimental in node-opcua 2.199.3, not offered by the adapter) | — (RSA policies only) | — (not configured by the adapter) | — (none in awcullen/opcua v1.5.0) |
| LDS server (`--lds`), mDNS | ✓ | — (Milo answers `Bad_ServiceUnsupported`) | — (stubs answer `BadServiceUnsupported`) | — (not an LDS) | — (the stack's LDS is a separate server, not run) | — (not an LDS) | — (not wired into the adapter) | — (not wired into the adapter) |
| `--register-with`, `register-server`, `find-servers-on-network` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — |
| AddNodes / DeleteNodes served (`node-management`) | ✓ | — | ✓ | ✓ | — (`BadServiceUnsupported`) | — (`BadUserAccessDenied`) | ✓ | — (`BadServiceUnsupported`) |
| `codec` JSON (OPC UA 1.05) | ✓ compact | ✓ compact + verbose | — (the stack's JSON is the 1.04 `Type` / `Body` form) | ✓ compact + verbose | — (not wired into the adapter) | — (not wired into the adapter) | — (not wired into the adapter) | — |
| `codec` XML | ✓ (no DataValue / DiagnosticInfo / matrices) | ✓ | — (the stack's Variant XML is the NodeSet2 value form, without the Part 6 `<Value>` element) | ✓ (decodes namespace-qualified documents only) | — (no Part 6 XML Variant encoding) | — (not wired into the adapter) | — (not wired into the adapter) | — |
| PubSub (Part 14): UDP / MQTT, UADP / JSON, security, SKS, information model (v0.8.0) | ✓ | — (no PubSub in Milo 1.2.1) | — (no PubSub in async-opcua 0.20.1) | ✓ (v0.10.0) UDP / MQTT, UADP / JSON, static keys, chunking, discovery; no SKS, no information model | — (no open-source PubSub) | — (not wired into the adapter) | — (`o6.pubsub` not wired into the adapter) | — (no PubSub) |
| `codec pubsub-*` (UADP / JSON NetworkMessages) | ✓ | — | — | ✓ (v0.10.0) | — | — | — | — |

## 13. `print-capabilities`

Schema: `schemas/capabilities.schema.json`. Consumers gate tests on:

| Field | Meaning |
|-------|---------|
| `adapter.version` | the release, e.g. `0.29.1` (the same for every adapter) |
| `clientOperations` | the `client` subcommands the image has |
| `clientFeatures` | optional client-side features (strings below) |
| `serverFeatures` | optional server-side features (strings below) |
| `securityProfiles` | `{policy, mode}` pairs usable on both the client and the server side |
| `codec` | `{formats, jsonVersion, jsonModes, xmlEncodeUnsupported, xmlDecodeUnsupported}` |
| `pubsub` | PubSub (Part 14) support, §14.11. Milo: `{"supported": false, …}` with empty lists |
| `upstream` | only in an image of OT Fabric's own stack: `{name, version, revision, independentEngine}`, with `independentEngine` false. It is not a reference: `own/go-opcua/README.md`, which also says what it leaves out of this contract |

| Feature string | In | open62541 | Milo | async-opcua | UA-.NETStandard | node-opcua | asyncua | o6-python | awcullen | Meaning |
|----------------|----|:---------:|:----:|:-----------:|:---------------:|:----------:|:-------:|:-------:|:---:|---------|
| `channel-lifetime` | client | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | `--channel-lifetime-ms` |
| `deadband` | client | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | `subscribe --deadband-absolute/--deadband-percent/--trigger` |
| `reverse-listen` | client | ✓ | — | ✓ | — | ✓ | — | ✓ | ✓ | `--reverse-listen` |
| `ecc-security` | client, server | ✓ | — | — | — | — | — | — | — | ECC SecurityPolicies (`securityProfiles` lists them) |
| `x509-user-token` | client, server | — | — | — | ✓ | — | — | ✓ | ✓ | an X.509 user token, `--user-certificate` / `--user-private-key`. Declared by the own stack (`own/go-opcua/README.md`), since adapter 0.24.0 by o6-python (the server checks the user certificate against its trust list) and since adapter 0.26.0 by UA-.NETStandard (the server, with `--certificate` / `--private-key`, offers an X.509 user token policy and checks the user certificate against a Users trust list filled from `--pki-dir`, never auto-accepted; the client signs the token with the key of `--user-private-key`), so the own stack is exercised against both in both directions |
| `ecc-user-token` | client, server | ✓ | — | — | — | — | — | — | — | UserName token over an ECC endpoint (EccEncryptedSecret) |
| `application-uri` | client | ✓ | — | ✓ | ✓ | ✓ | ✓ | ✓ | — | `--application-uri`, ApplicationUri from the certificate |
| `register-server2` | client | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | `register-server` can call RegisterServer2 |
| `codec-json`, `codec-xml` | client | ✓ | ✓ | — | ✓ | — | — | — | — | `codec` formats |
| `codec-json-verbose` | client | — | ✓ | — | ✓ | — | — | — | — | `codec --json-mode verbose` |
| `codec-pubsub` | client | ✓ | — | — | ✓ | — | — | — | — | `codec pubsub-{uadp,json}-{encode,decode}` (§14.9) |
| `deadband` | server | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | DataChangeFilter absolute deadband / trigger honoured |
| `percent-deadband` | server | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ | — | percent deadband on AnalogItems with EURange (`Analog.*`) |
| `reverse-connect` | server | ✓ | — | ✓ | — | ✓ | ✓ | ✓ | ✓ | `--reverse-connect` |
| `no-none-endpoint` | server | ✓ | — | — | — | — | — | — | — | `--no-none-endpoint`: no None endpoint; a None SecureChannel serves the discovery services only (Part 4 §5.5.1) |
| `lds` | server | ✓ | — | — | — | — | — | — | — | `--lds` |
| `mdns` | server | ✓ | — | — | — | — | — | — | — | `--mdns-name`, FindServersOnNetwork |
| `register-with` | server | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | `--register-with` |
| `node-management` | server | ✓ | — | ✓ | ✓ | — | — | ✓ | — | AddNodes / DeleteNodes served |
| `pubsub` | server | ✓ | — | — | ✓ | — | — | — | — | `--pubsub-config` (§14); open62541 also the PubSub information model and SKS, UA-.NETStandard static keys only and the `Status` / `State` of its components (`pubsub.componentStatus`, §14.13) |
| `transport-wss` | client, server | — | — | — | ✓ | — | — | — | — | `--endpoint opc.wss://…` (§9); server `--wss-port` (§11) |
| `transport-https` | client, server | — | — | — | ✓ | — | — | — | — | `--endpoint opc.https://…` (§9); server `--https-port` (§11) |
| `transport-wss-json` | client | — | — | — | ✓ | — | — | — | — | `--endpoint opc.wss://… --transport-encoding json`: the wss-uajson endpoint (§9) |
| `transport-https-json` | client | — | — | — | ✓ | — | — | — | — | `--endpoint opc.https://… --transport-encoding json`: the https-uajson endpoint (§9) |
| `verify-server-endpoints` | client | — | — | — | ✓ | — | — | — | — | `--verify-server-endpoints` (adapter 0.26.0): the stack compares the GetEndpoints list with the serverEndpoints of CreateSession (Part 4 §5.7.2.2, contract §9); scenarios `verify-endpoints.*` |
| `history-data` | client | — | ✓ | — | — | — | — | — | ✓ | `history-read --modified` / `--at-time` / `--aggregate` and the operation `history-update-data` (adapter 0.29.0). The other stacks have these services too; their adapters do not expose them yet |
| `transfer-recovery` | client | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ | `transfer-subscriptions --republish-available` / `--notifications` (adapter 0.29.0): Republish of the available messages, then Publish, in the session that took the subscription over (contract §1). o6-python: the binding has no TransferSubscriptions or Republish call |
| `push-management` | server | ✓ | — | — | ✓ | ✓ | — | ✓ | — | ServerConfiguration push certificate management (Part 12 §7, §15) with `--certificate` / `--private-key` / `--pki-dir`; fixture users get the well-known roles of their `roles` (SecurityAdmin) |
| `gds-pull` | server | — | — | — | — | — | — | — | — | `dotnet-gds` only (§16): the server is a Global Discovery Server (Directory, DefaultApplicationGroup, pull certificate management) |
| `push-groups` | client | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | — | `push --group`, `--certificate-type-id` (adapter 0.15.0, §1 "push flags") |
| `push-certificates` | client | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | — | `push --get-certificates`, `--create-self-signed`, `--delete-certificate`, `--update-certificate` (PEM / PFX key), `--reset-to-defaults`, `--cancel` (adapter 0.15.0) |
| `push-transaction-diagnostics` | client | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | — | `push --transaction-diagnostics` (adapter 0.15.0) |
| `structured-values` | client | ✓ | ✓ | — | ✓ | ✓ | ✓ | — | ✓ | `structure` of an ExtensionObject, the fields the stack decoded (contract §7.1, adapter 0.21.0). async-opcua: the stack's decoded objects cannot be enumerated |
| `alarms-branches` | server | — | — | — | — | ✓ | — | — | — | the alarm fixture's `s=Alarms.Clear`: condition branches (docs/FIXTURES.md "Alarms", adapter 0.15.0) |
| `alarms-audible` | server | — | — | — | — | ✓ | — | — | — | InteropAlarm has AudibleEnabled / AudibleSound (AudioVariableType with ListId; adapter 0.15.0) |
| `alarms` | server | ✓ (experimental) | — | — | ✓ | ✓ | — | — | — | the Alarms & Conditions fixture (`s=Alarms.*`, docs/FIXTURES.md "Alarms"); Acknowledge / Confirm / AddComment / Enable / Disable / ConditionRefresh by the stack's own handlers (ConditionRefresh2 too, not exercised by `alarms`) |
| `alarms-105` | server | — | — | — | ✓ | — | — | — | — | adapter 0.15.0: the Part 9 1.05 extension of the Alarms fixture (`s=Alarms.ExtAlarm`, `s=Alarms.Dialog`, `s=Alarms.Group`, docs/FIXTURES.md "Alarms (1.05)"): Suppress / Silence / OutOfService / Latched / Shelving state methods, a dialog, condition branches, an alarm group and AudibleSound |
| `auditing` | server | — | — | — | ✓ | — | — | — | — | adapter 0.15.0: `--auditing` (§11) turns the server's auditing on: audit events (AuditCondition*EventType of the alarm methods among them) reach event monitored items of SignAndEncrypt sessions |
| `pubsub-multicast-loopback` | server | — | — | — | ✓ | — | — | — | — | adapter 0.15.0: the PubSub runtime (§14) loops its own UDP multicast back to the host (IP_MULTICAST_LOOP), so a subscriber on the same host (e.g. `--network host`) receives the publisher's multicast |
| `history-events` | server | — | — | — | ✓ | — | ✓ | — | ✓ | adapter 0.17.0: the event history fixture `s=History.Events` (§17, docs/FIXTURES.md "History (events)"): HistoryRead with ReadEventDetails of the five seeded events, SelectClauses, WhereClause and continuation points |
| `history-events-update` | server | — | — | — | ✓ | — | — | — | — | adapter 0.17.0: HistoryUpdate of `s=History.Events` with UpdateEventDetails (insert / replace / update) and DeleteEventDetails, and the method `s=History.ResetEvents` (§17) |

The image of OT Fabric's own stack is no column here. It declares `pubsub`, `push-management`,
`gds-pull`, `codec-pubsub` and the `push-*` features among others, each exercised against
the references by `make -f own/go-opcua/Makefile check`. What go-opcua lacks or the
contract does not test stays undeclared, with file and line in
`own/go-opcua/README.md` "Left out" and "What it cannot do": AMQP and Ethernet PubSub
(no fixture, no reference), PublishedEvents, Part 14 layout discovery, MQTT 3.1, a GDS
that pushes by itself.

`transports` in `print-capabilities` lists the endpoint schemes the adapter
dials and serves: `["opc.tcp"]`, UA-.NETStandard (adapter 0.11.0)
`["opc.tcp", "opc.https", "opc.wss"]`. open62541 1.5.11 has no WebSocket or
HTTPS transport (the libwebsockets provider `UA_ENABLE_LWS` is on master
only), and Milo (1.2.1 removed its unpublished incubating transports),
async-opcua, node-opcua, asyncua, o6-python and awcullen implement `opc.tcp` only.

The `alarms` client operation (§1 `alarms` flags) is in `clientOperations` of
the first six adapters since adapter 0.12.0 (not o6-python); `push`, `query`, `gds-pull`,
`history-read-events` and `history-update-events` are in those of the
adapters below:

| Client operation | open62541 | Milo | async-opcua | UA-.NETStandard | node-opcua | asyncua | o6-python | awcullen |
|------------------|:---------:|:----:|:-----------:|:---------------:|:----------:|:-------:|:---------:|:---:|
| `alarms` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ |
| `push` (adapter 0.13.0, §15; the others since 0.15.0) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | — |
| `query` (adapter 0.15.0) | — | — | ✓ | — | ✓ | — | — | — |
| `gds-pull` (§16; `dotnet-gds` since adapter 0.14.0, the others since 0.15.0) | ✓ | ✓ | ✓ | ✓ (`dotnet-gds` ✓) | — | ✓ | — | — |
| `history-read-events` (adapter 0.17.0, §17) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ |
| `history-update-data` (adapter 0.29.0) | — | ✓ | — | — | — | — | — | ✓ |
| `history-update-events` (adapter 0.17.0, §17) | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | — | ✓ |

**Alarm servers** (all three give `success: true` for
`alarms --node i=2253 --condition-name InteropAlarm --acknowledge --confirm --add-comment`
from every adapter client, after `s=Alarms.Reset`):

| | UA-.NETStandard 2.0.4 | node-opcua 2.199.3 | open62541 1.5.11 |
|---|---|---|---|
| Condition | AlarmConditionType `s=Alarms.InteropAlarm`, ConfirmedState | AlarmConditionType `s=Alarms.InteropAlarm`, ConfirmedState | AlarmConditionType `s=Alarms.InteropAlarm`, ConfirmedState (always added by the stack) |
| Server → Alarms.Source | HasNotifier (root notifier) | HasEventSource (node-opcua rejects a condition source that is only a HasNotifier target) | HasNotifier |
| RefreshStart / RefreshEnd | also on `--node s=Alarms.Source` | only on the Server object (`--node i=2253`): on `s=Alarms.Source` the condition is refreshed but no RefreshEnd arrives (exit 7) | as node-opcua |
| Repeated Acknowledge (stale EventId) | `BadConditionBranchAlreadyAcked` | `BadEventIdUnknown` | `BadEventIdUnknown` |
| Message after an action | unchanged (`interop-alarm`) | `The alarm was acknowledged`, … | `The alarm was acknowledged`, `The alarm was confirmed`, `A comment was added` |
| Time | new Time on every event | Time of the condition, not updated by the methods | not updated by Acknowledge; the Confirm event has the null DateTime (`time: null`) |

All three set Comment to the Acknowledge / Confirm comment. open62541 runs the
alarm fixture only because the image enables
`UA_ENABLE_SUBSCRIPTIONS_ALARMS_CONDITIONS` (experimental in 1.5.11, full
namespace zero). v1.5.11's `checkConditionRefreshArguments` accepts the
IntegerId SubscriptionId of ConditionRefresh(2) itself; up to v1.5.9 the adapter
patched it (unpatched ConditionRefresh returned `BadInvalidArgument`). Eclipse Milo has a
Conditions runtime since 1.2.0 (`opc-ua-sdk/sdk-server/.../server/conditions`),
which its server fixture does not use yet; asyncua 3.0.1 replays registered conditions on ConditionRefresh
(`asyncua/server/subscription_service.py`) but has no Acknowledge / Confirm /
AddComment / Enable / Disable handlers; an async-opcua server fixture was not
attempted. Those three servers do not declare `alarms`. On all three alarm
servers Disable / Enable answer Good and then `BadConditionAlreadyDisabled` /
`BadConditionAlreadyEnabled`; a disabled condition is not refreshed
(`conditions: []`); `s=Alarms.Reset` re-enables it.
Milo's client spells status names with an underscore (`Bad_EventIdUnknown`), as
in all its results; compare `code`.


Eclipse Milo 1.2.1 has no ReverseHello in its transports
(`opc-ua-stack/stack-core/.../channel/messages/MessageType.java` knows only
Hello / Acknowledge / Error) and its server answers RegisterServer, RegisterServer2
and FindServersOnNetwork with `Bad_ServiceUnsupported`
(`opc-ua-sdk/sdk-server/.../servicesets/impl/DefaultDiscoveryServiceSet.java`).
It has no PubSub implementation either (§14.12). It has the ECC and RSA-DH
security policies that name their cipher since 1.2.0; the adapter offers the RSA
policies and, since adapter 0.29.0, `ECC_nistP256_AesGcm` and `ECC_nistP256_ChaChaPoly`.

async-opcua 0.20.1 (added in adapter 0.9.0) implements no ECC
`SecurityPolicy` (`async-opcua-crypto/src/security_policy.rs` ends at
`Aes256Sha256RsaPss`), its server answers FindServersOnNetwork,
RegisterServer and RegisterServer2 with `BadServiceUnsupported`
(`docs/compatibility.md`: "stub"), and it has no PubSub; the adapter refuses
`--lds`, `--mdns-name` and `--pubsub-config` (exit 2) and ignores `--ecc-dir`
with a warning. Its JSON encoding of a Variant is the 1.04 form
(`{"Type":…,"Body":…}`), not the 1.05 encoding of `codec`, and its XML
encoding of a Variant is the NodeSet2 value form (`<Int32>5</Int32>` directly
inside `<Variant>`, without the Part 6 §5.3.1.17 `<Value>` element), so the
adapter has no `codec` operation (exit 2, not listed in `clientOperations`). Trust is by exact certificate: the server
trusts the certificates in `<pki-dir>/trusted/certs` (a client certificate
that is only signed by a listed CA is rejected); the client validates the
server certificate against `--trust-list` itself (exact match or issued by a
listed certificate). See `adapters/async-opcua/README.md` for the stack deviations the
go-opcua suite found.

OPC Foundation UA-.NETStandard 2.0.4 (adapter name `dotnet`, added in adapter
0.9.0) is the only adapter besides Milo with the Verbose JSON form: its `codec`
encodes and decodes JSON (compact and verbose) and XML (see the codec table
above), and its server serves AddNodes / DeleteNodes. The adapter does not wire
the stack's ReverseConnectManager (`--reverse-listen` and `--reverse-connect`
exit 2), and 2.0.4 does not accept the test PKI's RSA-CA-signed ECC
certificates, so no `ecc-security` is declared and `--ecc-dir` is ignored with a
warning. Its server runs no LDS or mDNS (`--lds`, `--mdns-name` and
`--mdns-capability` exit 2); since adapter 0.10.0 it runs PubSub on the stack's
Opc.Ua.PubSub runtime (§14.13). The test PKI is copied into
the stack's directory stores (own / trusted / issuer / rejected, DER);
SHA-1-signed certificates are rejected. Since adapter 0.26.0 (UA-.NETStandard 2.0.3) its
user token types are Anonymous, UserName and X509: a server with `--certificate` /
`--private-key` adds an X.509 user token policy and registers the stack's
`X509Authenticator` on the Users trust list (`trustedUser` / `issuerUser`, filled from
`<pki-dir>/trusted` and `<pki-dir>/issuers`); an X.509 user is authenticated with no fixture
roles. See "Reference stacks" above and [COMPATIBILITY.md](COMPATIBILITY.md) for
the stack deviations the go-opcua suite found.

node-opcua 2.199.3 (added in adapter 0.9.0) has the NIST P-256 and P-384 ECC policies as
experimental (`node-opcua-secure-channel/source/security_policy.ts`); the adapter
offers the RSA policies only (`--ecc-dir` is ignored with a warning, an `ECC_*` client policy is an input
error). Its `OPCUAServer` answers AddNodes / DeleteNodes with
`BadServiceUnsupported` (no `node-management`) and RegisterServer /
RegisterServer2 / FindServersOnNetwork with a service fault; node-opcua ships
the LDS as a separate server (`OPCUADiscoveryServer`, without the fixture
address space) that the adapter does not run, so `--lds`, `--mdns-name` and
`--mdns-capability` are refused (exit 2). It has no open-source PubSub
(`--pubsub-config` → exit 2, `pubsub.supported: false`). The adapter has no
`codec` operation yet (exit 2, not listed in `clientOperations`): node-opcua
has an OPC UA 1.05 JSON encoder (`node-opcua-json`) but no Part 6 XML
encoding of Variants, and the JSON half is not wired into the adapter. Trust is by the
CA of `<pki-dir>/trusted/certs` with its CRL, as for open62541 and Milo. See
`adapters/node-opcua/README.md` for the stack deviations the go-opcua suite found.

opcua-asyncio (PyPI `asyncua` 3.0.1, adapter name `asyncua`, added in adapter
0.9.0) declares `channel-lifetime`, `deadband`, `application-uri`,
`register-server2` and (since adapter 0.15.0) `push-groups`,
`push-certificates` and `push-transaction-diagnostics` on the client side, and
`register-with`, `history-events` and (since adapter 0.25.0) `deadband` and
`reverse-connect` on the server side. It has no ECC `SecurityPolicy`, no LDS /
mDNS server and no PubSub, and its reverse connect client is not wired: the
client refuses `ECC_*` policies and `--reverse-listen` (exit 2), the server
refuses `--lds`, `--mdns-name`, `--mdns-capability` and `--pubsub-config`
(exit 2), and AddNodes / DeleteNodes are not served (`BadUserAccessDenied`).
The adapter has no `codec` operation (exit 2, not listed in
`clientOperations`). The server does not declare `percent-deadband`: asyncua
accepts a percent deadband (also without EURange) without applying it; asyncua
2.1.0 also compared an absolute deadband with the previous sample instead of
the last reported value, which 2.2.0 fixed. Trust:
`<pki-dir>/trusted/certs` are the anchors, `issuers/certs` only completes a
chain, CRLs of `trusted/crl` and `issuers/crl` are honoured; the client checks
the server certificate against `--trust-list` with the stack's
`CertificateValidator`. See `adapters/asyncua/README.md` for the stack deviations the
go-opcua suite found.

o6-python (o6 3.1.2, AGPL edition, adapter name `o6-python`, added in adapter
0.24.0) declares `channel-lifetime`, `deadband`, `reverse-listen`,
`application-uri`, `register-server2` and `x509-user-token` on the client side
and `deadband`, `reverse-connect`, `register-with`, `node-management`,
`push-management` and `x509-user-token` on the server side. Its user token types
are Anonymous, UserName and X509. o6 runs open62541 underneath, so what the
server does on the wire is mostly open62541's (a development commit of its
master); the adapter builds the address space, users, roles and methods with
o6's Python API. Refused (exit 2): `--lds`, `--mdns-name`,
`--mdns-capability`, `--pubsub-config`, `--https-port`, `--wss-port`,
`--auditing`; the client operations `codec`, `republish`,
`transfer-subscriptions`, `history-read-events`, `history-update-events`,
`alarms`, `push`, `gds-pull` and `query` (o6 3.1.2 has no client for push or
GDS, no Republish / TransferSubscriptions call, and the rest is not wired).
`--ecc-dir` is ignored with a warning: the adapter configures RSA policies only.
Push management (Part 12 §7.10, §15) is open62541's ServerConfiguration
(`Server.enablePushManagement`), with SecurityAdmin given to the fixture's
`gds-admin` on SignAndEncrypt sessions. See
[`adapters/o6-python/README.md`](../adapters/o6-python/README.md).

awcullen (awcullen/opcua v1.5.0, adapter name `awcullen`, added in adapter
0.28.0) is an independent Go engine. On the client side it declares
`channel-lifetime`, `deadband`, `reverse-listen`, `structured-values` and
`x509-user-token`; on the server side `deadband`, `history-events` (read only —
no HistoryUpdate), `reverse-connect` and `x509-user-token`. Its user token types
are Anonymous, UserName and X509; its security profiles are the RSA policies
(None; Basic256Sha256 Sign and SignAndEncrypt; Aes128_Sha256_RsaOaep and
Aes256_Sha256_RsaPss SignAndEncrypt) — no ECC. Refused (exit 2): on the client
`codec`, `push`, `gds-pull`, `query`, `find-servers-on-network`,
`register-server`, `--application-uri`, opc.https / opc.wss, the ECC policies and
ECC user tokens, and `endpoints` or `--trust-list` over a reverse connection
(the stack serves no discovery there); on the server AddNodes / DeleteNodes
(`BadServiceUnsupported`), HistoryUpdate, `--lds` / mDNS, `--pubsub-config`,
`--https-port` / `--wss-port`, push management and GDS. The server does not
declare `percent-deadband` (it accepts a percent deadband without an EURange
check and then reports every change; see `docs/COMPATIBILITY.md`
`awcullen-percent-deadband`). See
[`adapters/awcullen/README.md`](../adapters/awcullen/README.md).

## Commands by adapter

The container modes:

| Mode | Description |
|---|---|
| `server` | Start an OPC UA server from a fixture |
| `client` | Run composable client probe operations |
| `test` | Run the adapter's built-in unit tests |
| `validate-fixture` | Validate a fixture file against the schema |
| `print-capabilities` | Print adapter capabilities as JSON |

### Server command

```sh
# Anonymous, unsecured
server \
  --fixture      /fixtures/baseline/fixture.json \
  --bind-address 0.0.0.0 \
  --bind-port    4840 \
  --advertised-host localhost \
  --endpoint-path /opcua-interop \
  --ready-file   /run/opcua-interop/ready

# With security (certificate + PKI trust directory)
server \
  --fixture      /fixtures/baseline/fixture.json \
  --certificate  /certs/cert.crt \
  --private-key  /certs/cert.key \
  --pki-dir      /certs/pki \
  --bind-port    4840
```

The fixture's `securityProfiles` array controls which secure endpoints are advertised.
The fixture's `users` array controls which username/password credentials are accepted.

Optional server features (v0.7.0, PubSub v0.8.0; see [`docs/CONTAINER_CONTRACT.md`](CONTAINER_CONTRACT.md) §11 / §14
and `print-capabilities` → `serverFeatures`, `pubsub`):

```sh
# open62541: ECC endpoints (one certificate per curve under <dir>/ecc-<curve>/)
server ... --certificate /pki/open62541-server/cert.crt --private-key /pki/open62541-server/cert.key \
           --pki-dir /pki/open62541-server/pki --ecc-dir /pki/open62541-server

# open62541: no None endpoint (v0.27.0); GetEndpoints and FindServers stay reachable without
# message security, a session needs a secured endpoint
server ... --certificate /pki/open62541-server/cert.crt --private-key /pki/open62541-server/cert.key \
           --pki-dir /pki/open62541-server/pki --no-none-endpoint

# open62541: reverse connect — the server dials the client and sends ReverseHello
server ... --reverse-connect opc.tcp://client-host:4855

# open62541: Local Discovery Server with mDNS (RegisterServer/2, FindServersOnNetwork)
server ... --lds
server ... --mdns-name my-server            # announce a plain server via mDNS

# all adapters: register with an LDS (RegisterServer2, fallback RegisterServer)
server ... --register-with opc.tcp://lds:4840/opcua-interop

# open62541 (v0.8.0), UA-.NETStandard (v0.10.0): OPC UA PubSub configuration, see "PubSub" below
server ... --pubsub-config /pubsub/udp-unicast-subscriber.json

# UA-.NETStandard (v0.11.0): opc.https and opc.wss listeners next to opc.tcp
# (needs --certificate / --private-key: the application certificate serves TLS)
server ... --certificate /certs/cert.crt --private-key /certs/cert.key --https-port 4843 --wss-port 4844
# UA-.NETStandard, node-opcua, open62541 (v0.12.0, serverFeatures "alarms"): no flag — the server
# carries the Alarms & Conditions fixture s=Alarms.InteropAlarm (docs/FIXTURES.md "Alarms")
# open62541, UA-.NETStandard, node-opcua (v0.13.0, serverFeatures "push-management"): with
# --certificate / --private-key / --pki-dir the ServerConfiguration push certificate management of
# Part 12 §7; fixture users with role "SecurityAdmin" may call it (docs/CONTAINER_CONTRACT.md §15)
# node-opcua (v0.15.0, serverFeatures "alarms-branches", "alarms-audible"): s=Alarms.Clear keeps the
# unacknowledged state in a condition branch; InteropAlarm has AudibleEnabled / AudibleSound
```

### Client commands

Nineteen client operations, plus `pubsub-discover` on the dotnet adapter, `push` on node-opcua, asyncua, async-opcua, Milo, open62541 and dotnet, `query` on node-opcua and async-opcua, and `gds-pull` on dotnet-gds, asyncua, async-opcua, Milo, open62541 and dotnet (see `print-capabilities` → `clientOperations` and
[`docs/CONTAINER_CONTRACT.md`](CONTAINER_CONTRACT.md)):

```sh
client endpoints --endpoint opc.tcp://host:4840/opcua-interop
client find-servers --endpoint ...
client read      --endpoint ... --node 'nsu=...;s=Scalar.Int32' [--index-range '1:3']
client write     --endpoint ... --node '...' --type Int32 --value 100 [--index-range '0']
client browse    --endpoint ... --node 'i=85'
client translate --endpoint ... --starting-node 'i=85' --path 'Server' [--namespace 0]
client call      --endpoint ... --object '...' --method '...' --input 'Int32:10' --input 'Int32:20'
client subscribe --endpoint ... --node '...' --notifications 5 --timeout-ms 10000 \
                 [--queue-size 3] [--discard-oldest true] [--timestamps Both]
client subscription-lifecycle --endpoint ... --node '...' \
                 --scenario revise|publishing-mode|monitoring-mode|delete
client event-subscribe --endpoint ... --node '...' [--events 1] [--timeout-ms 10000] \
                 [--of-type i=2041] [--min-severity 100]
client alarms    --endpoint ... [--node i=2253] [--condition-name InteropAlarm] \
                 [--acknowledge] [--confirm] [--add-comment] [--comment interop-comment]
client push      --endpoint ... --security-mode SignAndEncrypt --username ... --password ... \
                 [--add-certificate cert.der] [--remove-certificate <thumbprint>] [--issuer] \
                 [--csr] [--apply]                        # node-opcua (v0.13.0), §15
                 [--group Application|Https|UserToken] [--get-certificates] \
                 [--create-self-signed --subject CN=x --dns host] [--delete-certificate <typeId>] \
                 [--update-certificate cert.der [--update-private-key key.pfx] [--issuer-certificate ca.der]] \
                 [--reset-to-defaults] [--cancel] [--transaction-diagnostics]   # node-opcua, asyncua, async-opcua, Milo, open62541, dotnet (v0.15.0)
client query     --endpoint ... --type-definition '<typeId>' [--include-subtypes] \
                 [--data-to-return '.Serial'] [--data-to-return '#BrowseName'] [--max-data-sets 2] \
                 [--release-continuation-point]           # node-opcua, async-opcua (v0.15.0), QueryFirst / QueryNext
client history-read --endpoint ... --node '...' --start <rfc3339> --end <rfc3339> \
                 [--num-values 0] [--timestamps Both] [--scenario continue]
client republish --endpoint ... --subscription-id <n> --sequence-number <n>
client transfer-subscriptions --endpoint ... --subscription-id <n> \
                 [--send-initial-values false] [--republish-available true] [--notifications 2]
client register-nodes --endpoint ... --node '...' [--node '...']
client node-management --endpoint ... --parent '...' --node '...' \
                 [--browse-name Name] [--value 42]
client find-servers-on-network --endpoint <lds-url> [--starting-record-id 0] \
                 [--max-records 0] [--capability LDS]
client register-server --endpoint <lds-url> --server-uri urn:x --discovery-url opc.tcp://x:4840 \
                 [--server-name ...] [--online false] [--service auto|RegisterServer2|RegisterServer]
client codec encode --format json|xml --type 'Int32[]' --value 1,2,3 [--dimensions 3,1]
client codec encode --format json|xml --endpoint ... --node '...'
client codec decode --format json|xml --type Variant|DataValue|<BuiltInType>   # document on stdin
client codec --endpoint ... --node '...' [--node '...']                        # JSON + XML per node
client codec pubsub-uadp-encode|pubsub-json-encode [--document <description>] # PubSub NetworkMessage (open62541, dotnet)
client codec pubsub-uadp-decode|pubsub-json-decode [--document <message>] [--metadata <DataSetMetaDataType>]
client pubsub-discover --url opc.udp://<host>:<port> [--type DataSetMetaData|DataSetWriterConfiguration] # UADP discovery probe (dotnet)
client gds-pull  --endpoint ... --security-mode SignAndEncrypt --username ... --password ... \
                 [--app-uri urn:x] [--app-type Server|Client|ClientAndServer] [--discovery-url ...] \
                 [--request csr|new-key-pair] [--certificate-type RsaSha256|NistP256] \
                 [--revoke] [--unregister] [--finish-timeout-ms 30000]   # dotnet-gds (v0.14.0); asyncua, async-opcua, Milo, open62541, dotnet (v0.15.0), §16
```

The `dotnet-gds` image (v0.14.0) is a separate adapter: its `server` is a Global
Discovery Server (Part 12 §6 Directory and §7.9 pull certificate management,
the stack's GlobalDiscoverySampleServer with auto-approved requests) and its
client has `endpoints` and `gds-pull` only. It runs on UA-.NETStandard
2.0.4 with `Opc.Ua.Gds.Server` / `Opc.Ua.Gds.Client` (v0.14.0: 1.5.378.182); see
[`docs/CONTAINER_CONTRACT.md`](CONTAINER_CONTRACT.md) §16.

`subscribe` takes a DataChangeFilter (`--deadband-absolute <x>` | `--deadband-percent <x>`,
`--trigger Status|StatusValue|StatusValueTimestamp`); the baseline fixture's
`Analog.Level` / `Analog.Setpoint` AnalogItems (EURange 0..100) are there for it.

The open62541 client can wait for a reverse connection instead of dialling
(`--reverse-listen <port>`) and speaks the ECC security policies
(`--security-policy ECC_nistP256 --certificate <identity>/ecc-nistp256/cert.crt ...`).

The dotnet client speaks the RSA policies only (no `--reverse-listen`, no ECC; see
"Reference stacks" above). Since v0.11.0 it also dials `opc.wss://` (wss-uasc-uabinary)
and `opc.https://` (https-uabinary) endpoints, validating the server's TLS certificate
against `--trust-list` (`print-capabilities` → `clientFeatures`: `transport-wss`,
`transport-https`). With `--transport-encoding json` its Session uses the JSON mapping of
these transports (wss-uajson, https-uajson; `transport-wss-json`, `transport-https-json`). Over
HTTPS UA-.NETStandard 2.0.2 can leave it after CreateSession
([CONTAINER_CONTRACT.md §9](CONTAINER_CONTRACT.md)). Since v0.26.0 it takes an X.509 user
token (`--user-certificate` / `--user-private-key`) and, with `--verify-server-endpoints`, lets
the stack compare the GetEndpoints list with the serverEndpoints of CreateSession (§9).

The asyncua (opcua-asyncio) client speaks the RSA policies only and has no `codec`
(no `--reverse-listen`, no ECC; see [`adapters/asyncua/README.md`](../adapters/asyncua/README.md)). Since v0.15.0
it has `push` (all the flags above) and `gds-pull` (§16.2), built on plain Calls.

Every client command also accepts `--channel-lifetime-ms <n>` to request a short
SecureChannel lifetime and force SecurityToken renewals mid-command:

```sh
client subscribe --endpoint ... --node '...' --notifications 24 --timeout-ms 40000 \
                 --channel-lifetime-ms 6000
```

`subscribe` JSON includes `subscriptionId` and revised CreateSubscription fields
(`revisedPublishingInterval`, `revisedLifetimeCount`, `revisedMaxKeepAliveCount`)
plus optional `sourceTimestamp` / `serverTimestamp` on notifications.

All client operations write JSON to stdout and diagnostics to stderr.
