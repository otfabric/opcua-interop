# asyncua adapter (opcua-asyncio, Python)

[opcua-asyncio](https://github.com/FreeOpcUa/opcua-asyncio) (PyPI `asyncua`)
**2.2.0** on CPython **3.15.0** (`python:3.15.0-slim-trixie`, pinned by
digest), adapter version **0.26.3** (the release), image `ghcr.io/otfabric/opcua-interop-asyncua`.
It implements the CLI contract of `docs/CONTAINER_CONTRACT.md` (`server`,
`client <subcmd>`, `print-capabilities`, `validate-fixture`, `test`); result
envelopes carry `"adapter": "asyncua"`.

```
asyncua/
├── Dockerfile            # venv with the locked wheels → slim runtime, non-root (uid 10001); runs the unit tests
├── requirements.in       # direct dependency: asyncua==2.2.0
├── requirements.txt      # lock with hashes (uv pip compile --universal --generate-hashes)
├── src/opcua_interop_asyncua/
│   ├── __main__.py       # subcommand dispatch
│   ├── server.py         # server mode: endpoints, security, users, ready file, --register-with
│   ├── fixture.py        # fixture → asyncua address space, behaviours, events, history
│   ├── methods.py        # fixture methods (Add, Multiply, Echo, NoArguments, MultipleOutputs, Fail)
│   ├── client.py         # client subcommands
│   ├── history_events.py # client history-read-events / history-update-events
│   ├── pki.py            # test PKI loading, chain / CRL validation on asyncua's validator
│   ├── common.py         # envelope, status codes, NodeId / value encoding
│   ├── capabilities.py   # print-capabilities
│   └── selftest.py       # `test`
├── tests/                # unittest suite (run during the image build)
└── testdata/             # fixture and test certificates (no private keys)
```

Every dependency is a pure-Python or manylinux / abi3 wheel
(`--only-binary=:all:`), so the image builds for linux/amd64 and linux/arm64
without a compiler. Refreshing the lock (same Python as the image; the lock in the repository was last compiled for 3.14 and installs unchanged on 3.15):

```sh
docker run --rm -v "$PWD:/w" -w /w python:3.15.0-slim-trixie sh -c \
  'pip install -q uv==0.9.5 && uv pip compile requirements.in --universal --python-version 3.15 --generate-hashes -o requirements.txt'
```

## Build and run

```sh
make image-asyncua                     # ghcr.io/otfabric/opcua-interop-asyncua:dev
make run-asyncua                       # server with the baseline fixture on 127.0.0.1:4840 (PORT=…)
docker run --rm ghcr.io/otfabric/opcua-interop-asyncua:dev print-capabilities
docker run --rm ghcr.io/otfabric/opcua-interop-asyncua:dev \
    client read --endpoint opc.tcp://host.docker.internal:4840 --node 'ns=0;i=2259'
```

## What it provides

`print-capabilities` lists only what works:

| | |
|---|---|
| `clientOperations` | `endpoints`, `find-servers`, `read`, `write`, `browse`, `translate`, `call`, `subscribe`, `subscription-lifecycle`, `event-subscribe`, `alarms`, `history-read`, `history-read-events`, `history-update-events` (0.17.0), `republish`, `transfer-subscriptions`, `register-nodes`, `node-management`, `find-servers-on-network`, `register-server`, `push` and `gds-pull` (since 0.15.0; everything except `codec` and `query`) |
| `clientFeatures` | `channel-lifetime`, `deadband` (the client sends DataChangeFilters), `application-uri`, `register-server2`; since 0.15.0 `push-groups`, `push-certificates`, `push-transaction-diagnostics`; since 0.21.0 `structured-values` (contract §7.1: the dataclass fields; `read` loads a server's own types with `load_data_type_definitions` when a value needs them) |
| `serverFeatures` | `register-with` (RegisterServer / RegisterServer2 with an LDS); since 0.25.0 `deadband` (absolute, see deviation 6) and `reverse-connect` (see below); `history-events` (0.17.0, `History.Events`, see below; not `history-events-update`: asyncua has no HistoryUpdate); no `alarms`: asyncua 2.2.0 answers ConditionRefresh (`asyncua/server/subscription_service.py` replays the condition events it was given) but implements no condition state machine (no Acknowledge / Confirm / AddComment / Enable / Disable handlers), so the server has no `Alarms.*` fixture |
| `securityProfiles` | None; Basic128Rsa15, Basic256, Basic256Sha256, Aes128_Sha256_RsaOaep, Aes256_Sha256_RsaPss, Sign and SignAndEncrypt |
| `userTokenTypes` | Anonymous, UserName |
| `pubsub` | `supported: false` |

**`client push` and `client gds-pull` (0.15.0).** opcua-asyncio 2.2.0 has no
push certificate management client and no GDS client, so both commands are
built on its generic services (`src/opcua_interop_asyncua/push.py`):

- `push` (CONTAINER_CONTRACT §1 "push flags", §15) calls the Part 12 §7.10
  methods on the standard NodeIds of ServerConfiguration (`i=12637`), with
  every flag of adapter 0.15.0 (`--group`, `--get-certificates`,
  `--create-self-signed`, `--delete-certificate`, `--update-certificate` with
  a PEM / PFX key, `--reset-to-defaults`, `--cancel`,
  `--transaction-diagnostics`). The group's TrustList is found by
  TranslateBrowsePath (`<group>/TrustList`) and read with OpenWithMasks /
  Read / Close; its content is decoded with asyncua's `TrustListDataType`.
- `gds-pull` (§16.2) calls the Directory methods of the GDS namespace
  `http://opcfoundation.org/UA/GDS/` (index looked up on the server). The
  ApplicationRecordDataType of RegisterApplication is encoded by hand
  (asyncua has no GDS types); the CSR is made with `cryptography` (RSA 2048
  or ECC P-256, URI SAN = `--app-uri`, DNS SAN `localhost`). ProductUri of
  the record: `urn:opcua-interop:asyncua`.

Neither is served by the asyncua server (no `push-management` or `gds-pull`
server feature); the commands are for servers that implement Part 12, such as
go-opcua.

The server serves the full baseline fixture. Some of it is adapter code,
because an asyncua server has to supply that logic itself:

- **Access.WriteOnly**: asyncua's Read does not check `AccessLevel.CurrentRead`,
  so a value callback answers `BadNotReadable` and a setter keeps the written values.
- **Methods**: asyncua passes the raw input Variants to the callback, so the
  methods check the count and types themselves (`BadArgumentsMissing`,
  `BadTooManyArguments`, `BadInvalidArgument` with `BadTypeMismatch`).
- **History.Temperature**: the five fixed samples sit in asyncua's own
  `HistoryDict` backend, so HistoryRead is asyncua's.
- **History.Events** (0.17.0): an Object under `History` (created by the
  adapter unless the fixture has it), EventNotifier `0x05` (SubscribeToEvents |
  HistoryRead, no HistoryWrite), with the five seed events of the contract
  (`hist-evt-0` … `hist-evt-4`, 2026-07-24T10:00:00Z step 5 s, Severity 100 …
  500, `hist-evt-3` a SystemEventType). They are written into the history
  storage under the node's NodeId: asyncua's `historize_node_event` would
  subscribe to *live* events and stores every event under the emitting node of
  its event generator (the Server object `i=2253` unless one is given), so it
  cannot seed a fixed history. HistoryRead `ReadEventDetails` is asyncua's
  `HistoryManager`; the storage (`fixture.History`, a `HistoryDict`) adds what
  asyncua leaves to it — see "Historical events" below. No `History.ResetEvents`
  method (nothing can change the history).
- **AnalogItems**: the adapter adds the EURange property, because asyncua's
  AddNodes does not instantiate type children.
- **Discovery URLs**: `set_match_discovery_endpoint_url(False)` and
  `set_match_discovery_client_ip(False)`, so endpoints advertise exactly
  `--advertised-host` / `--advertised-port`, as the other adapters do.

### Historical events (0.17.0)

`client history-read-events` builds the HistoryReadRequest itself
(ReadEventDetails with StartTime, EndTime, NumValuesPerNode and the
EventFilter of `--select` / `--of-type` / `--min-severity`, an omitted
`--start` / `--end` the null DateTime): asyncua's `Node.read_event_history`
sends no NumValuesPerNode and follows continuation points by itself.
`client history-update-events` sends UpdateEventDetails / DeleteEventDetails
through the session's generic `history_update`. Both verified against the
go-opcua event history (insert / replace / update / delete).

The server's event history, asyncua 2.2.0 (unchanged since 2.1.0):

| # | Behaviour | Where | In the fixture |
|---|---|---|---|
| 1 | The WhereClause of ReadEventDetails is not applied | `HistoryDict.read_event_history` ignores `evfilter` | `fixture.History` applies it with asyncua's `WhereClauseEvaluator` |
| 2 | OfType compares the EventType exactly: `--of-type i=2041` does not match the SystemEventType event (`hist-evt-3`) | `WhereClauseEvaluator` | stays (asyncua's evaluator) |
| 3 | NumValuesPerNode truncates without a ContinuationPoint (one is returned only above 10000 events) | `HistoryDict.read_event_history` | `fixture.History` returns the Time of the next event; `HistoryManager` resumes from it |
| 4 | Continuation points are stateless DateTimes: releasing one answers the next page with `Good`, and reusing a released one works (`reuseAfterReleaseStatusCode` Good) | `HistoryManager._read_event_history` | stays |
| 5 | Both ends of the range are inclusive, also for start > end (newest first), and a range without events answers `Good`, not `GoodNoData` | `HistoryDict` | stays |
| 6 | The EventNotifier HistoryRead bit is not checked; a node without event history answers `Good` with no events | `HistoryManager` | stays |
| 7 | No HistoryUpdate: the request is refused by asyncua's permission ruleset for the User role every session gets (`BadUserAccessDenied`); there is no handler behind it either (`BadServiceUnsupported` for Admin) | `SimpleRoleRuleset`, `UAProcessor` | pinned by smoke `check_asyncua_history_update_deviation` |
| 8 | Events triggered through an event generator get random EventIds | `EventGenerator` | not used: the seed is written to the storage |

## Server reverse connect (0.25.0)

`server --reverse-connect opc.tcp://<client-host>:<port>` (repeatable) uses
asyncua 2.2.0's `ReverseConnectManager` (Part 6 §7.1.3): the server dials each
client, sends ReverseHello with its ApplicationUri and the advertised endpoint
URL, and dials again after every disconnect. `--reverse-connect-interval-ms`
(default 1000) is both asyncua's `connect_interval` and its `reject_timeout`,
the wait after a refused connection (60 s in asyncua), because a refusal here
only means the client is not listening yet. A URL that is not
`opc.tcp://<host>[:<port>]` or an interval of 0 or less is exit 2.

## Not provided (declared, refused with exit 2)

| What | Why |
|---|---|
| ECC security policies (`ECC_*`), `--ecc-dir` | `asyncua.crypto.security_policies` implements only the RSA policies. `--ecc-dir` is ignored with a warning (as Milo does), the fixture's ECC profiles are skipped, and an `ECC_*` client policy is an input error |
| Client reverse connect (`--reverse-listen`) | asyncua 2.2.0 has a reverse connect client (`RCClient`), but it cannot read the endpoints on the reverse connection before it opens a secured channel: it needs the server certificate up front. Not wired yet |
| `query` | asyncua's client has no QueryFirst / QueryNext service calls |
| `codec` | asyncua has only the Binary encoding: there is no Part 6 JSON, and its NodeSet2 XML import / export is not the Part 6 XML DataEncoding |
| `--lds`, `--mdns-name`, `--mdns-capability`; FindServersOnNetwork on the server | asyncua has no mDNS and does not dispatch FindServersOnNetwork. The server does accept RegisterServer / RegisterServer2 (see deviation 13) |
| `--pubsub-config`, `codec pubsub-*` | `asyncua.pubsub` (UADP over UDP) is experimental and has no JSON encoding, MQTT, security / SKS or JSON configuration loader, so it is not wired to the adapter |
| Server node management (AddNodes / DeleteNodes / AddReferences / DeleteReferences) | asyncua serves these only to its `Admin` role, which also skips the AccessLevel check on Write. The adapter gives every session the `User` role (AccessLevel enforced), so they are refused with `BadUserAccessDenied`. The client operation `node-management` is provided |
| `percent-deadband` server feature | see deviation 7 |

## PKI and trust

The test PKI has `asyncua-server` and `asyncua-client` identities, new in
v0.9.0 (`certs/generate.sh`, or `certs/generate.sh --add-asyncua` for an
existing PKI). The ApplicationUri of a certificate is the first URI of its
SubjectAlternativeName. Certificates and keys may be PEM or DER (detected by
content).

asyncua's own TrustStore reads only `*.der` / `*.pem` files, so it would skip
the PKI's `*.crt` certificates and `*.crl` lists. It also has no issuer list,
and cryptography cannot build an empty store, so a server with an empty trust
list would stop. `pki.py` loads the files itself and hands them to asyncua's
`CertificateValidator`:

- **Server:** a client certificate must chain to a certificate in
  `<pki-dir>/trusted/certs`, with `issuers/certs` as intermediates only. It is
  also checked for its validity period, URI SAN = ApplicationUri, and the CRLs
  in `trusted/crl` and `issuers/crl`. asyncua matches a revoked certificate by
  serial number. A rejected certificate is copied to `<pki-dir>/rejected/`
  (best effort), and the client gets `BadCertificateUntrusted` at CreateSession.
- **Client:** the `--trust-list` files (the CA or the server certificate) are
  the only trust anchors (chain, validity, revocation). Without `--trust-list`
  every server certificate is accepted (as Milo does).
  A ServerCertificate that is a chain (leaf, then issuers, as UA-.NETStandard
  2.0.1 servers send it) is reduced to its leaf before it is handed to
  `Client.set_security`, which reads its `server_certificate` as a single
  certificate (since 0.16.0; 0.15.0 failed with `ExtraData`,
  CONTAINER_CONTRACT.md §16.3).
- **Browse view:** `client browse` sends the null ViewDescription (Part 4
  §7.45: ViewId null, Timestamp null, ViewVersion 0), asyncua's own
  `ua.ViewDescription()` since 2.2.0. asyncua 2.1.0 filled its Timestamp with
  the current time; a Timestamp without a ViewId names no view version, and
  UA-.NETStandard and async-opcua servers answer `BadViewTimestampInvalid`.
  Adapters 0.16.0 to 0.24.1 therefore set it to `ua.get_win_epoch()`, and
  0.15.0 and earlier sent the current time (open62541, Milo and asyncua
  servers ignore the Timestamp).

## Stack deviations found by the go-opcua interop suite

The adapter does not patch asyncua. Each deviation below is a go-opcua test
that skips with the reason (`asyncuaDeviation`), backed by an `unsupported` row
in `interop/testdata/ledger-asyncua.json`, or a smoke check that pins it. None
is hidden.

| # | Deviation (found in asyncua 2.1.0) | Where | Pinned by |
|---|---|---|---|
| 1 | TimestampsToReturn is ignored: Read and monitored items always return both timestamps | `asyncua/server` never reads it | `TestAsyncuaServer_TimestampsToReturn`, `TestAsyncuaServer_SubscribeTimestampsToReturn` |
| 2 | ReadValueId.IndexRange is ignored: on a scalar the answer is `Good` (want `BadIndexRangeInvalid` / `BadIndexRangeNoData`), and a subset returns the whole array | `AttributeService.read` | `TestAsyncuaServer_IndexRange`, `TestAsyncuaServer_IndexRangeSubset` |
| 3 | A Write that carries a SourceTimestamp is accepted (`Good`) instead of `BadWriteNotSupported`, as Milo, async-opcua and node-opcua do | server write | `TestAsyncuaServer_WriteEncodingMask` |
| 4 | Write to an unknown node answers `BadUserAccessDenied`, and Browse of an unknown node `BadNodeIdInvalid` (want `BadNodeIdUnknown`) | `AttributeService.write` checks the AccessLevel of the missing node first | `TestAsyncuaServer_InvalidNodeId`, `TestAsyncuaServer_BatchWrite` |
| 5 | Browse ignores RequestedMaxReferencesPerNode: there is never a ContinuationPoint, so BrowseNext and its release cannot be exercised | `ViewService.browse` | `TestAsyncuaServer_BrowseNext`, `TestAsyncuaServer_BrowseNextRelease` |
| 6 | The absolute deadband is compared with the previous *sample*, not the last reported value, so a slow ramp is reported only at its reset. **Fixed in 2.2.0** ([b78b303fa6](https://github.com/FreeOpcUa/opcua-asyncio/commit/b78b303fa6)): the server declares `deadband` and runs `deadband.absolute` | `MonitoredItemService._is_deadband_exceeded` | `TestAsyncuaServer_DataChangeFilter` (deadband case) |
| 7 | A PercentDeadband is accepted on any node (also without EURange) and not applied | `MonitoredItemService` | `tests/known-bugs.tsv` `asyncua-percent-deadband` (`deadband.percent-no-eurange`) |
| 8 | No sampling: the RevisedSamplingInterval is the publishing interval and every write of the value is reported | `MonitoredItemService` | `TestAsyncuaServer_DataChangeFilter` (sampling-interval case) |
| 9 | MonitoringMode Sampling still reports notifications, so SetTriggering cannot be asserted either | `MonitoredItemService.datachange_callback` checks only for Disabled | `TestAsyncuaServer_SetMonitoringMode`, `TestAsyncuaServer_SetTriggering` |
| 10 | ModifySubscription ignores the requested values and returns the create-time ones; ModifyMonitoredItems does not apply a new ClientHandle | `SubscriptionService.modify_subscription`, `MonitoredItemService._modify_monitored_item` | `TestAsyncuaServer_ModifySubscription`, `TestAsyncuaServer_ModifyMonitoredItems` |
| 11 | HistoryRead with NumValuesPerNode truncates without a ContinuationPoint | `HistoryDict` | `TestAsyncuaServer_HistoryReadContinuation` |
| 12 | No EventQueueOverflowEventType when an event queue overflows: the oldest event is dropped silently | `InternalSubscription._enqueue_event` | `TestAsyncuaServer_EventQueueOverflow` |
| 13 | RegisterServer with IsOnline=false is stored like a registration, so the unregistered server stays in FindServers | `InternalServer.register_server` | `TestAsyncuaServer_DiscoveryServer` |
| 14 | Republish of a sequence number the server does not hold answers `Good` with an empty NotificationMessage (want `BadMessageNotAvailable`) | `InternalSubscription.republish` | `TestAsyncuaServer_ClientRepublish` |
| 15 | TransferSubscriptions checks no identity: a subscription of a user moves to an anonymous session (Part 4 §5.14.7 requires `BadUserAccessDenied`) | `SubscriptionService.transfer_subscriptions` | `TestAsyncuaServer_TransferSubscriptionsIdentity` |

asyncua 2.2.0 changed the code behind further rows; the go-opcua suite checks
them against adapter 0.25.0, and a row leaves this table when its test passes:
1 (Read only: [8039dc9584](https://github.com/FreeOpcUa/opcua-asyncio/commit/8039dc9584); monitored items unchanged), 2 ([bc0e7f08ec](https://github.com/FreeOpcUa/opcua-asyncio/commit/bc0e7f08ec)),
4 (Write: [39e89a5252](https://github.com/FreeOpcUa/opcua-asyncio/commit/39e89a5252), which also answers `BadNotWritable` to a Write the AccessLevel does not allow, so `access.write-read-only` passes and the `asyncua-write-status` waiver is gone), 5 ([471b24faa6](https://github.com/FreeOpcUa/opcua-asyncio/commit/471b24faa6)), 9 (Sampling no longer
reports; SetTriggering is still `BadServiceUnsupported`), 10
(ModifySubscription: [b3f4e28951](https://github.com/FreeOpcUa/opcua-asyncio/commit/b3f4e28951); ModifyMonitoredItems still keeps the
ClientHandle) and 14 ([92446ac5a3](https://github.com/FreeOpcUa/opcua-asyncio/commit/92446ac5a3), [26a0722af4](https://github.com/FreeOpcUa/opcua-asyncio/commit/26a0722af4)).
| 16 | No server diagnostics: `ServerDiagnostics.EnabledFlag` has a null value, and ReturnDiagnostics yields no DiagnosticInfos | server | `TestAsyncuaServer_Diagnostics` |
| 17 | CreateSession revises MaxRequestMessageSize to 65536, so a request fits into one chunk and multi-chunk messages cannot be provoked | server | `TestAsyncuaServer_ChunkedSecureMessages` |
| 18 | `subscription-lifecycle --scenario revise`: a PublishingInterval of 1 ms and a LifetimeCount of 5 (< 3 × MaxKeepAliveCount) are accepted unrevised | `SubscriptionService.create_subscription` | not asserted (`subscription.lifecycle.revise` against the asyncua server is not-applicable in the ledger) |

The suite also found two go-opcua bugs, both fixed in go-opcua v1.8.1:

- A token replaced by `Renew` was renewed again from an already used sequence
  number. asyncua closes the channel on that, which open62541 and Milo tolerate.
- A Republish answered without the requested message rewound the subscription's
  sequence numbers (deviation 14).

go-opcua encodes an empty Go string as a null String, which the asyncua
client reads as `None`.

## Testing

```sh
make image-asyncua         # image build runs the unittest suite
make smoke-asyncua         # single-adapter smoke: fixtures, `test`, SIGTERM
make interop               # with every other adapter, both directions
```

The unit tests (`tests/`, with certificates without private keys in
`testdata/pki/`) run while the image is built. `docker run <image> test` loads
every `fixture.json` under the mounted `/fixtures` (or `--fixture <path>`),
builds its address space, and checks that `print-capabilities` declares
exactly the client operations the adapter dispatches.

The single-adapter smoke runs every check of `scripts/smoke.sh` except the
codec checks; the percent deadband case is a known deviation (deviation 7,
`tests/known-bugs.tsv`). `scripts/interop.sh` runs the
asyncua client against the open62541 and Milo servers and their clients
against the asyncua server. It adds secured channels on a Docker network
(Basic256Sha256 SignAndEncrypt, Sign with UserName, Basic256, Aes128 / Aes256,
untrusted certificates in both directions) and registration with an
open62541 LDS (`--register-with`, find-servers-on-network, RegisterServer2).
`go-opcua/interop` runs the adapter in both directions with `ASYNCUA_IMAGE`
(`asyncua_*_test.go`, ledger `interop/testdata/ledger-asyncua.json`).
