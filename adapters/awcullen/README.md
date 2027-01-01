# awcullen adapter (awcullen/opcua, Go)

[awcullen/opcua](https://github.com/awcullen/opcua) **v1.5.0** (commit
`e3c6e300c58bb8dd84d7fa7aff16237c65cb6b29`, MIT), built with the Go toolchain of
`golang:1.27.5-trixie` (pinned by digest), adapter version **0.29.1** (the
release), image `ghcr.io/otfabric/opcua-interop-awcullen`. awcullen/opcua is an
independent Go implementation of OPC UA — its own secure channel, session,
subscription and address-space code, not a fork of gopcua/opcua or of any other
stack in this repository — so it is a real independent peer (`versions.yaml`
`independent_engine: true`, no `engine:` key).

It implements the CLI contract of `docs/CONTAINER_CONTRACT.md` (`server`,
`client <subcmd>`, `print-capabilities`, `validate-fixture`, `test`); result
envelopes carry `"adapter": "awcullen"`.

```
awcullen/
├── Dockerfile          # go build from the pinned module → slim runtime, non-root (uid 10001); runs gofmt/vet/go test
├── go.mod, go.sum      # the pin: github.com/awcullen/opcua v1.5.0
├── gen-tables.sh       # regenerates tables.go from the pinned module (run after a pin bump)
├── tables.go           # generated: StatusCode names, structure DataType ids
├── main.go             # subcommand dispatch, exit codes, JSON envelope
├── client.go           # client command table, dialing, panic recovery
├── client_dial.go      # endpoint selection, security, server-certificate check, reverse connect
├── client_services.go  # read, write, browse, translate, call, register-nodes, node-management
├── client_subscribe.go # subscribe, subscription-lifecycle, republish, transfer-subscriptions
├── client_events.go    # event-subscribe, alarms, event filters
├── client_history.go   # history-read, history-read-events, history-update-data, history-update-events
├── pki.go              # test PKI loading, chain / CRL validation on awcullen's validator
├── values.go           # NodeId / value encoding, literal parsing
├── structures.go       # ExtensionObject ↔ structure fields (contract §7.1)
├── server.go           # server mode: endpoints, security, users, roles, ready file
├── address.go          # fixture → awcullen address space, methods, behaviours, events
├── history.go          # read-only historian (raw data and events) for the server
├── capabilities.go     # print-capabilities
├── fixture.go          # fixture model and loading
├── selftest.go         # `test`
└── *_test.go           # go test suite (run during the image build)
```

The binary is statically linked (`CGO_ENABLED=0`) and builds for linux/amd64
and linux/arm64 without a compiler. awcullen/opcua and its transitive modules
are all pure Go. To bump the pin: `go get github.com/awcullen/opcua@vX.Y.Z`,
`go mod tidy`, then `./gen-tables.sh`, and update the `UPSTREAM_*` defaults of
the Dockerfile (the Upstream workflow does this).

## Build and run

```sh
make image-awcullen                    # ghcr.io/otfabric/opcua-interop-awcullen:dev
make run-awcullen                      # server with the baseline fixture on 127.0.0.1:4840 (PORT=…)
docker run --rm ghcr.io/otfabric/opcua-interop-awcullen:dev print-capabilities
docker run --rm ghcr.io/otfabric/opcua-interop-awcullen:dev \
    client read --endpoint opc.tcp://host.docker.internal:4840 --node 'ns=0;i=2259'
```

## What it provides

`print-capabilities` lists only what is tested (`tests/cases.tsv`,
`tests/secure-cases.tsv`, `scripts/features.sh`):

| | |
|---|---|
| `clientOperations` | `endpoints`, `find-servers`, `read`, `write`, `browse`, `translate`, `call`, `register-nodes`, `node-management`, `subscribe`, `subscription-lifecycle`, `event-subscribe`, `alarms`, `history-read`, `history-read-events`, `history-update-data`, `history-update-events`, `republish`, `transfer-subscriptions` |
| `clientFeatures` | `channel-lifetime`, `deadband` (the client sends DataChangeFilters), `history-data` (modified, at-time and processed reads, `history-update-data`), `reverse-listen` (see below), `structured-values` (contract §7.1: the fields awcullen decoded of an ExtensionObject), `transfer-recovery`, `x509-user-token` (`--user-certificate` / `--user-private-key`) |
| `serverFeatures` | `deadband` (absolute deadband / trigger), `history-events` (`History.Events`, read only — awcullen has no HistoryUpdate, so not `history-events-update`), `reverse-connect` (`--reverse-connect`), `x509-user-token` (the server checks the user certificate against its trust list) |
| `securityProfiles` | None; Basic256Sha256 Sign and SignAndEncrypt; Aes128_Sha256_RsaOaep and Aes256_Sha256_RsaPss SignAndEncrypt. No ECC policy |
| `userTokenTypes` | Anonymous, UserName, X509 |
| `pubsub` | `supported: false` (awcullen/opcua has no PubSub) |

### Not provided (refused with exit 2, `error.category == "input"`, never faked)

- **Client:** `codec` (no OPC UA JSON / XML codec), `push`, `gds-pull`, `query`,
  `find-servers-on-network`, `register-server`; `opc.https` / `opc.wss`
  transports; the ECC policies and ECC user tokens; `--application-uri` (the
  client has no option to set the ApplicationUri). On a reverse connection
  (`--reverse-listen`) the stack serves no discovery, so `endpoints` is refused,
  and so is `--trust-list` (the server certificate cannot be checked against
  it); a secured reverse read without it runs — see deviations below.
- **Server:** node management (AddNodes / DeleteNodes — `BadServiceUnsupported`),
  HistoryUpdate, TransferSubscriptions, `--lds` / mDNS, `--pubsub-config`,
  `--https-port` / `--wss-port`, push management, GDS. `percent-deadband` is not
  declared: see deviation 1.

## Known deviations of awcullen/opcua v1.5.0

These are recorded in `tests/known-bugs.tsv` and `docs/COMPATIBILITY.md`, with
pinned source evidence. They are peer deviations, not faked results.

1. **Percent deadband accepted but not applied (server).** A MonitoredItem with
   `DeadbandType=Percent` is created Good without checking the node's EURange,
   and then every change is reported (the server does not compute the percentage
   band). A percent deadband "applies only to AnalogItems with an EURange
   Property" (OPC 10000-8 v1.05 §7.2). The server therefore does not declare `percent-deadband`; the `deadband.percent-no-eurange`
   case is a known difference. (`asyncua-percent-deadband` is the analogous entry
   for opcua-asyncio.)
2. **Event WhereClause supports only Equals and OfType (server).** Other operators
   (`GreaterThanOrEqual`, `And`, …) evaluate to false, so an event filter that
   combines OfType with a severity bound selects nothing. The
   `events.of-type-and-severity` case is a known difference against the awcullen
   server (no event is delivered; the client times out).
3. **Thumbprint of a certificate chain (server).** The ReceiverCertificateThumbprint
   of the OpenSecureChannel response is the SHA-1 of the whole SenderCertificate of
   the request (`server/server_secure_channel.go`). When the client sends its
   certificate followed by its issuer, as UA-.NETStandard does by default, that is
   not the thumbprint of its certificate, which OPC 10000-6 v1.05 §6.7.2.3 asks for,
   and the client ends the connection with `BadCertificateInvalid`. A client that
   sends its certificate alone connects. `verify-endpoints.tcp-basic256sha256-signandencrypt-read`
   with the dotnet client is a known difference.
