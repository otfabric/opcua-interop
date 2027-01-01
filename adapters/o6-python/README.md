# o6-python adapter (o6, Python over open62541)

[o6-python](https://github.com/o6-automation/o6-python-agpl) by o6 Automation
GmbH, **3.1.2**, AGPL edition, built from source, on CPython **3.15.0**
(`python:3.15.0-slim-trixie`, pinned by digest). Adapter version **0.29.1**,
image `ghcr.io/otfabric/opcua-interop-o6-python`. It implements the CLI
contract of `docs/CONTAINER_CONTRACT.md` (`server`, `client <subcmd>`,
`print-capabilities`, `validate-fixture`, `test`); result envelopes carry
`"adapter": "o6-python"`.

## Licence

**This directory is licensed AGPL-3.0-or-later** ([LICENSE](LICENSE); an SPDX
header in every source file), not MIT like the rest of the repository: the
adapter imports o6, whose source edition is AGPL-3.0-or-later. The image
`opcua-interop-o6-python` is distributed under AGPL-3.0-or-later as a whole
(label `org.opencontainers.image.licenses`).

- o6 is dual-licensed. The wheel `o6` on PyPI is the **commercial** build: it
  stops after about ten minutes without a licence key, and it is never used
  here. The image builds o6 from
  [o6-automation/o6-python-agpl](https://github.com/o6-automation/o6-python-agpl)
  at the commit of tag `v3.1.2`, and the build fails unless the installed o6
  reports `o6.license.edition == "agpl"`.
- Corresponding Source (AGPL-3.0 §6; §13 for the users of the server over the
  network) ships in the image: `/usr/src/o6-python/` holds the o6 source at
  the pinned commit with every submodule the build used (open62541, its mdnsd
  and MQTT-C, UA-Nodeset; `SUBMODULES` lists their commits) as one
  reproducible `tar.xz` with `SHA256SUMS`; `/usr/src/opcua-interop-o6-python/`
  holds this directory (Dockerfile, sources, tests, locks). Licence texts are
  under `/licenses/<component>/`.
- Nothing outside this directory imports or links o6; the other adapters and
  the scripts talk to the image over the network only.

The components and their licences: [THIRD_PARTY_NOTICES.md](../../THIRD_PARTY_NOTICES.md#o6-python-agpl).

```
o6-python/
├── Dockerfile               # source by commit (submodules checked) → wheel → venv; runs the unit tests; non-root (uid 10001)
├── LICENSE                  # AGPL-3.0
├── requirements.in / .txt   # runtime: numpy, hashed lock
├── requirements-build.in / .txt  # o6's build requirements, hashed lock
├── src/opcua_interop_o6/
│   ├── __main__.py          # subcommand dispatch; fd 1 → stderr before o6 is imported (its banner and logs use printf)
│   ├── server.py            # server mode: endpoints, security, users and roles, ready file, push management, --register-with, --reverse-connect
│   ├── fixture.py           # fixture → o6 address space, behaviours, events, history
│   ├── methods.py           # fixture methods (Add, Multiply, Echo, NoArguments, MultipleOutputs, Fail)
│   ├── client.py            # client subcommands
│   ├── pki.py               # test PKI files, PEM / DER, URI SAN
│   ├── common.py            # envelope, status codes, NodeId / value encoding
│   ├── capabilities.py      # print-capabilities
│   └── selftest.py          # `test`
├── tests/                   # unittest suite (run during the image build)
└── testdata/pki/            # public test certificates (no private keys)
```

o6 is a C extension: the image compiles it (open62541 statically, OpenSSL,
the full namespace zero) natively for linux/amd64 and linux/arm64. The locks
are refreshed with the image's Python:

```sh
docker run --rm -v "$PWD:/w" -w /w python:3.15.0-slim-trixie sh -c \
  'pip install -q uv && uv pip compile requirements.in --generate-hashes -o requirements.txt \
   && uv pip compile requirements-build.in --generate-hashes -o requirements-build.txt'
```

## Build and run

```sh
make image-o6-python                   # ghcr.io/otfabric/opcua-interop-o6-python:dev
make run-o6-python                     # server with the baseline fixture on 127.0.0.1:$(PORT), advertised as localhost
docker run --rm ghcr.io/otfabric/opcua-interop-o6-python:dev print-capabilities
docker run --rm ghcr.io/otfabric/opcua-interop-o6-python:dev \
    client read --endpoint opc.tcp://host.docker.internal:4840 --node 'ns=0;i=2259'
```

## What o6 is, and what that means for the evidence

o6 is a Python API over open62541: its own Python layer (address-space and
node API, access control and roles, subscriptions, its asyncio event loop
under open62541's network layer) on an open62541 core that it bundles at a
**development commit of open62541 master** (`7a932c1d`, 2026-12-07, after
v1.5.10). Encoding, SecureChannel, session, the services, the history plugin
and push management are open62541's. So:

- o6-python against the `open62541` adapter (v1.5.11) is two builds of one
  engine, not two independent engines.
- A deviation is attributed below either to the **open62541 core** (the same
  code would show it in any open62541 application of that commit) or to
  **o6's Python layer** (or to this adapter).

## What it provides

`print-capabilities` lists only what works:

| | |
|---|---|
| `clientOperations` | `endpoints`, `find-servers`, `read`, `write`, `browse`, `translate`, `call`, `subscribe`, `subscription-lifecycle`, `event-subscribe`, `history-read`, `register-nodes`, `node-management`, `find-servers-on-network`, `register-server` |
| `clientFeatures` | `channel-lifetime`, `deadband`, `reverse-listen`, `application-uri`, `register-server2`, `x509-user-token` |
| `serverFeatures` | `deadband` (absolute, trigger), `reverse-connect`, `register-with`, `node-management`, `push-management`, `x509-user-token` |
| `securityProfiles` | None; Basic256Sha256 Sign and SignAndEncrypt; Aes128_Sha256_RsaOaep and Aes256_Sha256_RsaPss SignAndEncrypt |
| `userTokenTypes` | Anonymous, UserName, X509 |
| `pubsub` | `supported: false` |

The server builds the fixture with o6's node API (`addObject`, `addVariable`,
`addMethod`, which call open62541's `UA_Server_add*Node`):

- **Methods**: open62541 checks the input arguments against the
  InputArguments property before the callback runs (`BadArgumentsMissing`,
  `BadTooManyArguments`, `BadInvalidArgument` with `BadTypeMismatch`); the
  callbacks only compute.
- **History.Temperature**: open62541's in-memory history database
  (`ServerConfig.setHistoryDatabase`); the five fixture samples are written
  with their timestamps once the server runs. HistoryRead, paging and
  continuation points are open62541's.
- **Events**: `Events.Source` is an event notifier; a `BaseEventType` event
  (`peer-event`, severity 500) is raised every 2 s with o6's `createEvent`.
- **AnalogItems**: the EURange property that open62541 instantiates is set
  from the fixture.
- **DisplayName**: written with the empty locale. open62541 keeps one text
  per locale, so a write with `en` would add a translation and a Read would
  still return the original.
- **Users and roles** (`FixtureAccessControl`): anonymous, the fixture's
  username / password users and, with `--certificate`, X.509 user tokens
  (open62541 checks the token signature and the user certificate against the
  server's trust list before the hook runs). Fixture roles map to o6's
  well-known roles; `SecurityAdmin` only on a SignAndEncrypt session.
- **Push management** (with `--certificate`): open62541's ServerConfiguration
  (`Server.enablePushManagement`, Linux only), for a session with
  `SecurityAdmin` (the `gds-admin` user of `fixtures/gds`); anonymous and
  plain users get `BadUserAccessDenied`. The harness exercises reading the
  trust list, AddCertificate, RemoveCertificate and CreateSigningRequest.
- **Endpoints**: the server listens on every interface (`--bind-address`)
  and advertises `--advertised-host:--advertised-port` first in its
  DiscoveryUrls; GetEndpoints and FindServers echo the EndpointUrl of the
  request, as open62541 does.
- **Trust**: the files of `<pki-dir>/trusted/certs`, `issuers/certs` and the
  CRLs, handed to o6 as DER (open62541 keeps them as given and returns them
  in the push TrustList, which is DER).

The client sends each service as one request through o6's `service<Name>`
calls and its native subscription services. X.509 user tokens use
`ClientConfig.setAuthenticationCert`, always with a DER certificate (see
finding 2 below). `--reverse-listen` runs `Client.startReverseConnect` in a
thread and gives up after `--reverse-timeout-ms` (exit 7), because the call
has no timeout of its own.

## Not provided (refused with exit 2, or not declared)

| What | Why |
|---|---|
| `codec` | o6 has JSON / XML encoders (`o6.encodeJson`, `encodeXml`), but they are not wired to the codec contract (§12) |
| `republish`, `transfer-subscriptions` | o6 3.1.2 exposes no Republish or TransferSubscriptions call on its client |
| `history-read-events`, `history-update-events`; server `history-events` | not wired in the adapter; o6's history database stores values, not events |
| `alarms` (client and server) | Alarms & Conditions are not wired in the adapter |
| `push`, `gds-pull` (client) | o6 has no push-management or GDS client. The server side of push is provided |
| `query` | the Query service set is not wired |
| `--transport-encoding json`, `opc.https`, `opc.wss`, `--https-port`, `--wss-port` | o6 has only the opc.tcp transport with the binary encoding |
| Issued tokens | not offered: the server configures no IssuedToken user token policy, and the contract's client has no issued-token flags |
| `--pubsub-config`, `codec pubsub-*` | o6's PubSub (`o6.pubsub`) is not wired to the contract |
| `--lds`, `--lds-cleanup-timeout`, `--mdns-name`, `--mdns-capability` | the adapter does not run o6 as an LDS or announce it over mDNS |
| `--auditing` | auditing is not turned on |
| ECC policies; `--ecc-dir` (ignored with a warning) | the adapter configures the RSA policies only |
| `--reverse-connect-interval-ms` (accepted, warns) | o6 exposes no reconnect interval; open62541's default applies |

## Findings

Each finding says whether it is the **open62541 core** or **o6's Python
layer**. Deviations that a harness case shows are in
[`tests/known-bugs.tsv`](../../tests/known-bugs.tsv) and
[`docs/COMPATIBILITY.md`](../../docs/COMPATIBILITY.md).

| # | Finding | Layer | Handling |
|---|---|---|---|
| 1 | Push AddCertificate checks the KeyUsage of an application certificate (Part 6 6.2.2; `drivers/gds_receiver/gds_receiver.c:313-333` at `7a932c1d`; v1.5.10 does not) and refuses one without it with `BadCertificateUseNotAllowed`. Up to v0.24.0 the harness's untrusted test certificate was a self-signed CA without KeyUsage and was refused, so RemoveCertificate of it answered `BadInvalidArgument`. That was the fixture, not o6: since v0.24.1 the certificate conforms to Table 50, and the o6 server adds and removes it | open62541 core (correct per Part 6) | none; the known deviations `o6-python-addcertificate-keyusage` and `o6-python-removecertificate-not-added` are removed (v0.24.1) |
| 2 | `UA_ClientConfig_setAuthenticationCert` copies the user certificate into the X509IdentityToken as given but builds its authentication SecurityPolicies from the decoded certificate, then finds the policy for the token by comparing the two (`src/client/ua_client_connect.c`, `getAuthSecurityPolicy`). With a PEM file no policy matches and ActivateSession is never sent (`BadIdentityTokenRejected`, "SecurityPolicy … is not available") | open62541 core | the adapter passes DER |
| 3 | The trust list given to the server is kept byte for byte: PEM files would come back as PEM in the push TrustList, which Part 12 defines as DER | open62541 core | the adapter passes DER |
| 4 | The null ServerNonce of async-opcua's ActivateSession on a None/None channel is refused ("Session cannot be activated with a nonce that is too short"), as with the open62541 client | open62541 core (correct per Part 4; the deviation is async-opcua's) | known deviation `async-opcua-null-session-nonce-o6-python` |
| 5 | Percent deadband: refused with `BadMonitoredItemFilterUnsupported` by the core of earlier o6 releases (build option `UA_ENABLE_DA`, off). The core at `7a932c1d` has no such option and takes the band from the EURange (`src/server/ua_services_monitoreditem.c`) | open62541 core | declared since adapter 0.29.0 |
| 6 | The DisplayName is per locale (see above) | open62541 core | the adapter writes the empty locale |
| 7 | `Client.startReverseConnect` blocks without a timeout | o6 Python layer | the adapter runs it in a thread |
| 8 | `serverUrls` are both the listen sockets and the advertised URLs, and `applicationDescription` cannot be changed while the server runs | o6 Python layer | the adapter binds every interface and sets the advertised DiscoveryUrl before start |
| 9 | Reverse connect: a host name that does not resolve yet fails the asyncio connect (`TCP opening coroutine failed gaierror`); open62541 retries after its interval, so a client that starts later is still dialled | o6 Python layer (event loop) | none needed |
| 10 | o6 starts open62541 with `allPermissionsForAnonymous` (it logs so at startup), so AddNodes / DeleteNodes are allowed to every session; push management still asks for `SecurityAdmin` | o6 Python layer | declared as `node-management`; a test image only |
| 11 | Against the node-opcua server, which on a None channel answers with the old token after a SecureChannel renewal (since 2.190.0 secured channels switch to the new token), the client drops the late response once the old token has expired ("SecurityToken timed out") and the subscription stalls, as with the open62541 client. Depends on publish timing | open62541 core (the deviation is node-opcua's, Part 6 6.7.4) | known deviation `node-opcua-renewal-old-token-o6-python` (may pass) |
| 12 | Without a configured Endpoint the client selects one of the server's Endpoints for its own SecurityPolicies before any service, None only for discovery, and stops with `BadIdentityTokenRejected` when the server offers no None Endpoint (`src/client/ua_client_connect.c`, `responseGetEndpoints`), although a server answers the discovery services without message security whatever Endpoints it offers (Part 4 §5.5.1) | open62541 core | for `endpoints`, `find-servers`, `find-servers-on-network` and `register-server` without message security, and the endpoint check before every other command, the adapter configures the None Endpoint (`ClientConfig.endpoint`); a session still selects its Endpoint |
| 13 | A service call that o6 cannot send at all (the channel is closed) raises `RuntimeError`, not `StatusCodeError` | o6 Python layer | the adapter reports the cleanup DeleteSubscriptions / DeleteMonitoredItems as `BadUnexpectedError` and keeps the outcome of the command |

## Testing

```sh
make image-o6-python       # image build runs the unittest suite
make smoke-o6-python       # single-adapter smoke: fixtures, `test`, SIGTERM
make interop               # with every other adapter, both directions
```

The unit tests (`tests/`, with certificates without private keys in
`testdata/pki/`) run while the image is built. `docker run <image> test` loads
every `fixture.json` under the mounted `/fixtures`, builds its address space
on a server that is not started and compares the values, and checks that
`print-capabilities` declares exactly the client operations the adapter
dispatches.

`scripts/interop.sh` runs the o6-python client against every reference server
and their clients against the o6-python server; the secured channels of
`tests/secure-cases.tsv` (RSA policies, UserName, untrusted certificates in
both directions, X.509 user tokens with the own stack); `--register-with` an
open62541 LDS with `find-servers-on-network` and RegisterServer2. With OT
Fabric's own stack (`make -f own/go-opcua/Makefile interop`) also reverse
connect in both directions and push management with go-opcua as the push
client.
