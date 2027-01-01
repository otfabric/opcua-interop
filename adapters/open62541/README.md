# open62541 adapter (open62541 v1.5.11)

The adapter contract is docs/CONTAINER_CONTRACT.md; this file lists what is
specific to the open62541 adapter.

## Discovery without a None endpoint

open62541's client selects an Endpoint before any service when it has none
configured: it reads the server's Endpoints and keeps those of its own
SecurityPolicies, None alone for a discovery client. Against a server that
offers no None Endpoint it stops with `Bad_IdentityTokenRejected` ("No suitable
endpoint found", `ua_client_connect.c`, v1.5.11) before GetEndpoints returns.
The adapter's discovery client (`client endpoints`, `client find-servers`,
`client find-servers-on-network` and `client register-server` without
`--security-policy`, and the endpoint check before every other client command)
configures the server's None Endpoint instead: a server answers GetEndpoints
(Part 4 §5.5.4), FindServers (§5.5.2) and, as a Discovery Server,
FindServersOnNetwork (§5.5.3) on a channel without message security whatever
Endpoints it offers (§5.5.1). The client of a session has no configured
Endpoint, so the stack still compares the one it selected with the list of the
CreateSession response (§5.7.2). The server flag `--no-none-endpoint` offers no None Endpoint and keeps
None for discovery only; `scripts/features.sh` (`run_no_none`) tests every client
against it.

On a reverse connection (`--reverse-listen`) the stack ignores a configured
Endpoint and selects one all the same, so `client endpoints` and
`client find-servers` still stop with `Bad_IdentityTokenRejected` there when the
server offers no None Endpoint (known deviation
`open62541-reverse-discovery-without-none`). Secured commands work: their client
has the SecurityPolicy of the Endpoint.

## Historical events (`client history-read-events`, `client history-update-events`)

- Sent with the raw `UA_Client_Service_historyRead` / `UA_Client_Service_historyUpdate`
  (ReadEventDetails, UpdateEventDetails, DeleteEventDetails built from the flags).
  `UA_Client_HistoryRead_events` of v1.5.11 is not used: it follows continuation
  points by itself and stops on any status other than Good, `GoodNoData` included,
  so `--num-values`, `--continuation-point` and `--scenario continue` could not be
  honoured with it.
- WhereClause with `--of-type` and `--min-severity`: element 0 is `And(1, 2)`
  (the root, Part 4 §7.7.1), element 1 OfType, element 2
  GreaterThanOrEqual(Severity, UInt16).
- `--scenario continue`: per node, pages follow continuation points up to
  `--max-pages` (default 8, `--num-values` 0 becomes 2), then the last continuation
  point seen is released and reused, as `history-read --scenario continue` does.
  The item carries the last page's `statusCode` / `continuationPoint` and the
  events of all pages in order next to `pages`. Without any continuation point no
  release is sent and `releaseStatusCode` / `reuseAfterReleaseStatusCode` are null.
- Event fields are printed as the server returns them (name = the select path of
  the same index); fewer fields than select clauses are not padded.
- Input errors (exit 2, before connecting): `--release-continuation-point` without
  `--continuation-point`, and `--continuation-point` with more than one `--node`.
- `history-update-events` without `--select` sends the keys of the `--event`
  objects in first-seen order; a key an event lacks is a null Variant. A value
  without `"type"` is a String (JSON string), Boolean, Double (JSON number) or
  LocalizedText (`{"text"}`); typed values use the §12 literal parser, plus
  `{"locale","text"}` for LocalizedText and `{"ns","name"}` for QualifiedName.
- The open62541 server has no event store (v1.5.11 ships none), so the adapter's
  server serves no `History.Events` fixture and does not advertise the
  `history-events` server features.
- `opcua-interop-open62541 test` runs the unit tests of the select-path, filter,
  perform-type and event-value helpers.
