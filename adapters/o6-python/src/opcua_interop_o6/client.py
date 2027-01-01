# SPDX-License-Identifier: AGPL-3.0-or-later
"""`client` subcommands on the o6 client (docs/CONTAINER_CONTRACT.md §1–§9).

Every service is sent as its own request: o6's `service<Name>` methods for the
services it exposes, and its native subscription services
(`Client._service_createSubscription` and the monitored-item services, the
calls o6's own `Subscription` / `MonitoredItem` classes make) for the
subscription commands, because those classes raise on a Bad monitored item
result and always request TimestampsToReturn Both, where the contract reports
the result and passes `--timestamps` on. The client is used synchronously:
each call blocks until o6's worker thread has the response; notifications
arrive on that thread and are queued here."""

from __future__ import annotations

import base64
import itertools
import os
import queue
import threading
import time

import o6
from o6.ns import ns0

from . import pki
from .common import (
    BAD_TIMEOUT,
    BAD_UNEXPECTED,
    Args,
    AdapterError,
    InputError,
    NsMap,
    Result,
    ServiceError,
    TimeoutFailure,
    TransportError,
    dv_item,
    error_code,
    expanded_str,
    extension_object_json,
    fmt_ua_datetime,
    is_bad,
    is_good,
    lenient_value,
    ltext_json,
    log,
    make_nodeid,
    mk,
    node_class_name,
    nodeid_str,
    parse_datetime,
    parse_nodeid_syntax,
    qname_json,
    sc_value,
    status_json,
    ts_present,
    ua_datetime,
    value_fields,
)

D = ns0.datatypes

OPERATIONS = [
    "endpoints",
    "find-servers",
    "read",
    "write",
    "browse",
    "translate",
    "call",
    "subscribe",
    "subscription-lifecycle",
    "event-subscribe",
    "history-read",
    "register-nodes",
    "node-management",
    "find-servers-on-network",
    "register-server",
]

POLICIES = {
    "None": "http://opcfoundation.org/UA/SecurityPolicy#None",
    "Basic128Rsa15": "http://opcfoundation.org/UA/SecurityPolicy#Basic128Rsa15",
    "Basic256": "http://opcfoundation.org/UA/SecurityPolicy#Basic256",
    "Basic256Sha256": "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256",
    "Aes128_Sha256_RsaOaep": "http://opcfoundation.org/UA/SecurityPolicy#Aes128_Sha256_RsaOaep",
    "Aes256_Sha256_RsaPss": "http://opcfoundation.org/UA/SecurityPolicy#Aes256_Sha256_RsaPss",
}

UA_TCP_BINARY = "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary"

MODES = {"None": 1, "Sign": 2, "SignAndEncrypt": 3}
MODE_NAMES = {1: "None", 2: "Sign", 3: "SignAndEncrypt"}

DEFAULT_APP_URI = "urn:otfabric:opcua-interop:client:o6-python"
UNSUPPORTED_SERVICE = (0x800B0000, 0x80400000, 0x803D0000)  # BadServiceUnsupported, BadNotImplemented, BadNotSupported

# StatusCodes of a connection that did not come about: exit 3 (§5).
_TRANSPORT = {
    0x800A0000,  # BadTimeout
    0x80050000,  # BadCommunicationError
    0x80AC0000,  # BadConnectionRejected
    0x80AE0000,  # BadConnectionClosed
    0x80860000,  # BadSecureChannelClosed
    0x80AD0000,  # BadDisconnect
    0x808A0000,  # BadNotConnected
    0x80820000,  # BadTcpEndpointUrlInvalid
    0x807E0000,  # BadServerNotConnected
    0x80830000,  # BadRequestInterrupted
    0x80130000,  # BadSecurityChecksFailed
    0x80120000,  # BadCertificateInvalid
    0x801A0000,  # BadCertificateUntrusted
    0x80140000,  # BadCertificateTimeInvalid
    0x80150000,  # BadCertificateIssuerTimeInvalid
    0x80160000,  # BadCertificateHostNameInvalid
    0x80170000,  # BadCertificateUriInvalid
    0x80180000,  # BadCertificateUseNotAllowed
    0x80190000,  # BadCertificateIssuerUseNotAllowed
    0x801B0000,  # BadCertificateRevocationUnknown
    0x801C0000,  # BadCertificateIssuerRevocationUnknown
    0x801D0000,  # BadCertificateRevoked
    0x801E0000,  # BadCertificateIssuerRevoked
    0x810D0000,  # BadCertificateChainIncomplete
    0x80550000,  # BadSecurityPolicyRejected
    0x80E60000,  # BadSecurityModeRejected
    0x80BE0000,  # BadServerUriInvalid
}

TIMESTAMPS = {
    "Source": D.TimestampsToReturn.SOURCE,
    "Server": D.TimestampsToReturn.SERVER,
    "Both": D.TimestampsToReturn.BOTH,
    "Neither": D.TimestampsToReturn.NEITHER,
}

_names = itertools.count(1)


def _timestamps(args: Args):
    v = args.get("--timestamps", "Both")
    if v not in TIMESTAMPS:
        raise InputError("--timestamps must be Source, Server, Both or Neither")
    return TIMESTAMPS[v]


def _code(exc: BaseException) -> int:
    c = error_code(exc)
    return c if c is not None else BAD_UNEXPECTED


def _svc(resp) -> int:
    return sc_value(resp.responseHeader.serviceResult)


# ── Connection ────────────────────────────────────────────────────────────────


class Conn:
    def __init__(self, args: Args):
        self.args = args
        self.endpoint = args.get("--endpoint")
        if not self.endpoint:
            raise InputError("missing --endpoint")
        self.cto = args.float("--connect-timeout", 5.0)
        self.rto = args.float("--request-timeout", 5.0)
        self.dto = args.float("--disconnect-timeout", 2.0)
        self.policy = args.get("--security-policy", "None")
        self.mode = args.get("--security-mode", "None")
        if self.policy not in POLICIES:
            extra = " (the adapter does not configure o6's ECC security policies)" if self.policy.startswith("ECC_") else ""
            raise InputError(f"--security-policy {self.policy} is not supported by the o6-python adapter{extra}")
        if self.mode not in MODES:
            raise InputError(f"--security-mode must be None, Sign or SignAndEncrypt, got {self.mode}")
        if (self.policy == "None") != (self.mode == "None"):
            raise InputError(f"--security-policy {self.policy} with --security-mode {self.mode}")
        self.cert = args.get("--certificate")
        self.key = args.get("--private-key")
        if self.policy != "None" and not (self.cert and self.key):
            raise InputError("--certificate and --private-key are required with a non-None --security-policy")
        self.trust = args.all("--trust-list")
        self.username = args.get("--username")
        self.password = args.get("--password")
        self.user_cert = args.get("--user-certificate")
        self.user_key = args.get("--user-private-key")
        if bool(self.user_cert) != bool(self.user_key):
            raise InputError("--user-certificate and --user-private-key go together")
        if self.user_cert and self.username is not None:
            raise InputError("--user-certificate and --username are mutually exclusive")
        self.lifetime = args.int("--channel-lifetime-ms", 0)
        self.app_uri_flag = args.get("--application-uri")
        self.reverse_port = args.int("--reverse-listen", 0)
        self.reverse_timeout = args.int("--reverse-timeout-ms", 30000)
        self.reverse_uri = args.get("--reverse-server-uri")
        self.client: o6.Client | None = None
        self.nsmap = NsMap()

    # -- o6 clients ------------------------------------------------------------

    def _read(self, path: str, flag: str) -> bytes:
        try:
            with open(path, "rb") as f:
                return f.read()
        except OSError as e:
            raise InputError(f"{flag} {path}: {e}")

    def _new(self, secured: bool) -> o6.Client:
        kw: dict = {"name": f"c{os.getpid()}_{next(_names)}"}
        if secured and self.policy != "None":
            kw["certificate"] = self._read(self.cert, "--certificate")
            kw["privateKey"] = self._read(self.key, "--private-key")
            kw["securityPolicy"] = POLICIES[self.policy]
            kw["securityMode"] = MODES[self.mode]
        elif secured:
            kw["securityPolicy"] = POLICIES["None"]
            kw["securityMode"] = MODES["None"]
        if self.cert and self.key and "certificate" not in kw and secured:
            # A None channel with a certificate: o6 uses it for the user token.
            kw["certificate"] = self._read(self.cert, "--certificate")
            kw["privateKey"] = self._read(self.key, "--private-key")
        if self.trust:
            kw["trustList"] = [self._read(p, "--trust-list") for p in self.trust]
        else:
            # §1: without --trust-list every server certificate is accepted.
            kw["acceptAllCertificates"] = True
        uri = self.app_uri_flag
        if not uri and self.cert:
            uri = pki.certificate_uri(self.cert)
        kw["applicationUri"] = uri or DEFAULT_APP_URI
        if secured and self.username is not None:
            kw["username"] = self.username
            kw["password"] = self.password or ""
            kw["allowNonePolicyPassword"] = True
        try:
            c = o6.Client(self.endpoint, **kw)
        except (ValueError, TypeError, RuntimeError) as e:
            raise AdapterError(f"cannot configure the o6 client: {e}")
        except o6.StatusCodeError as e:
            raise AdapterError(f"cannot use the client certificate / key: {e}", _code(e))
        cfg = c.config
        cfg.timeout = int(max(self.cto, self.rto) * 1000)
        if self.lifetime > 0:
            cfg.secureChannelLifeTime = self.lifetime
        if secured and self.user_cert:
            try:
                # DER: open62541 copies the bytes into the X509IdentityToken as
                # they are, but builds its authentication SecurityPolicies from
                # the decoded certificate and later finds the one for the token
                # by comparing the two. A PEM file would leave no policy
                # (BadIdentityTokenRejected, "SecurityPolicy ... is not available").
                cfg.setAuthenticationCert(
                    pki.der_of(self._read(self.user_cert, "--user-certificate")),
                    self._read(self.user_key, "--user-private-key"),
                )
            except (o6.StatusCodeError, ValueError) as e:
                raise AdapterError(f"cannot use the user certificate / key: {e}", _code(e))
        return c

    def _discovery(self) -> o6.Client:
        """A client for the discovery services at the endpoint, on a SecureChannel
        without message security and without a Session. A server answers them there
        whatever Endpoints it offers (Part 4 5.5.1 to 5.5.4). Without a configured
        Endpoint the open62541 core first selects one of the server's Endpoints for
        the client's own SecurityPolicies (None only here) and, when the server
        offers no None Endpoint, stops with BadIdentityTokenRejected. The None
        Endpoint configured here skips that selection. On a reverse connection the
        core ignores a configured Endpoint."""
        c = self._new(secured=False)
        if not self.reverse_port:
            c.config.endpoint = mk(
                D.EndpointDescription,
                endpointUrl=self.endpoint,
                securityMode=D.MessageSecurityMode.NONE,
                securityPolicyUri=POLICIES["None"],
                transportProfileUri=UA_TCP_BINARY,
            )
        return c

    def _open(self, c: o6.Client, no_session: bool) -> None:
        try:
            if self.reverse_port:
                self._reverse(c)
            elif no_session:
                c.connect(noSession=True)
            else:
                c.connect(createDefaultSubscription=False)
        except AdapterError:
            _quiet_disconnect(c)
            raise
        except o6.StatusCodeError as e:
            _quiet_disconnect(c)
            code = _code(e)
            if code in _TRANSPORT:
                raise TransportError(f"connect to {self.endpoint} failed: {e}", code)
            raise ServiceError(f"connect: {e}", code)
        except (OSError, RuntimeError) as e:
            _quiet_disconnect(c)
            raise TransportError(f"connect to {self.endpoint} failed: {e}", BAD_UNEXPECTED)

    def _reverse(self, c: o6.Client) -> None:
        """--reverse-listen: listen for the server's ReverseHello (Part 6
        §7.1.3). o6's startReverseConnect returns once a server has connected
        and the session is activated, and has no timeout of its own: it runs
        on a daemon thread, and --reverse-timeout-ms ends the wait (exit 7)."""
        done: dict = {}

        def listen() -> None:
            try:
                c.startReverseConnect(self.reverse_port)
                done["ok"] = True
            except BaseException as e:  # noqa: BLE001
                done["error"] = e

        t = threading.Thread(target=listen, name="reverse-listen", daemon=True)
        t.start()
        t.join(self.reverse_timeout / 1000.0)
        if t.is_alive():
            raise TimeoutFailure(
                f"no reverse connection on port {self.reverse_port} within {self.reverse_timeout} ms", BAD_TIMEOUT
            )
        if "error" in done:
            raise done["error"]
        if self.reverse_uri is not None:
            arr = c.read(o6.NodeId(2254))  # Server/ServerArray: [0] is the server's ApplicationUri
            first = str(list(arr)[0]) if arr is not None and len(arr) else ""
            if first != self.reverse_uri:
                raise TransportError(
                    f"the reverse-connected server is {first!r}, not {self.reverse_uri!r}", 0x80BE0000
                )

    def endpoints(self) -> list:
        # With --reverse-listen the server's connection carries a session
        # with the security of the flags; otherwise a None channel.
        c = self._new(secured=True) if self.reverse_port else self._discovery()
        self._open(c, no_session=True)
        try:
            req = mk(D.GetEndpointsRequest, endpointUrl=self.endpoint)
            resp = c.serviceGetEndpoints(req)
            if not is_good(_svc(resp)):
                raise ServiceError("GetEndpoints failed", _svc(resp))
            return list(resp.endpoints)
        finally:
            _quiet_disconnect(c)

    def check_endpoint(self) -> None:
        """§9: an endpoint with the requested SecurityPolicy and mode, or exit 3."""
        if self.reverse_port:
            return
        eps = self.endpoints()
        want = POLICIES[self.policy]
        if not any(str(e.securityPolicyUri) == want and int(e.securityMode) == MODES[self.mode] for e in eps):
            raise TransportError(
                f"no endpoint with SecurityPolicy={self.policy} and MessageSecurityMode={self.mode} at {self.endpoint}"
            )

    def connect(self) -> "Conn":
        self.check_endpoint()
        c = self._new(secured=True)
        self._open(c, no_session=False)
        self.client = c
        self.refresh_namespaces()
        return self

    def channel(self) -> o6.Client:
        """A SecureChannel without a Session, with the security of the flags."""
        if self.policy == "None" and not self.reverse_port:
            c = self._discovery()
        else:
            self.check_endpoint()
            c = self._new(secured=True)
        self._open(c, no_session=True)
        return c

    def refresh_namespaces(self) -> None:
        uris = []
        try:
            arr = self.client.read(o6.NodeId(2255))
            uris = [str(u) for u in (arr if arr is not None else [])]
        except o6.StatusCodeError as e:
            log(f"warn: cannot read the NamespaceArray: {e}")
        self.nsmap = NsMap(getattr(self.client, "_namespace_snapshot", None), uris)

    def close(self) -> None:
        if self.client is not None:
            _quiet_disconnect(self.client)
            self.client = None

    def resolve(self, s: str):
        uri, ns, kind, ident = parse_nodeid_syntax(s)
        if uri is not None:
            if uri not in self.nsmap.uris:
                raise InputError(f"unknown namespace URI: {uri}")
            ns = self.nsmap.uris.index(uri)
        return make_nodeid(kind, ident, self.nsmap.process(ns))

    def nid(self, n) -> str:
        return nodeid_str(n, self.nsmap)

    def value(self, t: str, lit: str):
        return lenient_value(t, lit, self.nsmap)

    def native(self, fn):
        """Run one of o6's native (awaitable) service calls on its loop."""
        return self.client._run_on_loop(fn)


def _quiet_disconnect(c) -> None:
    try:
        c.disconnect()
    except Exception:  # noqa: BLE001
        pass


# ── Subscriptions ─────────────────────────────────────────────────────────────


class Sub:
    """A subscription; data-change values and event field maps go to queues,
    one per client handle."""

    def __init__(self, conn: Conn):
        self.conn = conn
        self.result = None
        self.queues: dict[int, queue.Queue] = {}

    def create(self, interval: float, lifetime: int = 10000, keepalive: int = 10) -> "Sub":
        req = mk(
            D.CreateSubscriptionRequest,
            requestedPublishingInterval=float(interval),
            requestedLifetimeCount=lifetime,
            requestedMaxKeepAliveCount=keepalive,
            maxNotificationsPerPublish=0,
            publishingEnabled=True,
            priority=0,
        )
        c = self.conn.client
        resp = self.conn.native(lambda: c._service_createSubscription(req, None, None, None))
        if not is_good(_svc(resp)):
            raise ServiceError("CreateSubscription failed", _svc(resp))
        self.result = resp
        return self

    @property
    def id(self) -> int:
        return int(self.result.subscriptionId)

    def monitor(self, nodeid, *, handle=1, sampling=100.0, queue_size=1, discard=True, flt=None,
                ts=D.TimestampsToReturn.BOTH, events=False):
        q: queue.Queue = queue.Queue()
        self.queues[handle] = q
        params = mk(D.MonitoringParameters, clientHandle=handle, samplingInterval=float(sampling),
                    queueSize=queue_size, discardOldest=discard)
        if flt is not None:
            params.filter = o6.ExtensionObject(flt)
        item = mk(
            D.MonitoredItemCreateRequest,
            itemToMonitor=mk(D.ReadValueId, nodeId=nodeid, attributeId=12 if events else 13),
            monitoringMode=D.MonitoringMode.REPORTING,
            requestedParameters=params,
        )
        req = mk(D.CreateMonitoredItemsRequest, subscriptionId=self.id, timestampsToReturn=ts, itemsToCreate=[item])
        c = self.conn.client
        if events:
            resp = self.conn.native(lambda: c._service_createMonitoredItems_event(req, q.put, None, None))
        else:
            resp = self.conn.native(lambda: c._service_createMonitoredItems_datachange(req, q.put, None, None))
        if not is_good(_svc(resp)):
            raise ServiceError("CreateMonitoredItems failed", _svc(resp))
        return resp.results[0]

    def next(self, handle: int, timeout: float):
        try:
            return self.queues[handle].get(timeout=max(0.0, timeout))
        except queue.Empty:
            return None

    def drain(self, seconds: float, handle: int = 1) -> list:
        out = []
        deadline = time.monotonic() + seconds
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            v = self.next(handle, rem)
            if v is None:
                break
            out.append(v)
        return out

    def set_publishing(self, enabled: bool):
        req = mk(D.SetPublishingModeRequest, publishingEnabled=enabled, subscriptionIds=[self.id])
        c = self.conn.client
        return self.conn.native(lambda: c._service_setPublishingMode(req))

    def set_monitoring(self, mid: int, mode):
        req = mk(D.SetMonitoringModeRequest, subscriptionId=self.id, monitoringMode=mode, monitoredItemIds=[mid])
        c = self.conn.client
        return self.conn.native(lambda: c._service_setMonitoringMode(req))

    def delete_items(self, mids: list[int]) -> int:
        req = mk(D.DeleteMonitoredItemsRequest, subscriptionId=self.id, monitoredItemIds=mids)
        c = self.conn.client
        try:
            resp = self.conn.native(lambda: c._service_deleteMonitoredItems(req))
        except o6.StatusCodeError as e:
            return _code(e)
        except RuntimeError as e:
            return _unsent("DeleteMonitoredItems", e)
        if not is_good(_svc(resp)):
            return _svc(resp)
        return sc_value(resp.results[0]) if resp.results else 0

    def delete(self) -> int:
        req = mk(D.DeleteSubscriptionsRequest, subscriptionIds=[self.id])
        c = self.conn.client
        try:
            resp = self.conn.native(lambda: c._service_deleteSubscriptions(req))
        except o6.StatusCodeError as e:
            return _code(e)
        except RuntimeError as e:
            return _unsent("DeleteSubscriptions", e)
        if not is_good(_svc(resp)):
            return _svc(resp)
        return sc_value(resp.results[0]) if resp.results else 0


def _unsent(service: str, e: Exception) -> int:
    """o6 raises RuntimeError when it cannot send a request at all (the
    session or channel is gone, for example after a stalled subscription).
    The cleanup of a command reports that as BadUnexpectedError and leaves
    the outcome of the command (a timeout, say) as it was."""
    log(f"warn: {service} not sent: {e}")
    return BAD_UNEXPECTED


def _write_int32(conn: Conn, nodeid, v: int) -> None:
    req = mk(D.WriteRequest, nodesToWrite=[mk(D.WriteValue, nodeId=nodeid, attributeId=13, value=o6.DataValue(o6.Int32(v)))])
    conn.client.serviceWrite(req)


def _read_request(ids, ts, index_range=None, attr=13):
    rvs = []
    for i in ids:
        rv = mk(D.ReadValueId, nodeId=i, attributeId=attr)
        if index_range:
            rv.indexRange = index_range
        rvs.append(rv)
    return mk(D.ReadRequest, maxAge=0.0, timestampsToReturn=ts, nodesToRead=rvs)


# ── Commands ──────────────────────────────────────────────────────────────────


def cmd_endpoints(args: Args, r: Result) -> int:
    conn = Conn(args)
    for e in conn.endpoints():
        cert = bytes(e.serverCertificate or b"")
        r.add({
            "url": str(e.endpointUrl),
            "securityPolicy": str(e.securityPolicyUri),
            "securityMode": MODE_NAMES.get(int(e.securityMode), "Invalid"),
            "serverCertificate": base64.b64encode(cert).decode() if cert else None,
        })
    return 0


def cmd_find_servers(args: Args, r: Result) -> int:
    conn = Conn(args)
    c = conn._discovery()
    conn._open(c, no_session=True)
    try:
        resp = c.serviceFindServers(mk(D.FindServersRequest, endpointUrl=conn.endpoint))
    finally:
        _quiet_disconnect(c)
    if not is_good(_svc(resp)):
        r.set_service(_svc(resp)).fail("service", "FindServers failed")
        return 4
    for a in resp.servers:
        r.add({
            "applicationUri": str(a.applicationUri or ""),
            "applicationName": ltext_json(a.applicationName),
            "productUri": str(a.productUri or ""),
            "discoveryUrls": [str(u) for u in (a.discoveryUrls or []) if u is not None],
        })
    return 0


def cmd_read(args: Args, r: Result) -> int:
    nodes = args.all("--node")
    if not nodes:
        raise InputError("missing --endpoint or --node")
    conn = Conn(args)
    for n in nodes:
        parse_nodeid_syntax(n)
    ts = _timestamps(args)
    conn.connect()
    try:
        ids = [conn.resolve(n) for n in nodes]
        resp = conn.client.serviceRead(_read_request(ids, ts, args.get("--index-range")))
        if not is_good(_svc(resp)):
            r.set_service(_svc(resp)).fail("service", "Read failed")
            return 4
        any_bad = False
        dvs = list(resp.results)
        for nid, dv in zip(ids, dvs):
            item = {"nodeId": conn.nid(nid), "statusCode": status_json(dv.status)}
            item.update(value_fields(dv.value, conn.nsmap))
            if ts_present(dv.sourceTimestamp):
                item["sourceTimestamp"] = fmt_ua_datetime(dv.sourceTimestamp)
            if ts_present(dv.serverTimestamp):
                item["serverTimestamp"] = fmt_ua_datetime(dv.serverTimestamp)
            r.add(item)
            if not is_good(dv.status):
                any_bad = True
        if len(ids) == 1 and dvs:
            r.set_service(dvs[0].status)
        if any_bad:
            r.success = False
            return 4
        return 0
    finally:
        conn.close()


def cmd_write(args: Args, r: Result) -> int:
    nodes, types, values = args.all("--node"), args.all("--type"), args.all("--value")
    if not nodes or len(nodes) != len(types) or len(nodes) != len(values):
        raise InputError("write requires equal counts of --node, --type, and --value")
    conn = Conn(args)
    for n in nodes:
        parse_nodeid_syntax(n)
    conn.connect()
    try:
        ids = [conn.resolve(n) for n in nodes]
        wvs = []
        for i, t, v in zip(ids, types, values):
            wv = mk(D.WriteValue, nodeId=i, attributeId=13, value=o6.DataValue(conn.value(t, v)))
            if args.get("--index-range"):
                wv.indexRange = args.get("--index-range")
            wvs.append(wv)
        resp = conn.client.serviceWrite(mk(D.WriteRequest, nodesToWrite=wvs))
        if not is_good(_svc(resp)):
            r.set_service(_svc(resp)).fail("service", "Write failed")
            return 4
        res = list(resp.results)
        first_bad = None
        for nid, sc in zip(ids, res):
            r.add({"nodeId": conn.nid(nid), "statusCode": status_json(sc)})
            if not is_good(sc) and first_bad is None:
                first_bad = sc
        if len(ids) == 1 and res:
            r.set_service(res[0])
        elif first_bad is not None:
            r.set_service(first_bad)
        if first_bad is not None:
            r.success = False
            return 4
        return 0
    finally:
        conn.close()


def _ref_json(conn: Conn, rd) -> dict:
    return {
        "referenceTypeId": conn.nid(rd.referenceTypeId),
        "isForward": bool(rd.isForward),
        "nodeId": conn.nid(rd.nodeId),
        "browseName": qname_json(rd.browseName, conn.nsmap),
        "displayName": ltext_json(rd.displayName),
        "nodeClass": node_class_name(rd.nodeClass),
    }


def cmd_browse(args: Args, r: Result) -> int:
    node = args.get("--node", "i=85")
    parse_nodeid_syntax(node)
    conn = Conn(args)
    conn.connect()
    try:
        nid = conn.resolve(node)
        bd = mk(
            D.BrowseDescription,
            nodeId=nid,
            browseDirection=D.BrowseDirection.FORWARD,
            referenceTypeId=o6.NodeId(33),  # HierarchicalReferences
            includeSubtypes=args.get("--include-subtypes", "true").lower() not in ("false", "0"),
            nodeClassMask=args.int("--node-class-mask", 0),
            resultMask=args.int("--result-mask", 63),
        )
        req = mk(D.BrowseRequest, nodesToBrowse=[bd], requestedMaxReferencesPerNode=args.int("--max-refs", 0))
        resp = conn.client.serviceBrowse(req)
        if not is_good(_svc(resp)):
            r.set_service(_svc(resp)).fail("service", "Browse failed")
            return 4
        first = resp.results[0]
        refs = list(first.references or [])
        cp = bytes(first.continuationPoint or b"")
        while cp:
            nresp = conn.client.serviceBrowseNext(
                mk(D.BrowseNextRequest, releaseContinuationPoints=False, continuationPoints=[cp])
            )
            if not is_good(_svc(nresp)) or not nresp.results:
                break
            nxt = nresp.results[0]
            refs.extend(nxt.references or [])
            cp = bytes(nxt.continuationPoint or b"")
            if not is_good(nxt.statusCode):
                break
        r.set_service(first.statusCode)
        for rd in refs:
            r.add(_ref_json(conn, rd))
        if not is_good(first.statusCode):
            r.success = False
            return 4
        return 0
    finally:
        conn.close()


def cmd_translate(args: Args, r: Result) -> int:
    start = args.get("--starting-node", "i=85")
    path = args.get("--path")
    if not path:
        raise InputError("missing --path")
    segs = [s for s in path.split(".") if s]
    if not segs:
        raise InputError("empty --path")
    ns = args.int("--namespace", 0)
    parse_nodeid_syntax(start)
    conn = Conn(args)
    conn.connect()
    try:
        sid = conn.resolve(start)
        pns = conn.nsmap.process(ns)
        rp = mk(D.RelativePath, elements=[
            mk(D.RelativePathElement, referenceTypeId=o6.NodeId(33), isInverse=False, includeSubtypes=True,
               targetName=o6.QualifiedName(pns, s))
            for s in segs
        ])
        req = mk(D.TranslateBrowsePathsToNodeIdsRequest, browsePaths=[mk(D.BrowsePath, startingNode=sid, relativePath=rp)])
        resp = conn.client.serviceTranslateBrowsePathsToNodeIds(req)
        if not is_good(_svc(resp)):
            r.set_service(_svc(resp)).fail("service", "TranslateBrowsePathsToNodeIds failed")
            return 4
        res = resp.results[0]
        r.add({"statusCode": status_json(res.statusCode), "targets": [conn.nid(t.targetId) for t in res.targets or []]})
        if not is_good(res.statusCode):
            r.success = False
            return 4
        return 0
    finally:
        conn.close()


def cmd_call(args: Args, r: Result) -> int:
    obj, meth = args.get("--object"), args.get("--method")
    if not obj or not meth:
        raise InputError("missing --endpoint, --object, or --method")
    specs = []
    for spec in args.all("--input"):
        t, sep, v = spec.partition(":")
        if sep:
            specs.append((t, v))
    parse_nodeid_syntax(obj)
    parse_nodeid_syntax(meth)
    conn = Conn(args)
    conn.connect()
    try:
        oid, mid = conn.resolve(obj), conn.resolve(meth)
        inputs = [conn.value(t, v) for t, v in specs]
        req = mk(D.CallRequest, methodsToCall=[mk(D.CallMethodRequest, objectId=oid, methodId=mid, inputArguments=inputs)])
        resp = conn.client.serviceCall(req)
        if not is_good(_svc(resp)):
            r.set_service(_svc(resp)).fail("service", "Call failed")
            return 4
        res = resp.results[0]
        r.set_service(res.statusCode)
        r.add({
            "objectNodeId": conn.nid(oid),
            "methodNodeId": conn.nid(mid),
            "statusCode": status_json(res.statusCode),
            "outputArguments": [value_fields(v, conn.nsmap)["value"] for v in res.outputArguments or []],
        })
        if not is_good(res.statusCode):
            r.success = False
            return 4
        return 0
    finally:
        conn.close()


TRIGGERS = {
    "Status": D.DataChangeTrigger.STATUS,
    "StatusValue": D.DataChangeTrigger.STATUS_VALUE,
    "StatusValueTimestamp": D.DataChangeTrigger.STATUS_VALUE_TIMESTAMP,
}


def _filter_result(fr, conn: Conn):
    if fr is None:
        return None
    if isinstance(fr, o6.ExtensionObject) and getattr(fr, "body", None) is None:
        return None
    eo = extension_object_json(fr, conn.nsmap)
    if not eo:
        return None
    return {"typeId": eo["typeId"]} if "typeId" in eo else {"typeId": eo.get("dataTypeName", type(fr).__name__)}


def cmd_subscribe(args: Args, r: Result) -> int:
    node = args.get("--node")
    if not node:
        raise InputError("missing --endpoint or --node")
    pi = args.float("--publishing-interval-ms", 500.0)
    si = args.float("--sampling-interval-ms", 100.0)
    want = args.int("--notifications", 5)
    timeout_ms = args.int("--timeout-ms", 10000)
    qs = args.int("--queue-size", 1)
    discard = args.bool("--discard-oldest", True)
    ts = _timestamps(args)
    db_abs, db_pct, trig = args.get("--deadband-absolute"), args.get("--deadband-percent"), args.get("--trigger")
    use_filter = db_abs is not None or db_pct is not None or trig is not None
    flt = None
    trig_name = trig or "StatusValue"
    db_name = "Absolute" if db_abs is not None else "Percent" if db_pct is not None else "None"
    db_value = 0.0
    if use_filter:
        if db_abs is not None and db_pct is not None:
            raise InputError("--deadband-absolute and --deadband-percent are mutually exclusive")
        if trig_name not in TRIGGERS:
            raise InputError("--trigger must be Status, StatusValue or StatusValueTimestamp")
        try:
            db_value = float(db_abs if db_abs is not None else db_pct if db_pct is not None else 0.0)
        except ValueError:
            raise InputError("invalid deadband value")
        flt = mk(D.DataChangeFilter, trigger=TRIGGERS[trig_name],
                 deadbandType=1 if db_abs is not None else 2 if db_pct is not None else 0, deadbandValue=db_value)
    parse_nodeid_syntax(node)
    conn = Conn(args)
    conn.connect()
    try:
        nid = conn.resolve(node)
        sub = Sub(conn).create(pi)
        mres = sub.monitor(nid, sampling=si, queue_size=max(1, qs), discard=discard, flt=flt, ts=ts)
        notes: list[dict] = []
        timed_out = False
        if is_good(mres.statusCode):
            deadline = time.monotonic() + timeout_ms / 1000.0
            while len(notes) < want:
                dv = sub.next(1, deadline - time.monotonic())
                if dv is None:
                    timed_out = True
                    break
                item = {"sequenceNumber": len(notes) + 1}
                item.update(dv_item(dv, conn.nsmap))
                notes.append(item)
        res = sub.result
        item = {
            "nodeId": conn.nid(nid),
            "subscriptionId": int(res.subscriptionId),
            "revisedPublishingInterval": float(res.revisedPublishingInterval),
            "revisedLifetimeCount": int(res.revisedLifetimeCount),
            "revisedMaxKeepAliveCount": int(res.revisedMaxKeepAliveCount),
            "monitoredItemStatusCode": status_json(mres.statusCode),
        }
        if use_filter:
            item["monitoredItemId"] = int(mres.monitoredItemId or 0)
            item["revisedSamplingInterval"] = float(mres.revisedSamplingInterval or 0.0)
            item["revisedQueueSize"] = int(mres.revisedQueueSize or 0)
            item["filter"] = {"trigger": trig_name, "deadbandType": db_name, "deadbandValue": db_value}
            item["filterResult"] = _filter_result(mres.filterResult, conn)
        item["notifications"] = notes
        r.add(item)
        r.set_service(mres.statusCode)
        sub.delete()
        if not is_good(mres.statusCode):
            r.fail("service", "CreateMonitoredItems rejected the monitored item")
            return 4
        if timed_out:
            r.fail("timeout", "timeout waiting for notifications")
            return 7
        return 0
    finally:
        conn.close()


def _int32_values(dvs) -> tuple[list[int], bool]:
    values, overflow = [], False
    for dv in dvs:
        v = dv.value
        if v is not None and not isinstance(v, (bool,)) and getattr(v, "dtype", None) is not None and str(v.dtype) == "int32":
            values.append(int(v))
        if sc_value(dv.status) & 0x480:
            overflow = True
    return values, overflow


def cmd_subscription_lifecycle(args: Args, r: Result) -> int:
    node, scenario = args.get("--node"), args.get("--scenario")
    if not node or not scenario:
        raise InputError("missing --endpoint, --node, or --scenario")
    if scenario not in ("revise", "publishing-mode", "monitoring-mode", "delete"):
        raise InputError(f"unknown scenario: {scenario}")
    timeout_ms = args.int("--timeout-ms", 15000)
    collect = max(2.0, min(timeout_ms / 1000.0 - 2.0, 5.0))
    parse_nodeid_syntax(node)
    conn = Conn(args)
    conn.connect()
    try:
        nid = conn.resolve(node)
        src = D.TimestampsToReturn.SOURCE
        if scenario == "revise":
            sub = Sub(conn).create(1.0, lifetime=5, keepalive=10)
            res = sub.result
            sub.delete()
            rpi, rlt, rmk = float(res.revisedPublishingInterval), int(res.revisedLifetimeCount), int(res.revisedMaxKeepAliveCount)
            ok = rlt >= 3 * rmk and rpi >= 10.0
            r.add({
                "subscriptionId": int(res.subscriptionId),
                "requestedPublishingInterval": 1,
                "requestedLifetimeCount": 5,
                "requestedMaxKeepAliveCount": 10,
                "revisedPublishingInterval": rpi,
                "revisedLifetimeCount": rlt,
                "revisedMaxKeepAliveCount": rmk,
            })
            r.success = ok
            return 0 if ok else 4

        if scenario == "publishing-mode":
            sub = Sub(conn).create(500.0)
            m = sub.monitor(nid, sampling=0.0, queue_size=3, discard=True, ts=src)
            if not is_good(m.statusCode):
                sub.delete()
                r.set_service(m.statusCode).fail("service", "CreateMonitoredItem failed")
                return 4
            sub.drain(0.5)
            sub.set_publishing(False)
            for v in range(1, 6):
                _write_int32(conn, nid, v)
            time.sleep(0.2)
            sub.set_publishing(True)
            dvs = sub.drain(collect)
            sub.delete()
            values, overflow = _int32_values(dvs)
            if len(values) < 5:
                overflow = True
            ok = values[-3:] == [3, 4, 5] if len(values) >= 3 else (bool(values) and values[-1] == 5)
            res = sub.result
            r.add({
                "subscriptionId": sub.id,
                "revisedPublishingInterval": float(res.revisedPublishingInterval),
                "revisedLifetimeCount": int(res.revisedLifetimeCount),
                "revisedMaxKeepAliveCount": int(res.revisedMaxKeepAliveCount),
                "overflow": overflow,
                "values": values,
            })
            r.success = ok
            return 0 if ok else 4

        if scenario == "monitoring-mode":
            sub = Sub(conn).create(100.0)
            m = sub.monitor(nid, sampling=0.0, queue_size=5, discard=True, ts=src)
            if not is_good(m.statusCode):
                sub.delete()
                r.set_service(m.statusCode).fail("service", "CreateMonitoredItem failed")
                return 4
            mid = int(m.monitoredItemId)
            sub.drain(0.5)
            sub.set_monitoring(mid, D.MonitoringMode.DISABLED)
            _write_int32(conn, nid, 100)
            disabled = len(sub.drain(0.3))
            sub.set_monitoring(mid, D.MonitoringMode.SAMPLING)
            _write_int32(conn, nid, 101)
            _write_int32(conn, nid, 102)
            sampling = len(sub.drain(0.3))
            sub.set_monitoring(mid, D.MonitoringMode.REPORTING)
            _write_int32(conn, nid, 103)
            reporting = len(sub.drain(collect))
            sub.delete()
            ok = disabled == 0 and reporting >= 1
            r.add({
                "subscriptionId": sub.id,
                "modeSteps": [
                    {"mode": "Disabled", "notificationCount": disabled},
                    {"mode": "Sampling", "notificationCount": sampling},
                    {"mode": "Reporting", "notificationCount": reporting},
                ],
            })
            r.success = ok
            return 0 if ok else 4

        # delete
        sub = Sub(conn).create(500.0)
        m = sub.monitor(nid, sampling=100.0, queue_size=1, ts=src)
        if not is_good(m.statusCode):
            sub.delete()
            r.set_service(m.statusCode).fail("service", "CreateMonitoredItem failed")
            return 4
        mid = int(m.monitoredItemId)
        sid = sub.id
        m1, m2 = sub.delete_items([mid]), sub.delete_items([mid])
        s1, s2 = sub.delete(), sub.delete()
        ok = is_bad(m2) and is_bad(s2)
        r.add({
            "subscriptionId": sid,
            "deleteMonitoredItem": {"first": status_json(m1), "second": status_json(m2)},
            "deleteSubscription": {"first": status_json(s1), "second": status_json(s2)},
        })
        r.success = ok
        return 0 if ok else 4
    finally:
        conn.close()


EVENT_FIELDS = ["EventId", "EventType", "SourceName", "Message", "Severity", "Time"]


def _sao(*path, type_id=2041, attr=13):
    return mk(D.SimpleAttributeOperand, typeDefinitionId=o6.NodeId(type_id),
              browsePath=[o6.QualifiedName(0, p) for p in path], attributeId=attr)


def _event_key(path: list[str]) -> str:
    """The key of a select clause in o6's event field map (its browse path)."""
    return "/" + "/".join(path)


def cmd_event_subscribe(args: Args, r: Result) -> int:
    node = args.get("--node")
    if not node:
        raise InputError("missing --endpoint or --node")
    pi = args.float("--publishing-interval-ms", 500.0)
    want = args.int("--events", 1)
    timeout_ms = args.int("--timeout-ms", 10000)
    qs = args.int("--queue-size", 10)
    of_type, min_sev = args.get("--of-type"), args.get("--min-severity")
    parse_nodeid_syntax(node)
    if of_type:
        parse_nodeid_syntax(of_type)
    min_sev_v = 0
    if min_sev is not None:
        try:
            min_sev_v = int(min_sev)
        except ValueError:
            raise InputError("--min-severity must be an integer")
    conn = Conn(args)
    conn.connect()
    try:
        nid = conn.resolve(node)
        elements = []
        if of_type:
            tid = conn.resolve(of_type)
            elements.append(mk(D.ContentFilterElement, filterOperator=D.FilterOperator.OF_TYPE,
                               filterOperands=[o6.ExtensionObject(mk(D.LiteralOperand, value=tid))]))
        if min_sev is not None:
            elements.append(mk(D.ContentFilterElement, filterOperator=D.FilterOperator.GREATER_THAN_OR_EQUAL,
                               filterOperands=[o6.ExtensionObject(_sao("Severity")),
                                               o6.ExtensionObject(mk(D.LiteralOperand, value=o6.UInt16(min_sev_v)))]))
        if len(elements) == 2:
            elements.append(mk(D.ContentFilterElement, filterOperator=D.FilterOperator.AND,
                               filterOperands=[o6.ExtensionObject(mk(D.ElementOperand, index=0)),
                                               o6.ExtensionObject(mk(D.ElementOperand, index=1))]))
        ef = mk(D.EventFilter, selectClauses=[_sao(f) for f in EVENT_FIELDS], whereClause=mk(D.ContentFilter, elements=elements))
        sub = Sub(conn).create(pi)
        m = sub.monitor(nid, sampling=0.0, queue_size=max(1, qs), discard=True, flt=ef, events=True)
        events = []
        timed_out = False
        if is_good(m.statusCode):
            deadline = time.monotonic() + timeout_ms / 1000.0
            while len(events) < want:
                fields = sub.next(1, deadline - time.monotonic())
                if fields is None:
                    timed_out = True
                    break
                out = []
                for name in EVENT_FIELDS:
                    f = {"name": name}
                    f.update(value_fields(fields.get(_event_key([name])), conn.nsmap))
                    out.append(f)
                events.append({"sequenceNumber": len(events) + 1, "fields": out})
        sub.delete()
        r.add({
            "nodeId": conn.nid(nid),
            "subscriptionId": sub.id,
            "revisedPublishingInterval": float(sub.result.revisedPublishingInterval),
            "monitoredItemStatusCode": status_json(m.statusCode),
            "selectClauses": EVENT_FIELDS,
            "events": events,
        })
        r.set_service(m.statusCode)
        if not is_good(m.statusCode):
            r.fail("service", "CreateMonitoredItems rejected the event monitored item")
            return 4
        if timed_out:
            r.fail("timeout", "timeout waiting for events")
            return 7
        return 0
    finally:
        conn.close()


def _history_page(conn: Conn, nid, start, end, num, bounds, ts, cp: bytes | None, release: bool):
    det = mk(D.ReadRawModifiedDetails, isReadModified=False, startTime=ua_datetime(start), endTime=ua_datetime(end),
             numValuesPerNode=max(0, num), returnBounds=bounds)
    hv = mk(D.HistoryReadValueId, nodeId=nid)
    if cp:
        hv.continuationPoint = cp
    req = mk(D.HistoryReadRequest, historyReadDetails=o6.ExtensionObject(det), timestampsToReturn=ts,
             releaseContinuationPoints=release, nodesToRead=[hv])
    try:
        resp = conn.client.serviceHistoryRead(req)
    except o6.StatusCodeError as e:
        return _code(e), 0, None, []
    svc = _svc(resp)
    if not is_good(svc) or not resp.results:
        return svc, 0, None, []
    h = resp.results[0]
    cp_out = base64.b64encode(bytes(h.continuationPoint)).decode() if h.continuationPoint else None
    data = h.historyData
    body = getattr(data, "body", data)
    values = [dv_item(dv, conn.nsmap) for dv in (getattr(body, "dataValues", None) or [])]
    return svc, sc_value(h.statusCode), cp_out, values


def cmd_history_read(args: Args, r: Result) -> int:
    node, start_s, end_s = args.get("--node"), args.get("--start"), args.get("--end")
    if not node or not start_s or not end_s:
        raise InputError("missing --endpoint, --node, --start, or --end [--scenario continue]")
    try:
        start, end = parse_datetime(start_s), parse_datetime(end_s)
    except ValueError as e:
        raise InputError(f"invalid --start / --end: {e}")
    num = args.int("--num-values", 0)
    cp_s = args.get("--continuation-point")
    release = args.bool("--release-continuation-point", False)
    bounds = args.bool("--return-bounds", False)
    scenario = args.get("--scenario")
    if scenario is not None and scenario != "continue":
        raise InputError(f"unknown --scenario {scenario}")
    ts = _timestamps(args)
    cp = None
    if cp_s:
        try:
            cp = base64.b64decode(cp_s, validate=True)
        except Exception:
            raise InputError("--continuation-point is not Base64")
    parse_nodeid_syntax(node)
    conn = Conn(args)
    conn.connect()
    try:
        nid = conn.resolve(node)
        if scenario == "continue":
            if num <= 0:
                num = 2
            pages = []
            last_svc, last_item = 0, 0
            cur = None
            for _ in range(8):
                svc, item_sc, cp_out, values = _history_page(conn, nid, start, end, num, bounds, ts, cur, False)
                last_svc, last_item = svc, item_sc
                pages.append({"values": values, "continuationPoint": cp_out, "statusCode": status_json(item_sc)})
                if not is_good(svc) or not is_good(item_sc) or not cp_out:
                    break
                cur = base64.b64decode(cp_out)
            release_sc, reuse_sc = 0, 0
            last_cp = next((p["continuationPoint"] for p in reversed(pages) if p["continuationPoint"]), None)
            if last_cp:
                lc = base64.b64decode(last_cp)
                svc, item_sc, _, _ = _history_page(conn, nid, start, end, num, bounds, ts, lc, True)
                release_sc = item_sc if is_good(svc) else svc
                svc, item_sc, _, _ = _history_page(conn, nid, start, end, num, bounds, ts, lc, False)
                reuse_sc = item_sc if is_good(svc) else svc
            else:
                svc, item_sc, _, _ = _history_page(conn, nid, start, end, num, bounds, ts, None, True)
                release_sc = item_sc if is_good(svc) else svc
            ok = is_good(last_svc) and is_good(last_item) and bool(pages)
            r.add({
                "scenario": "continue",
                "nodeId": conn.nid(nid),
                "pages": pages,
                "releaseStatusCode": status_json(release_sc),
                "reuseAfterReleaseStatusCode": status_json(reuse_sc),
            })
            r.set_service(last_item if is_good(last_svc) else last_svc)
            r.success = ok
            return 0 if ok else 4
        svc, item_sc, cp_out, values = _history_page(conn, nid, start, end, num, bounds, ts, cp, release)
        r.add({"nodeId": conn.nid(nid), "statusCode": status_json(item_sc), "continuationPoint": cp_out, "values": values})
        ok = is_good(svc) and is_good(item_sc)
        r.set_service(item_sc if is_good(svc) else svc)
        r.success = ok
        return 0 if ok else 4
    finally:
        conn.close()


def cmd_register_nodes(args: Args, r: Result) -> int:
    nodes = args.all("--node")
    if not nodes:
        raise InputError("missing --endpoint or --node")
    for n in nodes:
        parse_nodeid_syntax(n)
    conn = Conn(args)
    conn.connect()
    try:
        ids = [conn.resolve(n) for n in nodes]
        resp = conn.client.serviceRegisterNodes(mk(D.RegisterNodesRequest, nodesToRegister=ids))
        if not is_good(_svc(resp)):
            r.set_service(_svc(resp)).fail("service", "RegisterNodes failed")
            return 4
        reg = list(resp.registeredNodeIds)
        if len(reg) != len(ids):
            r.set_service(BAD_UNEXPECTED).fail("service", "RegisterNodes returned an unexpected number of ids")
            return 4
        rresp = conn.client.serviceRead(_read_request(reg, D.TimestampsToReturn.SOURCE))
        dvs = list(rresp.results)
        uresp = conn.client.serviceUnregisterNodes(mk(D.UnregisterNodesRequest, nodesToUnregister=reg))
        unreg = _svc(uresp)
        first_bad = None if is_good(unreg) else unreg
        for nid, rid, dv in zip(ids, reg, dvs):
            item = {"nodeId": conn.nid(nid), "registeredNodeId": conn.nid(rid), "statusCode": status_json(dv.status)}
            if is_good(dv.status):
                item.update(value_fields(dv.value, conn.nsmap))
            elif first_bad is None:
                first_bad = dv.status
            item["unregisterStatusCode"] = status_json(unreg)
            r.add(item)
        if first_bad is not None:
            r.set_service(first_bad)
            r.success = False
            return 4
        return 0
    finally:
        conn.close()


def cmd_node_management(args: Args, r: Result) -> int:
    parent, node = args.get("--parent"), args.get("--node")
    if not parent or not node:
        raise InputError("missing --endpoint, --parent or --node")
    bname = args.get("--browse-name", "InteropAdded")
    value = args.int("--value", 42)
    parse_nodeid_syntax(parent)
    parse_nodeid_syntax(node)
    conn = Conn(args)
    conn.connect()
    try:
        pid, nid = conn.resolve(parent), conn.resolve(node)
        attrs = mk(D.VariableAttributes, displayName=o6.LocalizedText(bname, "en"), value=o6.Int32(value),
                   dataType=o6.NodeId(6), valueRank=-1, accessLevel=3, userAccessLevel=3)
        item = mk(
            D.AddNodesItem,
            parentNodeId=o6.ExpandedNodeId(pid),
            referenceTypeId=o6.NodeId(47),  # HasComponent
            requestedNewNodeId=o6.ExpandedNodeId(nid),
            browseName=o6.QualifiedName(int(getattr(nid.ns, "index", nid.ns)), bname),
            nodeClass=D.NodeClass.VARIABLE,
            nodeAttributes=o6.ExtensionObject(attrs),
            typeDefinition=o6.ExpandedNodeId(o6.NodeId(63)),  # BaseDataVariableType
        )
        resp = conn.client.serviceAddNodes(mk(D.AddNodesRequest, nodesToAdd=[item]))
        if not is_good(_svc(resp)):
            r.set_service(_svc(resp)).fail("service", "AddNodes failed")
            return 4
        add_sc = resp.results[0].statusCode if resp.results else BAD_UNEXPECTED
        out = {"parentNodeId": conn.nid(pid), "requestedNodeId": conn.nid(nid), "addStatusCode": status_json(add_sc)}
        ok = False
        emit = add_sc
        if is_good(add_sc):
            added = resp.results[0].addedNodeId
            out["addedNodeId"] = conn.nid(added)
            rreq = _read_request([added], D.TimestampsToReturn.SOURCE)
            dv = conn.client.serviceRead(rreq).results[0]
            out["readStatusCode"] = status_json(dv.status)
            matches = False
            if is_good(dv.status):
                out.update(value_fields(dv.value, conn.nsmap))
                matches = getattr(dv.value, "dtype", None) is not None and str(dv.value.dtype) == "int32" and int(dv.value) == value
            dresp = conn.client.serviceDeleteNodes(
                mk(D.DeleteNodesRequest, nodesToDelete=[mk(D.DeleteNodesItem, nodeId=added, deleteTargetReferences=True)])
            )
            del_sc = _svc(dresp) if not is_good(_svc(dresp)) else (sc_value(dresp.results[0]) if dresp.results else BAD_UNEXPECTED)
            out["deleteStatusCode"] = status_json(del_sc)
            gone = conn.client.serviceRead(rreq).results[0]
            out["readAfterDeleteStatusCode"] = status_json(gone.status)
            ok = is_good(dv.status) and matches and is_good(del_sc) and is_bad(gone.status)
            if not is_good(dv.status):
                emit = dv.status
            elif not is_good(del_sc):
                emit = del_sc
        r.add(out)
        r.set_service(emit)
        r.success = ok
        return 0 if ok else 4
    finally:
        conn.close()


def cmd_find_servers_on_network(args: Args, r: Result) -> int:
    conn = Conn(args)
    req = mk(D.FindServersOnNetworkRequest, startingRecordId=args.int("--starting-record-id", 0),
             maxRecordsToReturn=args.int("--max-records", 0), serverCapabilityFilter=args.all("--capability"))
    c = conn.channel()
    try:
        resp = c.serviceFindServersOnNetwork(req)
    finally:
        _quiet_disconnect(c)
    if not is_good(_svc(resp)):
        r.set_service(_svc(resp)).fail("service", "FindServersOnNetwork failed")
        return 4
    reset = fmt_ua_datetime(resp.lastCounterResetTime) if ts_present(resp.lastCounterResetTime) else None
    for s in resp.servers or []:
        item = {
            "recordId": int(s.recordId),
            "serverName": str(s.serverName or ""),
            "discoveryUrl": str(s.discoveryUrl or ""),
            "serverCapabilities": [str(x) for x in (s.serverCapabilities or [])],
        }
        if reset:
            item["lastCounterResetTime"] = reset
        r.add(item)
    return 0


SERVER_TYPES = {"Server": 0, "Client": 1, "ClientAndServer": 2, "DiscoveryServer": 3}


def cmd_register_server(args: Args, r: Result) -> int:
    uri, urls = args.get("--server-uri"), args.all("--discovery-url")
    if not uri or not urls:
        raise InputError("usage: register-server --endpoint <lds-url> --server-uri <uri> --discovery-url <url> [...]")
    name = args.get("--server-name", uri)
    locale = args.get("--server-name-locale", "en")
    service = args.get("--service", "auto")
    if service not in ("auto", "RegisterServer2", "RegisterServer"):
        raise InputError("invalid --service")
    st = args.get("--server-type", "Server")
    if st not in SERVER_TYPES:
        raise InputError("invalid --server-type")
    online = args.bool("--online", True)
    rs = mk(
        D.RegisteredServer,
        serverUri=uri,
        productUri=args.get("--product-uri", ""),
        serverNames=[o6.LocalizedText(name, locale)],
        serverType=D.ApplicationType(SERVER_TYPES[st]),
        discoveryUrls=urls,
        isOnline=online,
    )
    if args.get("--gateway-server-uri") is not None:
        rs.gatewayServerUri = args.get("--gateway-server-uri")
    if args.get("--semaphore-file") is not None:
        rs.semaphoreFilePath = args.get("--semaphore-file")
    mdns = mk(D.MdnsDiscoveryConfiguration, mdnsServerName=args.get("--mdns-name", name),
              serverCapabilities=args.all("--capability"))
    conn = Conn(args)
    c = conn.channel()
    res = {"service": None, "status": 0, "fallback": False, "rs2": None, "cfg": []}
    try:
        done = False
        if service in ("auto", "RegisterServer2"):
            resp = c.serviceRegisterServer2(mk(D.RegisterServer2Request, server=rs, discoveryConfiguration=[o6.ExtensionObject(mdns)]))
            code = _svc(resp)
            res["rs2"] = code
            if is_good(code):
                res["service"], res["cfg"] = "RegisterServer2", [sc_value(x) for x in resp.configurationResults or []]
                done = True
            elif service == "RegisterServer2" or code not in UNSUPPORTED_SERVICE:
                res["service"], res["status"] = "RegisterServer2", code
                done = True
            else:
                res["fallback"] = True
        if not done:
            res["service"] = "RegisterServer"
            resp = c.serviceRegisterServer(mk(D.RegisterServerRequest, server=rs))
            res["status"] = _svc(resp)
    finally:
        _quiet_disconnect(c)
    ok = is_good(res["status"]) and all(is_good(x) for x in res["cfg"])
    item = {
        "service": res["service"],
        "serverUri": uri,
        "isOnline": online,
        "statusCode": status_json(res["status"]),
        "fallback": res["fallback"],
    }
    if res["rs2"] is not None:
        item["registerServer2StatusCode"] = status_json(res["rs2"])
    item["configurationResults"] = [status_json(x) for x in res["cfg"]]
    r.add(item)
    r.set_service(res["status"])
    if not ok:
        r.fail("service", f"{res['service']} failed")
        return 4
    return 0


COMMANDS = {
    "endpoints": cmd_endpoints,
    "find-servers": cmd_find_servers,
    "read": cmd_read,
    "write": cmd_write,
    "browse": cmd_browse,
    "translate": cmd_translate,
    "call": cmd_call,
    "subscribe": cmd_subscribe,
    "subscription-lifecycle": cmd_subscription_lifecycle,
    "event-subscribe": cmd_event_subscribe,
    "history-read": cmd_history_read,
    "register-nodes": cmd_register_nodes,
    "node-management": cmd_node_management,
    "find-servers-on-network": cmd_find_servers_on_network,
    "register-server": cmd_register_server,
}

_NOT_WIRED = "not implemented by the o6-python adapter"
UNSUPPORTED_OPS = {
    "codec": "the adapter does not wire o6's JSON / XML encoders (o6.encodeJson / encodeXml) to the codec contract (§12)",
    "republish": "o6 3.1.2 exposes no Republish service on its client",
    "transfer-subscriptions": "o6 3.1.2 exposes no TransferSubscriptions service on its client",
    "history-read-events": f"HistoryRead with ReadEventDetails is {_NOT_WIRED}",
    "history-update-events": f"HistoryUpdate of events is {_NOT_WIRED}",
    "alarms": f"Alarms & Conditions (ConditionRefresh / Acknowledge) are {_NOT_WIRED}",
    "push": "o6 has no push-management client (it receives pushes: serverFeatures push-management)",
    "gds-pull": "o6 has no GDS pull-model client",
    "query": f"the Query service set is {_NOT_WIRED}",
}

USAGE_HINT = {
    "history-read": " (usage: history-read --endpoint <url> --node <id> --start <rfc3339> --end <rfc3339>"
    " [--num-values n] [--continuation-point b64] [--release-continuation-point true|false]"
    " [--return-bounds true|false] [--timestamps ...] [--scenario continue])",
}


def run_op(op: str, argv: list[str]) -> int:
    r = Result(op)
    args = Args(argv)
    try:
        if op in UNSUPPORTED_OPS:
            raise InputError(f"client {op} is not supported: {UNSUPPORTED_OPS[op]}")
        encoding = args.get("--transport-encoding")
        if encoding not in (None, "binary"):
            raise InputError(
                f"--transport-encoding {encoding} is not supported: o6 has only opc.tcp with UA Binary (binary)"
            )
        if op not in COMMANDS:
            log(f"unknown client subcommand: {op}")
            return 1
        if not args.get("--endpoint"):
            raise InputError("missing --endpoint" + USAGE_HINT.get(op, ""))
        rc = COMMANDS[op](args, r)
        r.emit()
        return rc
    except AdapterError as e:
        if e.status is not None:
            r.set_service(e.status)
        elif isinstance(e, InputError):
            r.set_service(0x80AB0000)  # BadInvalidArgument
        r.fail(e.category, str(e))
        r.emit()
        return e.exit_code
    except o6.StatusCodeError as e:
        code = _code(e)
        r.set_service(code)
        if code == BAD_TIMEOUT:
            r.fail("timeout", str(e))
            r.emit()
            return 7
        if code in _TRANSPORT:
            r.fail("transport", str(e))
            r.emit()
            return 3
        r.fail("service", str(e))
        r.emit()
        return 4
    except (OSError, ConnectionError) as e:
        r.fail("transport", str(e) or type(e).__name__)
        r.emit()
        return 3
    except Exception as e:  # noqa: BLE001
        import traceback

        traceback.print_exc()
        r.fail("internal", f"{type(e).__name__}: {e}")
        r.emit()
        return 6


def run(argv: list[str]) -> int:
    if not argv:
        log("usage: client <" + "|".join(OPERATIONS) + "> ...")
        return 1
    return run_op(argv[0], argv[1:])
