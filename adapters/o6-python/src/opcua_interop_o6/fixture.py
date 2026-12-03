# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fixture loading / validation and the o6 address space built from it
(docs/FIXTURES.md).

Nodes are created with o6's local node management (`Server.addObject`,
`addVariable`, `addMethod`, which add the node through open62541's
`UA_Server_add*Node`), on a stopped server. The fixture namespace is
registered in o6's process namespace registry (`o6.ns.register`) and added to
the server, which gives it the next server index after the application
namespace (1). History.Temperature is historized by o6's built-in history
database (`ServerConfig.setHistoryDatabase`, open62541's in-memory
HistoryDatabase): the five fixture samples are written with their
timestamps once the server runs, and HistoryRead is answered by open62541's
history plugin, continuation points included."""

from __future__ import annotations

import base64
import json
import types
import uuid
from datetime import datetime, timedelta, timezone

import numpy as np
import o6
from o6.ns import ns0

from . import methods
from .common import ADAPTER, log, mk, parse_datetime, stack_version

D = ns0.datatypes

DATATYPES = {
    "Boolean": 1,
    "SByte": 2,
    "Byte": 3,
    "Int16": 4,
    "UInt16": 5,
    "Int32": 6,
    "UInt32": 7,
    "Int64": 8,
    "UInt64": 9,
    "Float": 10,
    "Double": 11,
    "String": 12,
    "DateTime": 13,
    "Guid": 14,
    "ByteString": 15,
    "XmlElement": 16,
    "NodeId": 17,
    "StatusCode": 19,
    "QualifiedName": 20,
    "LocalizedText": 21,
}

REFTYPES = {
    "Organizes": 35,
    "HasComponent": 47,
    "HasProperty": 46,
    "HasSubtype": 45,
    "HasTypeDefinition": 40,
    "Aggregates": 44,
}

ACCESS_BITS = {
    "CurrentRead": 1,
    "CurrentWrite": 2,
    "HistoryRead": 4,
    "HistoryWrite": 8,
    "SemanticChange": 16,
    "StatusWrite": 32,
    "TimestampWrite": 64,
}

_NP = {
    "SByte": np.int8,
    "Byte": np.uint8,
    "Int16": np.int16,
    "UInt16": np.uint16,
    "Int32": np.int32,
    "UInt32": np.uint32,
    "Int64": np.int64,
    "UInt64": np.uint64,
    "Float": np.float32,
    "Double": np.float64,
    "Boolean": np.bool_,
}

EVENTS_SOURCE = "Events.Source"
HISTORY_TEMPERATURE = "History.Temperature"
HISTORY_BASE = datetime(2026, 7, 24, 10, 0, 0, tzinfo=timezone.utc)


class FixtureError(Exception):
    pass


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    validate(data)
    return data


def validate(data: dict) -> None:
    """Structural checks (the JSON Schema is validated by scripts/validate-fixtures.py)."""
    if not isinstance(data, dict):
        raise FixtureError("fixture is not a JSON object")
    if data.get("schemaVersion") != "1.0":
        raise FixtureError(f"unsupported schemaVersion {data.get('schemaVersion')!r}")
    for key in ("id", "namespaces", "nodes"):
        if key not in data:
            raise FixtureError(f"missing {key}")
    if not data["namespaces"]:
        raise FixtureError("namespaces is empty")
    ids = set()
    for n in data["nodes"]:
        for key in ("nodeClass", "nodeId", "browseName"):
            if key not in n:
                raise FixtureError(f"node without {key}: {n}")
        if n["nodeId"] in ids:
            raise FixtureError(f"duplicate nodeId {n['nodeId']}")
        ids.add(n["nodeId"])
        if n["nodeClass"] == "Variable" and n.get("dataType") not in DATATYPES:
            raise FixtureError(f"{n['nodeId']}: unsupported dataType {n.get('dataType')!r}")
    for b in data.get("behaviors", []) or []:
        if b.get("target") not in ids:
            raise FixtureError(f"behavior target {b.get('target')} is not a fixture node")


def short_id(fixture_id: str) -> str:
    """'nsu=<uri>;s=Scalar.Int32' -> 'Scalar.Int32'."""
    return fixture_id.split(";s=", 1)[1] if ";s=" in fixture_id else fixture_id


def now_dt():
    return o6.DateTime(datetime.now(timezone.utc))


def scalar(value, dtype: str):
    """The o6 Python value of a fixture literal, typed so o6 stores that type."""
    if dtype == "Boolean":
        return bool(value) if not isinstance(value, str) else value.lower() == "true"
    if dtype in _NP and dtype != "Boolean":
        if dtype in ("Float", "Double"):
            return _NP[dtype](float(value))
        return _NP[dtype](int(value))
    if dtype == "String":
        return str(value)
    if dtype == "DateTime":
        return o6.DateTime(parse_datetime(str(value)))
    if dtype == "Guid":
        return uuid.UUID(str(value))
    if dtype == "ByteString":
        return base64.b64decode(str(value)) if value else b""
    if dtype == "XmlElement":
        return o6.XmlElement(str(value))
    if dtype == "NodeId":
        return o6.NodeId(str(value))
    if dtype == "QualifiedName":
        s = str(value)
        if ":" in s:
            ns, name = s.split(":", 1)
            return o6.QualifiedName(int(ns), name)
        return o6.QualifiedName(0, s)
    if dtype == "LocalizedText":
        s = str(value)
        if ":" in s:
            loc, text = s.split(":", 1)
            return o6.LocalizedText(text, loc)
        return o6.LocalizedText(s, "")
    if dtype == "StatusCode":
        return o6.StatusCode(int(value))
    raise FixtureError(f"unsupported dataType {dtype}")


def value_of(value, dtype: str, rank: int, dims: list[int] | None):
    """A fixture initialValue as an o6 value: a NumPy scalar / array for the
    numeric and Boolean types (o6 maps the dtype to the built-in type), a
    list for the others; a matrix as a NumPy array of the fixture's
    dimensions (row-major)."""
    if rank >= 1 and isinstance(value, list):
        if dtype in _NP:
            arr = np.array([scalar(v, dtype) for v in value], dtype=_NP[dtype])
            if rank >= 2 and dims and len(dims) >= 2:
                arr = arr.reshape([int(d) for d in dims])
            return arr
        return [scalar(v, dtype) for v in value]
    if value is None:
        return None
    return scalar(value, dtype)


class AddressSpace:
    def __init__(self, server: o6.Server, fixture: dict):
        self.server = server
        self.fixture = fixture
        self.ns_uri = fixture["namespaces"][0]["uri"]
        self.ns = 0
        self.nodes: dict[str, o6.NodeId] = {}
        self.defs: dict[str, dict] = {}
        self.values: dict[str, object] = {}
        self.events_source: o6.NodeId | None = None
        self.history_node: o6.NodeId | None = None
        self._callbacks: list[int] = []

    # -- NodeIds ----------------------------------------------------------------

    def register_namespace(self) -> None:
        mod = o6.ns.register(shortname="opcua_interop_model", uri=self.ns_uri)
        holder = types.ModuleType("opcua_interop_model_namespaces")
        holder.__NAMESPACES__ = {mod}  # o6 Server.ns.append takes a module with __NAMESPACES__
        self.server.ns.append(holder)
        self.ns = int(mod.index)
        log(f"namespace {self.ns_uri} = process index {self.ns}")

    def resolve(self, s: str) -> o6.NodeId:
        if s.startswith("nsu="):
            uri, rest = s[4:].split(";", 1)
            ns = self.ns if uri == self.ns_uri else 0
            if rest.startswith("s="):
                return o6.NodeId(ns=ns, s=rest[2:])
            if rest.startswith("i="):
                return o6.NodeId(ns=ns, i=int(rest[2:]))
            raise FixtureError(f"unsupported fixture NodeId {s}")
        return o6.NodeId(s)

    def browse_name(self, s: str) -> str:
        """The name of a fixture browse name "1:<name>" (namespace 1 of the
        fixture = the model namespace, the `ns` the node is created in)."""
        if ":" in s:
            ns, name = s.split(":", 1)
            if ns.isdigit():
                return name
        return s

    # -- Build --------------------------------------------------------------------

    def build(self) -> None:
        self.register_namespace()
        for nd in self.fixture["nodes"]:
            try:
                self._add(nd)
            except Exception as e:  # noqa: BLE001
                raise FixtureError(f"cannot create {nd['nodeId']}: {e!r}") from e

    def _add(self, nd: dict) -> None:
        srv = self.server
        nid = self.resolve(nd["nodeId"])
        parent = self.resolve(nd.get("parentNodeId", "i=85"))
        ref = o6.NodeId(REFTYPES.get(nd.get("referenceType", "Organizes"), 35))
        name = self.browse_name(nd["browseName"])
        short = short_id(nd["nodeId"])
        cls = nd["nodeClass"]
        if cls == "Variable":
            dtype = nd["dataType"]
            rank = int(nd.get("valueRank", -1))
            access = 0
            for a in nd.get("accessLevel", ["CurrentRead"]):
                access |= ACCESS_BITS.get(a, 0)
            value = value_of(nd.get("initialValue"), dtype, rank, nd.get("arrayDimensions"))
            kw = {}
            if nd.get("typeDefinition"):
                kw["typeDefinition"] = self.resolve(nd["typeDefinition"])
            srv.addVariable(
                name,
                parent,
                value,
                nodeId=nid,
                dataType=o6.NodeId(DATATYPES[dtype]),
                writable=bool(access & 2),
                accessLevel=access,
                userAccessLevel=access,
                historizing=short == HISTORY_TEMPERATURE,
                ns=self.ns,
                parentReference=ref,
                **kw,
            )
            self.values[nd["nodeId"]] = value
            if short == HISTORY_TEMPERATURE:
                self.history_node = nid
            if nd.get("euRange"):
                self._eurange(nid, nd["euRange"])
        elif cls == "Method":
            in_args = [_argument(d) for d in nd.get("inputArguments") or []]
            out_args = [_argument(d) for d in nd.get("outputArguments") or []]
            srv.addMethod(
                name,
                parent,
                methods.make(nd.get("methodBehavior")),
                inputArgs=in_args or None,
                outputArgs=out_args or None,
                nodeId=nid,
                ns=self.ns,
            )
        else:
            td = self.resolve(nd["typeDefinition"]) if nd.get("typeDefinition") else o6.NodeId(61)
            srv.addObject(name, parent, nodeId=nid, typeDefinition=td, ns=self.ns, parentReference=ref)
            if short == EVENTS_SOURCE:
                srv.write(nid, o6.Byte(1), attr=o6.AttributeId.EVENT_NOTIFIER)  # SubscribeToEvents
                self.events_source = nid
        # o6 creates the node with its name as DisplayName (locale ""). open62541
        # keeps one text per locale: a write with locale "en" would add a
        # translation and Read (no LocaleIds) would still answer the first, so
        # the text of locale "" is replaced.
        srv.write(nid, o6.LocalizedText(nd.get("displayName", short), ""), attr=o6.AttributeId.DISPLAY_NAME)
        if nd.get("description"):
            srv.write(nid, o6.LocalizedText(nd["description"], "en"), attr=o6.AttributeId.DESCRIPTION)
        self.nodes[nd["nodeId"]] = nid
        self.defs[nd["nodeId"]] = nd

    def _eurange(self, owner: o6.NodeId, eu: dict) -> None:
        """AnalogItemType instances get their EURange Property from the type
        (open62541 instantiates the mandatory children); its value is set."""
        rng = mk(D.Range, low=float(eu["low"]), high=float(eu["high"]))
        for rd in self.server.browse(owner, reftype=o6.NodeId(46)):
            if str(rd.browseName.name) == "EURange":
                self.server.write(o6.NodeId(rd.nodeId), o6.ExtensionObject(rng))
                return
        raise FixtureError(f"{owner}: AnalogItemType instance without an EURange Property")

    # -- Values once running ----------------------------------------------------------

    def seed(self) -> None:
        """Runs on a started server: every readable value again with both
        timestamps (DataValues.GoodWithTimestamps), the five history samples,
        the Diagnostics values and the fixed statuses."""
        diag = {"Diagnostics.AdapterName": ADAPTER, "Diagnostics.StackVersion": f"o6 {stack_version()}"}
        if self.history_node is not None:
            for i in range(5):
                t = o6.DateTime(HISTORY_BASE + timedelta(seconds=5 * i))
                self.server.write(self.history_node, o6.DataValue(np.float64(20.0 + i), sourceTimestamp=t, serverTimestamp=t))
        for fid, nid in self.nodes.items():
            nd = self.defs[fid]
            if nd["nodeClass"] != "Variable":
                continue
            short = short_id(fid)
            value = diag.get(short, self.values.get(fid))
            if value is None:
                continue
            t = now_dt()
            self.server.write(nid, o6.DataValue(value, sourceTimestamp=t, serverTimestamp=t))
        for b in self.fixture.get("behaviors", []) or []:
            if b.get("kind") == "fixed-status":
                nid = self.nodes[b["target"]]
                value = self.values.get(b["target"])
                t = now_dt()
                self.server.write(
                    nid, o6.DataValue(value, status=o6.StatusCode(int(b["initial"])), sourceTimestamp=t, serverTimestamp=t)
                )

    # -- Behaviours -----------------------------------------------------------------------

    def start_behaviors(self) -> None:
        """Timers on the server's event loop (`Server.addRepeatedCallback`).
        On that loop o6's node operations return awaitables, so the timer
        callbacks are coroutines (o6 schedules them as tasks)."""
        for b in self.fixture.get("behaviors", []) or []:
            kind = b.get("kind")
            if kind == "fixed-status":
                continue
            nid = self.nodes.get(b["target"])
            nd = self.defs.get(b["target"])
            if nid is None or nd is None:
                continue
            if kind not in ("counter", "toggle", "ramp"):
                log(f"warn: unknown behavior kind {kind!r}")
                continue
            tick = _behavior(self.server, nid, nd["dataType"], b)
            self._callbacks.append(self.server.addRepeatedCallback(tick, float(b.get("intervalMs", 1000))))
        if self.events_source is not None:
            self._callbacks.append(self.server.addRepeatedCallback(self._emit_event, 2000.0))

    async def _emit_event(self) -> None:
        try:
            await self.server.createEvent(
                source=self.events_source,
                message=o6.LocalizedText("peer-event", "en"),
                severity=500,
                fields={"SourceName": EVENTS_SOURCE},
            )
        except Exception as e:  # noqa: BLE001
            log(f"warn: BaseEvent emission failed: {e!r}")

    def stop_behaviors(self) -> None:
        for cid in self._callbacks:
            try:
                self.server.removeCallback(cid)
            except Exception:  # noqa: BLE001
                pass
        self._callbacks.clear()


def _argument(d: dict):
    return mk(
        D.Argument,
        name=d.get("name", ""),
        dataType=o6.NodeId(DATATYPES.get(d.get("dataType"), 24)),
        valueRank=int(d.get("valueRank", -1)),
        arrayDimensions=[],
        description=o6.LocalizedText(d.get("description", ""), "en"),
    )


def _behavior(server: o6.Server, nid: o6.NodeId, dtype: str, b: dict):
    kind = b["kind"]
    state = {"v": b.get("initial", 0)}
    if kind == "counter":
        state["v"] = int(state["v"])
    elif kind == "ramp":
        state["v"] = float(state["v"])
    else:
        state["v"] = False
    cast = _NP.get(dtype, lambda x: x)

    async def tick() -> None:
        if kind == "counter":
            val = state["v"]
            state["v"] = val + int(b.get("increment", 1))
        elif kind == "toggle":
            state["v"] = not state["v"]
            val = state["v"]
        else:
            val = state["v"]
            nxt = val + float(b.get("increment", 1.0))
            state["v"] = float(b.get("minimum", 0.0)) if nxt > float(b.get("maximum", 100.0)) else nxt
        t = now_dt()
        try:
            await server.write(nid, o6.DataValue(cast(val), sourceTimestamp=t, serverTimestamp=t))
        except Exception as e:  # noqa: BLE001
            log(f"warn: behavior on {nid} failed: {e!r}")

    return tick
