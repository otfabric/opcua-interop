# SPDX-License-Identifier: AGPL-3.0-or-later
"""Shared helpers: result envelope, status codes, canonical NodeId / value
encoding (docs/CONTAINER_CONTRACT.md §3, §6, §7), NodeId input parsing (§8)
and value literals (§12), on o6's Python values.

o6 numbers namespaces per process (the registry `o6.ns`), not per server: a
NodeId the client receives carries the process index of its namespace URI,
and the client translates indices on the wire. The contract speaks in the
server's indices, so every NodeId and QualifiedName crosses `NsMap`, which
maps between the two with the client's namespace snapshot.
"""

from __future__ import annotations

import base64
import json
import math
import struct
import sys
import uuid
from datetime import datetime, timedelta, timezone

import numpy as np
import o6
from o6.ns import ns0

ADAPTER = "o6-python"
ADAPTER_VERSION = "0.24.1"
SCHEMA_VERSION = "1.2"

_EPOCH_1601 = datetime(1601, 1, 1, tzinfo=timezone.utc)


def stack_version() -> str:
    return str(getattr(o6, "__version__", "unknown"))


def log(msg: str) -> None:
    print(f"[o6-python] {msg}", file=sys.stderr, flush=True)


# ── Errors mapped to exit codes (§5) ──────────────────────────────────────────


class AdapterError(Exception):
    exit_code = 6
    category = "internal"

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class InputError(AdapterError):
    exit_code = 2
    category = "input"


class TransportError(AdapterError):
    exit_code = 3
    category = "transport"


class ServiceError(AdapterError):
    exit_code = 4
    category = "service"


class TimeoutFailure(AdapterError):
    exit_code = 7
    category = "timeout"


# ── Status codes ──────────────────────────────────────────────────────────────

BAD_TIMEOUT = 0x800A0000
BAD_UNEXPECTED = 0x80010000
BAD_INVALID_ARGUMENT = 0x80AB0000


def sc_value(sc) -> int:
    if sc is None:
        return 0
    return int(sc) & 0xFFFFFFFF


def severity(code: int) -> str:
    top = (code >> 30) & 0x3
    if top == 0:
        return "Good"
    if top == 1:
        return "Uncertain"
    return "Bad"


def _symbol(code: int) -> str:
    """open62541's UA_StatusCode_name, which o6 exposes as
    StatusCodeError.symbol ("BadNodeIdUnknown"); "" for an unknown code.
    (o6.StatusCode is an enum.Flag: an unknown code decomposes into members.)"""
    try:
        name = str(o6.StatusCodeError(code).symbol)
    except Exception:  # noqa: BLE001
        return ""
    return "" if not name or name.startswith("Unknown") else name


def _sc_name(code: int) -> str:
    """The symbolic name; codes with info bits set (Good|Overflow) by their
    base name, an unknown code by its severity, as the other adapters do."""
    return _symbol(code) or _symbol(code & 0xFFFF0000) or severity(code)


def status_json(sc) -> dict:
    code = sc_value(sc)
    return {"name": _sc_name(code), "code": code, "severity": severity(code)}


GOOD = {"name": "Good", "code": 0, "severity": "Good"}


def is_good(sc) -> bool:
    return (sc_value(sc) >> 30) & 0x3 == 0


def is_bad(sc) -> bool:
    return (sc_value(sc) >> 31) & 0x1 == 1


def error_code(exc: BaseException) -> int | None:
    """The StatusCode of an o6.StatusCodeError, or None."""
    code = getattr(exc, "code", None)
    if code is None:
        code = getattr(exc, "status", None)
    try:
        return sc_value(code) if code is not None else None
    except (TypeError, ValueError):
        return None


# ── Envelope (§3) ─────────────────────────────────────────────────────────────


class Result:
    def __init__(self, operation: str):
        self.operation = operation
        self.success = True
        self.service_result = dict(GOOD)
        self.results: list = []
        self.error: dict | None = None

    def set_service(self, sc) -> "Result":
        self.service_result = status_json(sc)
        return self

    def fail(self, category: str, message: str) -> "Result":
        self.success = False
        self.error = {"category": category, "message": message}
        return self

    def add(self, item) -> "Result":
        self.results.append(item)
        return self

    def to_json(self) -> str:
        out = {
            "schemaVersion": SCHEMA_VERSION,
            "adapter": ADAPTER,
            "operation": self.operation,
            "success": bool(self.success and self.error is None),
            "serviceResult": self.service_result,
            "results": self.results,
            "error": self.error,
        }
        return json.dumps(out, ensure_ascii=False, allow_nan=False)

    def emit(self) -> None:
        sys.stdout.write(self.to_json() + "\n")
        sys.stdout.flush()


# ── Namespace indices: the server's ↔ o6's process registry ──────────────────


def _process_index(ns) -> int:
    """The process index of NodeId.ns / QualifiedName.ns (a module or an int)."""
    if isinstance(ns, int):
        return ns
    idx = getattr(ns, "index", None)
    return int(idx) if idx is not None else 0


class NsMap:
    """Server (wire) namespace index ↔ o6 process index, from the snapshot the
    o6 client applied to its connection (`Client._namespace_snapshot`, a tuple
    of (uri, process index, wire index); o6/client.py updateRemoteNamespaces).
    Without a connection both are the identity."""

    def __init__(self, snapshot=None, uris: list[str] | None = None):
        self.to_process: dict[int, int] = {0: 0, 1: 1}
        self.to_wire: dict[int, int] = {0: 0, 1: 1}
        self.uris = list(uris or [])
        for uri, process, wire in snapshot or ():
            if wire not in self.to_process or wire > 1:
                self.to_process.setdefault(int(wire), int(process))
            self.to_wire.setdefault(int(process), int(wire))

    def wire(self, process: int) -> int:
        return self.to_wire.get(process, process)

    def process(self, wire: int) -> int:
        """The process index of a server index. One the server does not have
        stays as it is: the client sends it unmapped, and the server answers
        for an index it does not know."""
        return self.to_process.get(wire, wire)


IDENTITY = NsMap()


# ── NodeId canonical form (§6) ────────────────────────────────────────────────


def _ident_str(ident) -> str:
    if isinstance(ident, (int, np.integer)):
        return f"i={int(ident)}"
    if isinstance(ident, uuid.UUID):
        return f"g={str(ident).lower()}"
    if isinstance(ident, (bytes, bytearray)):
        return f"b={base64.b64encode(bytes(ident)).decode()}"
    return f"s={ident}"


def nodeid_str(nid, nsmap: NsMap = IDENTITY) -> str:
    if nid is None:
        return "i=0"
    ns = nsmap.wire(_process_index(nid.ns))
    ident = _ident_str(nid.id)
    return ident if ns == 0 and ident.startswith("i=") else f"ns={ns};{ident}"


def expanded_str(nid, nsmap: NsMap = IDENTITY) -> str:
    uri = getattr(nid, "nsu", "") or ""
    srv = int(getattr(nid, "svr", 0) or 0)
    if uri:
        base = f"nsu={uri};{_ident_str(nid.id)}"
    else:
        base = nodeid_str(nid, nsmap)
    if srv:
        base = f"svr={srv};{base}"
    return base


def local_nodeid(nid):
    """ExpandedNodeId → NodeId (browse / translate results use namespace indices)."""
    if isinstance(nid, o6.ExpandedNodeId):
        return o6.NodeId(nid)
    return nid


def qname_json(q, nsmap: NsMap = IDENTITY) -> dict:
    if q is None:
        return {"ns": 0, "name": ""}
    return {"ns": nsmap.wire(_process_index(q.ns)), "name": str(q.name or "")}


def ltext_json(t) -> dict:
    if t is None:
        return {"locale": "", "text": ""}
    return {"locale": str(t.locale or ""), "text": str(t.text or "")}


# ── Values (§7) ───────────────────────────────────────────────────────────────

BUILTIN = {
    "Null": 0,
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
    "ExpandedNodeId": 18,
    "StatusCode": 19,
    "QualifiedName": 20,
    "LocalizedText": 21,
    "ExtensionObject": 22,
    "DataValue": 23,
    "Variant": 24,
    "DiagnosticInfo": 25,
}

_NP_TYPES = {
    np.dtype(np.bool_): "Boolean",
    np.dtype(np.int8): "SByte",
    np.dtype(np.uint8): "Byte",
    np.dtype(np.int16): "Int16",
    np.dtype(np.uint16): "UInt16",
    np.dtype(np.int32): "Int32",
    np.dtype(np.uint32): "UInt32",
    np.dtype(np.int64): "Int64",
    np.dtype(np.uint64): "UInt64",
    np.dtype(np.float32): "Float",
    np.dtype(np.float64): "Double",
}


def shortest_float32(v: float):
    if not math.isfinite(v):
        return None
    packed = struct.pack("<f", v)
    for p in range(1, 10):
        s = f"{v:.{p}g}"
        try:
            if struct.pack("<f", float(s)) == packed:
                return float(s)
        except OverflowError:
            continue
    return v


def fmt_datetime(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    dt = dt.astimezone(timezone.utc)
    if dt.microsecond % 1000 == 0:
        return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"
    return dt.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def ticks(v) -> int:
    """100 ns ticks since 1601 of an o6.DateTime (or a datetime)."""
    if isinstance(v, datetime):
        aware = v if v.tzinfo is not None else v.replace(tzinfo=timezone.utc)
        delta = aware - _EPOCH_1601
        return (delta.days * 86400 + delta.seconds) * 10_000_000 + delta.microseconds * 10
    return int(v)


def to_datetime(v) -> datetime | None:
    """o6.DateTime → aware datetime; None for the null DateTime (0 ticks or less)."""
    if v is None:
        return None
    t = ticks(v)
    if t <= 0:
        return None
    return _EPOCH_1601 + timedelta(microseconds=t // 10)


def fmt_ua_datetime(v) -> str | None:
    return fmt_datetime(to_datetime(v))


def ts_present(v) -> bool:
    return v is not None and ticks(v) > 0


def type_of(v) -> str:
    """The built-in type of a decoded scalar (o6 has no Variant wrapper: the
    Python type is the Variant's type, wire-format-mapping.md)."""
    if v is None:
        return "Null"
    if isinstance(v, (bool, np.bool_)):
        return "Boolean"
    if isinstance(v, np.generic):
        return _NP_TYPES.get(v.dtype, "Unknown")
    if isinstance(v, o6.XmlElement):
        return "XmlElement"
    if isinstance(v, str):
        return "String"
    if isinstance(v, (bytes, bytearray)):
        return "ByteString"
    if isinstance(v, uuid.UUID):
        return "Guid"
    if isinstance(v, o6.DateTime):
        return "DateTime"
    if isinstance(v, o6.ExpandedNodeId):
        return "ExpandedNodeId"
    if isinstance(v, o6.NodeId):
        return "NodeId"
    if isinstance(v, o6.StatusCode):
        return "StatusCode"
    if isinstance(v, o6.QualifiedName):
        return "QualifiedName"
    if isinstance(v, o6.LocalizedText):
        return "LocalizedText"
    if isinstance(v, o6.DataValue):
        return "DataValue"
    if isinstance(v, o6.DiagnosticInfo):
        return "DiagnosticInfo"
    if isinstance(v, int):
        return "Int32"
    if isinstance(v, float):
        return "Double"
    return "ExtensionObject"


def array_type(v) -> str:
    if isinstance(v, np.ndarray) and v.dtype in _NP_TYPES:
        return _NP_TYPES[v.dtype]
    flat = list(np.asarray(v, dtype=object).ravel()) if isinstance(v, np.ndarray) else list(_flatten(v))
    for x in flat:
        if x is not None:
            return type_of(x)
    return "Null"


def _flatten(v):
    for x in v:
        if isinstance(x, (list, tuple)):
            yield from _flatten(x)
        else:
            yield x


def is_array(v) -> bool:
    return isinstance(v, (np.ndarray, list, tuple))


def scalar_json(v, t: str, nsmap: NsMap = IDENTITY):
    if v is None:
        return None
    if t in ("Int64", "UInt64"):
        return str(int(v))
    if t == "Float":
        return shortest_float32(float(v))
    if t == "Double":
        f = float(v)
        return f if math.isfinite(f) else None
    if t == "Boolean":
        return bool(v)
    if t in ("SByte", "Byte", "Int16", "UInt16", "Int32", "UInt32"):
        return int(v)
    if t in ("String", "XmlElement"):
        return str(v)
    if t == "DateTime":
        return fmt_ua_datetime(v)
    if t == "Guid":
        return str(v).lower()
    if t == "ByteString":
        return base64.b64encode(bytes(v)).decode()
    if t == "NodeId":
        return nodeid_str(v, nsmap)
    if t == "ExpandedNodeId":
        return expanded_str(v, nsmap)
    if t == "StatusCode":
        return status_json(v)
    if t == "QualifiedName":
        return qname_json(v, nsmap)
    if t == "LocalizedText":
        return ltext_json(v)
    if t == "ExtensionObject":
        return extension_object_json(v, nsmap)
    if t == "DataValue":
        return datavalue_json(v, nsmap)
    if t == "DiagnosticInfo":
        return diagnostic_json(v)
    return str(v)


def _nested(v, t, nsmap):
    if isinstance(v, np.ndarray):
        # A numeric array as nested lists of Python scalars (scalar_json keeps
        # the array's type t); an object array element by element.
        v = v.tolist() if v.dtype in _NP_TYPES else list(v)
    if isinstance(v, (list, tuple)):
        return [_nested(x, t, nsmap) for x in v]
    return scalar_json(v, t, nsmap)


def value_fields(v, nsmap: NsMap = IDENTITY) -> dict:
    """dataType / builtInType / [arrayDimensions] / value of a Variant's content."""
    if v is None:
        return {"dataType": "Null", "builtInType": 0, "value": None}
    if is_array(v):
        t = array_type(v)
        out = {"dataType": t, "builtInType": BUILTIN.get(t, 0)}
        if isinstance(v, np.ndarray) and v.ndim > 1:
            out["arrayDimensions"] = [int(d) for d in v.shape]
        out["value"] = _nested(v, t, nsmap)
        return out
    t = type_of(v)
    return {"dataType": t, "builtInType": BUILTIN.get(t, 0), "value": scalar_json(v, t, nsmap)}


def _declaration(cls):
    return getattr(cls, "__o6_declaration__", None)


def extension_object_json(v, nsmap: NsMap = IDENTITY):
    """§7 ExtensionObject: typeId (the NodeId of the encoding), encoding and
    body. A structure o6 decoded is encoded again with o6.encodeBinary, its
    encoding NodeId and name from the DataType declaration o6 generated for
    it; a member that cannot be established is left out (§7)."""
    if v is None:
        return None
    if isinstance(v, o6.ExtensionObject):
        body = getattr(v, "body", None)
        if body is None:
            return None
        if isinstance(body, (bytes, bytearray)):
            out = {}
            tid = getattr(v, "typeId", None)
            if tid is not None:
                out["typeId"] = nodeid_str(tid, nsmap)
            out["encoding"] = "binary"
            out["body"] = base64.b64encode(bytes(body)).decode()
            return out
        v = body
    out: dict = {}
    decl = _declaration(type(v))
    attrs = getattr(decl, "attributes", None)
    enc = getattr(attrs, "default_encoding_id", None)
    if enc is not None:
        out["typeId"] = nodeid_str(enc, nsmap)
    try:
        out["body"] = base64.b64encode(bytes(o6.encodeBinary(v))).decode()
        out["encoding"] = "binary"
    except Exception as e:  # noqa: BLE001
        log(f"warn: cannot encode {type(v).__name__}: {e!r}")
    name = getattr(decl, "browsename", None)
    out["dataTypeName"] = str(name) if name else type(v).__name__
    return out


def datavalue_json(dv, nsmap: NsMap = IDENTITY) -> dict:
    out: dict = {}
    val = getattr(dv, "value", None)
    if val is not None:
        out.update(value_fields(val, nsmap))
    st = getattr(dv, "status", None)
    if st is not None and sc_value(st) != 0:
        out["statusCode"] = status_json(st)
    if ts_present(getattr(dv, "sourceTimestamp", None)):
        out["sourceTimestamp"] = fmt_ua_datetime(dv.sourceTimestamp)
    if ts_present(getattr(dv, "serverTimestamp", None)):
        out["serverTimestamp"] = fmt_ua_datetime(dv.serverTimestamp)
    return out


def diagnostic_json(d) -> dict:
    out: dict = {}
    for attr, key in (
        ("symbolicId", "symbolicId"),
        ("namespaceUri", "namespaceUri"),
        ("localizedText", "localizedText"),
        ("locale", "locale"),
        ("additionalInfo", "additionalInfo"),
    ):
        val = getattr(d, attr, None)
        if val is not None and val != -1:
            out[key] = val if isinstance(val, str) else int(val)
    inner = getattr(d, "innerStatusCode", None)
    if inner is not None and sc_value(inner) != 0:
        out["innerStatusCode"] = status_json(inner)
    return out


def dv_item(dv, nsmap: NsMap = IDENTITY) -> dict:
    """A DataValue as the notification / history item of §4: the value
    fields, statusCode always, timestamps when present."""
    item = value_fields(getattr(dv, "value", None), nsmap)
    item["statusCode"] = status_json(getattr(dv, "status", 0))
    if ts_present(getattr(dv, "sourceTimestamp", None)):
        item["sourceTimestamp"] = fmt_ua_datetime(dv.sourceTimestamp)
    if ts_present(getattr(dv, "serverTimestamp", None)):
        item["serverTimestamp"] = fmt_ua_datetime(dv.serverTimestamp)
    return item


# ── NodeId input (§8) ─────────────────────────────────────────────────────────


def _parse_identifier(rest: str, original: str):
    if rest.startswith("i="):
        try:
            n = int(rest[2:])
        except ValueError:
            raise InputError(f"malformed NodeId: '{original}'")
        if n < 0 or n > 0xFFFFFFFF:
            raise InputError(f"malformed NodeId: '{original}'")
        return "i", n
    if rest.startswith("s="):
        return "s", rest[2:]
    if rest.startswith("g="):
        try:
            return "g", uuid.UUID(rest[2:])
        except ValueError:
            raise InputError(f"malformed NodeId: '{original}'")
    if rest.startswith("b="):
        try:
            return "b", base64.b64decode(rest[2:], validate=True)
        except Exception:
            raise InputError(f"malformed NodeId: '{original}'")
    raise InputError(f"malformed NodeId: '{original}'")


def parse_nodeid_syntax(s: str):
    """(namespace uri or None, server ns index, kind, identifier). No network."""
    if s is None or s == "":
        raise InputError("malformed NodeId: ''")
    if s.startswith("nsu="):
        semi = s.find(";")
        if semi < 0 or semi == 4:
            raise InputError(f"malformed NodeId: '{s}'")
        kind, ident = _parse_identifier(s[semi + 1 :], s)
        return s[4:semi], 0, kind, ident
    if s.startswith("ns="):
        semi = s.find(";")
        if semi < 0:
            raise InputError(f"malformed NodeId: '{s}'")
        try:
            ns = int(s[3:semi])
        except ValueError:
            raise InputError(f"malformed NodeId: '{s}'")
        if ns < 0 or ns > 0xFFFF:
            raise InputError(f"malformed NodeId: '{s}'")
        kind, ident = _parse_identifier(s[semi + 1 :], s)
        return None, ns, kind, ident
    kind, ident = _parse_identifier(s, s)
    return None, 0, kind, ident


def make_nodeid(kind: str, ident, process_ns: int):
    return o6.NodeId(ns=process_ns, **{kind: ident})


def nodeid_from(s: str, nsmap: NsMap = IDENTITY):
    """A NodeId literal of the server's indices (no nsu=) as an o6.NodeId."""
    uri, ns, kind, ident = parse_nodeid_syntax(s)
    if uri is not None:
        if uri not in nsmap.uris:
            raise InputError(f"nsu= is not allowed in a NodeId literal: '{s}'")
        ns = nsmap.uris.index(uri)
    return make_nodeid(kind, ident, nsmap.process(ns))


# ── Value literals (§12) ──────────────────────────────────────────────────────

_INT_TYPES = {
    "SByte": (np.int8, -128, 127),
    "Byte": (np.uint8, 0, 255),
    "Int16": (np.int16, -32768, 32767),
    "UInt16": (np.uint16, 0, 65535),
    "Int32": (np.int32, -(2**31), 2**31 - 1),
    "UInt32": (np.uint32, 0, 2**32 - 1),
    "Int64": (np.int64, -(2**63), 2**63 - 1),
    "UInt64": (np.uint64, 0, 2**64 - 1),
}

SCALAR_TYPES = set(BUILTIN) - {"Null"}


def parse_datetime(s: str) -> datetime:
    t = s.strip()
    if t.endswith("Z") or t.endswith("z"):
        t = t[:-1] + "+00:00"
    if "." in t:
        head, frac = t.split(".", 1)
        digits = ""
        i = 0
        while i < len(frac) and frac[i].isdigit():
            digits += frac[i]
            i += 1
        tail = frac[i:]
        digits = (digits + "000000")[:6]
        t = f"{head}.{digits}{tail}"
    dt = datetime.fromisoformat(t)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def ua_datetime(dt: datetime):
    return o6.DateTime(ticks(dt))


def parse_expanded(s: str, nsmap: NsMap = IDENTITY):
    srv = 0
    uri = None
    rest = s
    if rest.startswith("svr="):
        semi = rest.find(";")
        if semi < 0:
            raise InputError(f"malformed ExpandedNodeId: '{s}'")
        srv = int(rest[4:semi])
        rest = rest[semi + 1 :]
    ns = 0
    if rest.startswith("nsu="):
        semi = rest.find(";")
        if semi < 0:
            raise InputError(f"malformed ExpandedNodeId: '{s}'")
        uri = rest[4:semi]
        rest = rest[semi + 1 :]
    elif rest.startswith("ns="):
        semi = rest.find(";")
        ns = int(rest[3:semi])
        rest = rest[semi + 1 :]
    kind, ident = _parse_identifier(rest, s)
    text = f"{kind}={base64.b64encode(ident).decode() if kind == 'b' else ident}"
    if uri:
        text = f"nsu={uri};{text}"
    elif ns:
        text = f"ns={nsmap.process(ns)};{text}"
    if srv:
        text = f"svr={srv};{text}"
    return o6.ExpandedNodeId(text)


def parse_status(s: str):
    s = s.strip()
    return o6.StatusCode(int(s, 16) if s.lower().startswith("0x") else int(s))


def parse_scalar(t: str, lit: str, nsmap: NsMap = IDENTITY):
    """The o6 Python value of a §12 literal, typed so that o6 sends the type."""
    try:
        if t == "Boolean":
            low = lit.strip().lower()
            if low in ("true", "1"):
                return True
            if low in ("false", "0"):
                return False
            raise ValueError(lit)
        if t in _INT_TYPES:
            cls, lo, hi = _INT_TYPES[t]
            n = int(lit.strip(), 10)
            if n < lo or n > hi:
                raise ValueError(f"{lit} out of range for {t}")
            return cls(n)
        if t in ("Float", "Double"):
            low = lit.strip()
            if low in ("NaN", "nan"):
                f = float("nan")
            elif low in ("Infinity", "+Infinity", "inf"):
                f = float("inf")
            elif low in ("-Infinity", "-inf"):
                f = float("-inf")
            else:
                f = float(low)
            return np.float32(f) if t == "Float" else np.float64(f)
        if t == "String":
            return lit
        if t == "DateTime":
            return ua_datetime(parse_datetime(lit))
        if t == "Guid":
            return uuid.UUID(lit.strip())
        if t == "ByteString":
            return base64.b64decode(lit.strip(), validate=True)
        if t == "XmlElement":
            return o6.XmlElement(lit)
        if t == "NodeId":
            return nodeid_from(lit.strip(), nsmap)
        if t == "ExpandedNodeId":
            return parse_expanded(lit.strip(), nsmap)
        if t == "StatusCode":
            return parse_status(lit)
        if t == "QualifiedName":
            if ":" in lit:
                ns, name = lit.split(":", 1)
                try:
                    return o6.QualifiedName(nsmap.process(int(ns)), name)
                except ValueError:
                    return o6.QualifiedName(0, lit)
            return o6.QualifiedName(0, lit)
        if t == "LocalizedText":
            if ":" in lit:
                loc, text = lit.split(":", 1)
                return o6.LocalizedText(text, loc)
            return o6.LocalizedText(lit, "")
        if t == "Variant":
            inner_t, _, inner = lit.partition(":")
            return build_value(inner_t, inner, nsmap)
        if t == "DataValue":
            inner_t, _, inner = lit.partition(":")
            return o6.DataValue(build_value(inner_t, inner, nsmap))
    except InputError:
        raise
    except Exception as e:  # noqa: BLE001
        raise InputError(f"invalid {t} literal '{lit}': {e}")
    if t in ("ExtensionObject", "DiagnosticInfo"):
        raise InputError(f"{t} literals are not supported by the o6-python adapter")
    raise InputError(f"unknown type: {t}")


def _split_array(lit: str) -> list[str]:
    s = lit.strip()
    if s == "":
        return []
    if s.startswith("["):
        try:
            arr = json.loads(s)
            return [x if isinstance(x, str) else json.dumps(x) for x in arr]
        except ValueError:
            pass
    return lit.split(",")


_NP_ARRAY = {name: np.dtype(t) for name, (t, _, _) in _INT_TYPES.items()}
_NP_ARRAY.update({"Float": np.dtype(np.float32), "Double": np.dtype(np.float64), "Boolean": np.dtype(np.bool_)})


def build_value(type_str: str, lit: str, nsmap: NsMap = IDENTITY):
    """The o6 value of a §12 literal; arrays are NumPy arrays (the numeric
    and Boolean types) or lists. Raises InputError."""
    if type_str.endswith("[]"):
        base = type_str[:-2]
        if base not in SCALAR_TYPES:
            raise InputError(f"unknown type: {type_str}")
        parts = _split_array(lit)
        vals = [parse_scalar(base, p if base in ("String", "XmlElement") else p.strip(), nsmap) for p in parts]
        if base in _NP_ARRAY:
            return np.array(vals, dtype=_NP_ARRAY[base])
        return vals
    if type_str not in SCALAR_TYPES:
        raise InputError(f"unknown type: {type_str}")
    return parse_scalar(type_str, lit, nsmap)


def lenient_value(type_str: str, lit: str, nsmap: NsMap = IDENTITY):
    """write / call keep the pre-v0.7.0 leniency (§12): an unknown type or a
    malformed literal is sent as a String and the server answers."""
    try:
        return build_value(type_str, lit, nsmap)
    except InputError:
        return lit


# ── Structures of o6's ns0 types ───────────────────────────────────────────────


def mk(cls, **fields):
    """An instance of an o6 DataType class with these fields set (the
    generated constructors take no keyword arguments for every type)."""
    o = cls()
    for k, v in fields.items():
        setattr(o, k, v)
    return o


NODE_CLASSES = {
    0: "Unspecified",
    1: "Object",
    2: "Variable",
    4: "Method",
    8: "ObjectType",
    16: "VariableType",
    32: "ReferenceType",
    64: "DataType",
    128: "View",
}


def node_class_name(nc) -> str:
    try:
        return NODE_CLASSES.get(int(nc), "Unspecified")
    except (TypeError, ValueError):
        return "Unspecified"


# ── Argument helpers ──────────────────────────────────────────────────────────


class Args:
    """Flag lookup with the same semantics as the other adapters: --flag value."""

    def __init__(self, argv: list[str]):
        self.argv = argv

    def get(self, flag: str, default=None):
        for i in range(len(self.argv) - 1):
            if self.argv[i] == flag:
                return self.argv[i + 1]
        return default

    def all(self, flag: str) -> list[str]:
        return [self.argv[i + 1] for i in range(len(self.argv) - 1) if self.argv[i] == flag]

    def has(self, flag: str) -> bool:
        return flag in self.argv

    def int(self, flag: str, default: int) -> int:
        v = self.get(flag)
        if v is None:
            return default
        try:
            return int(v)
        except ValueError:
            raise InputError(f"{flag}: not an integer: '{v}'")

    def float(self, flag: str, default: float) -> float:
        v = self.get(flag)
        if v is None:
            return default
        try:
            return float(v)
        except ValueError:
            raise InputError(f"{flag}: not a number: '{v}'")

    def bool(self, flag: str, default: bool) -> bool:
        v = self.get(flag)
        if v is None:
            return default
        low = v.lower()
        if low in ("true", "1", "yes"):
            return True
        if low in ("false", "0", "no"):
            return False
        raise InputError(f"{flag}: expected true or false, got '{v}'")
