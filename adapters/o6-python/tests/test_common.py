# SPDX-License-Identifier: AGPL-3.0-or-later
"""Canonical JSON forms (docs/CONTAINER_CONTRACT.md §3, §6, §7), NodeId input
(§8) and value literals (§12) on o6's Python values."""

import json
import unittest
import uuid
from datetime import datetime, timezone

import numpy as np
import o6

from opcua_interop_o6 import common
from opcua_interop_o6.common import InputError


class NodeIdTest(unittest.TestCase):
    def test_canonical_form(self):
        cases = [
            (o6.NodeId(85), "i=85"),
            (o6.NodeId(ns=0, s="x"), "ns=0;s=x"),
            (o6.NodeId(ns=1, i=7), "ns=1;i=7"),
            (o6.NodeId(ns=1, g=uuid.UUID("72962B91-FA75-4AE6-8D28-B404DC7DAF63")), "ns=1;g=72962b91-fa75-4ae6-8d28-b404dc7daf63"),
            (o6.NodeId(ns=1, b=b"\x01\x02"), "ns=1;b=AQI="),
            (None, "i=0"),
        ]
        for nid, want in cases:
            with self.subTest(want=want):
                self.assertEqual(common.nodeid_str(nid), want)

    def test_server_indices(self):
        """A process index of o6 is reported as the server's index."""
        nsmap = common.NsMap((("urn:x", 140, 2),), ["http://opcfoundation.org/UA/", "urn:server", "urn:x"])
        self.assertEqual(nsmap.wire(140), 2)
        self.assertEqual(nsmap.process(2), 140)
        self.assertEqual(nsmap.process(9), 9)

    def test_parse(self):
        self.assertEqual(common.parse_nodeid_syntax("i=85"), (None, 0, "i", 85))
        self.assertEqual(common.parse_nodeid_syntax("ns=2;s=a;b"), (None, 2, "s", "a;b"))
        self.assertEqual(common.parse_nodeid_syntax("nsu=urn:x;s=Scalar.Int32"), ("urn:x", 0, "s", "Scalar.Int32"))

    def test_malformed_is_an_input_error(self):
        for bad in ("", "nsu=missing", "nsu=;i=1", "ns=x;i=1", "ns=70000;i=1", "i=abc", "i=-1", "i=4294967296",
                    "g=not-a-guid", "b=!!", "q=1"):
            with self.subTest(bad=bad), self.assertRaises(InputError):
                common.parse_nodeid_syntax(bad)


class StatusTest(unittest.TestCase):
    def test_names(self):
        self.assertEqual(common.status_json(0), {"name": "Good", "code": 0, "severity": "Good"})
        self.assertEqual(common.status_json(0x80340000)["name"], "BadNodeIdUnknown")
        self.assertEqual(common.status_json(0x803B0000)["name"], "BadNotWritable")
        self.assertEqual(common.status_json(0x40000000)["severity"], "Uncertain")

    def test_info_bits_keep_the_base_name(self):
        self.assertEqual(common.status_json(0x00000480)["name"], "Good")


class ValueTest(unittest.TestCase):
    def test_scalars(self):
        self.assertEqual(common.value_fields(np.int64(-5)), {"dataType": "Int64", "builtInType": 8, "value": "-5"})
        self.assertEqual(common.value_fields(np.float32(12.5))["value"], 12.5)
        self.assertEqual(common.value_fields(np.float32(0.1))["value"], 0.1)
        self.assertEqual(common.value_fields(True)["dataType"], "Boolean")
        self.assertEqual(common.value_fields(b"\x01")["value"], "AQ==")
        self.assertEqual(common.value_fields(o6.LocalizedText("t", "en"))["value"], {"locale": "en", "text": "t"})
        self.assertEqual(common.value_fields(None), {"dataType": "Null", "builtInType": 0, "value": None})

    def test_arrays(self):
        m = common.value_fields(np.array([[1.1, 2.2], [3.3, 4.4], [5.5, 6.6]]))
        self.assertEqual(m["arrayDimensions"], [3, 2])
        self.assertEqual(m["value"], [[1.1, 2.2], [3.3, 4.4], [5.5, 6.6]])
        b = common.value_fields(np.array([b"\x01\x02\x03", b"\x04\x05\x06"], dtype=object))
        self.assertEqual((b["dataType"], b["value"]), ("ByteString", ["AQID", "BAUG"]))
        e = common.value_fields(np.array([], dtype=np.int32))
        self.assertEqual((e["dataType"], e["value"]), ("Int32", []))
        i = common.value_fields(np.array([1, 2], dtype=np.uint64))
        self.assertEqual(i["value"], ["1", "2"])

    def test_datetime(self):
        dt = datetime(2026, 7, 24, 10, 0, 5, tzinfo=timezone.utc)
        self.assertEqual(common.fmt_ua_datetime(o6.DateTime(dt)), "2026-07-24T10:00:05.000Z")
        self.assertIsNone(common.fmt_ua_datetime(o6.DateTime(0)))
        self.assertEqual(common.parse_datetime("2026-07-24T10:00:05.5Z"), dt.replace(microsecond=500000))

    def test_literals(self):
        self.assertEqual(common.build_value("Int32", "-7"), np.int32(-7))
        self.assertIsInstance(common.build_value("Int32", "-7"), np.int32)
        self.assertIsInstance(common.build_value("Float", "1.5"), np.float32)
        self.assertEqual(common.build_value("Boolean", "true"), True)
        self.assertEqual(list(common.build_value("Int32[]", "1,2,3")), [1, 2, 3])
        self.assertEqual(common.build_value("String[]", '["a","b"]'), ["a", "b"])
        with self.assertRaises(InputError):
            common.build_value("Byte", "256")
        with self.assertRaises(InputError):
            common.build_value("Nope", "1")
        self.assertEqual(common.lenient_value("Int32", "x"), "x")


class EnvelopeTest(unittest.TestCase):
    def test_failure(self):
        r = common.Result("read").set_service(0x80340000).fail("service", "no")
        doc = json.loads(r.to_json())
        self.assertEqual(doc["schemaVersion"], "1.2")
        self.assertEqual(doc["adapter"], "o6-python")
        self.assertFalse(doc["success"])
        self.assertEqual(doc["serviceResult"]["name"], "BadNodeIdUnknown")
        self.assertEqual(doc["error"], {"category": "service", "message": "no"})


if __name__ == "__main__":
    unittest.main()
