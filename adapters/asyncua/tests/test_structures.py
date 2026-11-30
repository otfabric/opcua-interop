"""Structured values (docs/CONTAINER_CONTRACT.md §7.1): the members of an
ExtensionObject asyncua decoded, and of one it did not."""

import base64
import dataclasses
import enum
import json
import typing
import unittest
from datetime import datetime, timezone

from asyncua import ua
from asyncua.common.utils import Buffer
from asyncua.ua import ua_binary

from opcua_interop_asyncua import common


class Colour(enum.IntEnum):
    Red = 1


@dataclasses.dataclass
class WithOptionals:
    data_type = ua.NodeId(3001, 2)
    Encoding: ua.UInt32 = dataclasses.field(default=0, repr=False, compare=False)
    Count: ua.Int64 = 0
    Name: typing.Optional[ua.String] = None
    Numbers: typing.Optional[typing.List[ua.UInt32]] = None
    Paint: Colour = Colour.Red


class AUnion(ua.UaUnion):
    data_type = ua.NodeId(3002, 2)
    _union_types = [ua.String, ua.Range]

    def __init__(self, switch, value):
        self.Encoding = switch
        self.Value = value

    Text = property(lambda self: self.Value if self.Encoding == 1 else None)
    Limits = property(lambda self: self.Value if self.Encoding == 2 else None)


def eu():
    return ua.EUInformation(NamespaceUri="urn:u", UnitId=-1, DisplayName=ua.LocalizedText("pc/min", "en"),
                            Description=ua.LocalizedText("pieces per minute"))


class DecodedTest(unittest.TestCase):
    def test_type_body_and_fields(self):
        out = common.extension_object_json(eu())
        self.assertEqual(out["typeId"], "i=889")
        self.assertEqual(out["encoding"], "binary")
        self.assertEqual(out["dataTypeName"], "EUInformation")
        body = Buffer(base64.b64decode(out["body"]))
        self.assertEqual(ua_binary.struct_from_binary(ua.EUInformation, body), eu())
        self.assertEqual(out["structure"], {"dataType": "i=887", "fields": {
            "NamespaceUri": "urn:u", "UnitId": -1, "DisplayName": {"locale": "en", "text": "pc/min"},
            "Description": {"locale": "", "text": "pieces per minute"}}})

    def test_variant_field(self):
        for v, want in ((ua.Variant(), None), (ua.Variant(7, ua.VariantType.Int32), 7)):
            got = common.structure_json(ua.LiteralOperand(Value=v))["fields"]["Value"]
            self.assertEqual(got if want is None else (got["dataType"], got["value"]), want if want is None else ("Int32", 7))

    def test_array_of_structures(self):
        out = common.variant_fields(ua.Variant([eu(), eu()], ua.VariantType.ExtensionObject))
        self.assertEqual([v["structure"]["fields"]["UnitId"] for v in out["value"]], [-1, -1])
        json.dumps(out, allow_nan=False)

    def test_nested_structure_enumeration_and_null_datetime(self):
        status = ua.ServerStatusDataType(
            StartTime=datetime(1601, 1, 1, tzinfo=timezone.utc),
            CurrentTime=datetime(2026, 7, 24, 10, 0, tzinfo=timezone.utc),
            State=ua.ServerState.Suspended, BuildInfo=ua.BuildInfo(ProductName="p"), SecondsTillShutdown=7)
        f = common.structure_json(status)["fields"]
        self.assertIsNone(f["StartTime"])
        self.assertEqual(f["CurrentTime"], "2026-07-24T10:00:00.000Z")
        self.assertEqual(f["State"], {"value": 3, "name": "Suspended"})
        self.assertEqual(f["SecondsTillShutdown"], 7)
        self.assertEqual(f["BuildInfo"]["dataType"], "i=338")
        self.assertEqual(f["BuildInfo"]["fields"]["ProductName"], "p")
        self.assertIsNone(f["BuildInfo"]["fields"]["ProductUri"])

    def test_null_and_empty(self):
        for text in (None, "", "x"):
            out = common.structure_json(ua.EUInformation(NamespaceUri=text))
            self.assertEqual(out["fields"]["NamespaceUri"], text)
        for dims in (None, [], [3]):
            out = common.structure_json(ua.Argument(Name="a", DataType=ua.NodeId(6), ArrayDimensions=dims))
            self.assertEqual(out["fields"]["ArrayDimensions"], dims)
            self.assertEqual(out["fields"]["DataType"], "i=6")

    def test_optional_fields(self):
        absent = common.structure_json(WithOptionals(Count=2**40))
        self.assertEqual(absent, {"dataType": "ns=2;i=3001", "fields": {
            "Count": str(2**40), "Paint": {"value": 1, "name": "Red"}}})
        present = common.structure_json(WithOptionals(Name="", Numbers=[]))
        self.assertEqual(present["fields"]["Name"], "")
        self.assertEqual(present["fields"]["Numbers"], [])

    def test_union(self):
        self.assertEqual(common.structure_json(AUnion(0, None)),
                         {"dataType": "ns=2;i=3002", "switchValue": 0, "fields": {}})
        self.assertEqual(common.structure_json(AUnion(1, "a")),
                         {"dataType": "ns=2;i=3002", "switchValue": 1, "fields": {"Text": "a"}})
        self.assertEqual(common.structure_json(AUnion(2, ua.Range(Low=1.5, High=2.0)))["fields"],
                         {"Limits": {"dataType": "i=884", "fields": {"Low": 1.5, "High": 2.0}}})
        self.assertEqual(common.structure_json(AUnion(2, ua.Range()))["switchValue"], 2)

    def test_a_type_asyncua_has_no_encoding_of(self):
        # No fake typeId: the member is left out.
        out = common.extension_object_json(WithOptionals())
        self.assertNotIn("typeId", out)
        self.assertEqual(out["dataTypeName"], "WithOptionals")
        self.assertEqual(out["structure"]["dataType"], "ns=2;i=3001")


class UndecodedTest(unittest.TestCase):
    def test_unknown_type_keeps_its_body(self):
        eo = ua.ExtensionObject(TypeId=ua.NodeId(5, 2), Body=b"\x01\x02")
        self.assertEqual(common.extension_object_json(eo), {"typeId": "ns=2;i=5", "encoding": "binary", "body": "AQI="})

    def test_read_asks_for_the_types_of_the_server(self):
        own = ua.ExtensionObject(TypeId=ua.NodeId(5, 2), Body=b"")
        for v, want in ((None, False), (ua.Variant(), False), (ua.Variant(1, ua.VariantType.Int32), False),
                        (ua.Variant(own, ua.VariantType.ExtensionObject), True),
                        (ua.Variant([eu(), own], ua.VariantType.ExtensionObject), True),
                        (ua.Variant([eu()], ua.VariantType.ExtensionObject), False)):
            self.assertEqual(common.holds_undecoded(v), want)

    def test_empty(self):
        self.assertIsNone(common.extension_object_json(None))
        self.assertIsNone(common.extension_object_json(ua.ExtensionObject()))

    def test_a_field_asyncua_takes_for_an_encoding_mask(self):
        self.assertNotIn("structure", common.extension_object_json(ua.SessionSecurityDiagnosticsDataType()))


if __name__ == "__main__":
    unittest.main()
