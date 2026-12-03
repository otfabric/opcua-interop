# SPDX-License-Identifier: AGPL-3.0-or-later
"""The fixtures as o6 address spaces (a server that is not started), the
method behaviours and the server's role mapping."""

import itertools
import unittest
from pathlib import Path

import numpy as np
import o6

from opcua_interop_o6 import fixture, methods, server

DATA = Path(__file__).resolve().parent.parent / "testdata"
_ports = itertools.count(48500)


def build(name: str):
    data = fixture.load(str(DATA / name))
    srv = o6.Server(port=next(_ports))
    srv.config.setHistoryDatabase()
    space = fixture.AddressSpace(srv, data)
    space.build()
    return srv, space, data


class FixtureTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv, cls.space, cls.data = build("fixture.json")

    def nid(self, short):
        return self.space.nodes[f"nsu=urn:otfabric:opcua-interop:model;s={short}"]

    def test_every_node_is_created(self):
        self.assertEqual(len(self.space.nodes), len(self.data["nodes"]))

    def test_values(self):
        self.assertEqual(self.srv.read(self.nid("Scalar.Int32")), -123456789)
        self.assertIsInstance(self.srv.read(self.nid("Scalar.Int32")), np.int32)
        self.assertEqual(self.srv.read(self.nid("Scalar.Int64")), -1234567890123456789)
        self.assertIsInstance(self.srv.read(self.nid("Scalar.UInt64")), np.uint64)
        self.assertEqual(self.srv.read(self.nid("Scalar.String")), "OPC UA – 兼容性 – Δ")
        m = self.srv.read(self.nid("Array.Matrix2D"))
        self.assertEqual(m.shape, (3, 2))
        self.assertEqual(list(self.srv.read(self.nid("Array.ByteString"))), [b"\x01\x02\x03", b"\x04\x05\x06"])
        self.assertEqual(len(self.srv.read(self.nid("Array.Empty"))), 0)

    def test_access_levels(self):
        al = o6.AttributeId.ACCESS_LEVEL
        self.assertEqual(int(self.srv.read(self.nid("Access.ReadOnly"), attr=al)), 1)
        self.assertEqual(int(self.srv.read(self.nid("Access.WriteOnly"), attr=al)), 2)
        self.assertEqual(int(self.srv.read(self.nid("History.Temperature"), attr=al)) & 5, 5)

    def test_events_source_notifies(self):
        self.assertEqual(int(self.srv.read(self.nid("Events.Source"), attr=o6.AttributeId.EVENT_NOTIFIER)), 1)

    def test_eurange(self):
        names = [str(rd.browseName.name) for rd in self.srv.browse(self.nid("Analog.Level"), reftype=o6.NodeId(46))]
        self.assertIn("EURange", names)

    def test_display_name(self):
        dn = self.srv.read(self.nid("Scalar.Boolean"), attr=o6.AttributeId.DISPLAY_NAME)
        self.assertEqual(str(dn.text), "Boolean Value")

    def test_gds_fixture(self):
        _, space, data = build("gds-fixture.json")
        self.assertEqual(len(space.nodes), len(data["nodes"]))


class MethodsTest(unittest.TestCase):
    def test_behaviours(self):
        self.assertEqual(methods.make("Add")(None, np.int32(10), np.int32(20)), (o6.StatusCode.GOOD, 30))
        self.assertEqual(methods.make("Add")(None, np.int32(2**31 - 1), np.int32(1))[1], -(2**31))
        self.assertEqual(methods.make("Multiply")(None, 1.5, 2.0)[1], 3.0)
        self.assertEqual(methods.make("Echo")(None, "x"), (o6.StatusCode.GOOD, "x"))
        self.assertEqual(methods.make("NoArguments")(None), (o6.StatusCode.GOOD, True))
        self.assertEqual(methods.make("MultipleOutputs")(None, np.int32(21))[1:], (42, "21"))
        self.assertEqual(methods.make("Fail")(None), (o6.StatusCode.BAD_INTERNAL_ERROR,))


class ServerTest(unittest.TestCase):
    def test_roles(self):
        self.assertIs(server.role_of("SecurityAdmin"), o6.roles.security_admin)
        self.assertIs(server.role_of("AuthenticatedUser"), o6.roles.authenticated_user)
        self.assertIsNone(server.role_of("CertificateAuthorityAdmin"))

    def test_refused_flags(self):
        for flag in ("--lds", "--pubsub-config", "--https-port", "--mdns-name"):
            with self.subTest(flag=flag):
                self.assertEqual(server.run(["--fixture", str(DATA / "fixture.json"), flag, "x"]), 2)

    def test_invalid_fixture(self):
        self.assertEqual(server.run(["--fixture", str(DATA / "missing.json"), "--ready-file", "/tmp/o6-ready"]), 5)


if __name__ == "__main__":
    unittest.main()
