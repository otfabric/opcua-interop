# SPDX-License-Identifier: AGPL-3.0-or-later
"""The client's refusals and argument checks, which need no server
(docs/CONTAINER_CONTRACT.md §1, §5)."""

import contextlib
import io
import json
import unittest

from opcua_interop_o6 import capabilities, client


def run(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        rc = client.run(list(argv))
    text = out.getvalue().strip()
    return rc, (json.loads(text) if text else None)


class RefusalTest(unittest.TestCase):
    def test_unsupported_operations_exit_2(self):
        for op in client.UNSUPPORTED_OPS:
            with self.subTest(op=op):
                rc, doc = run(op, "--endpoint", "opc.tcp://localhost:1")
                self.assertEqual(rc, 2)
                self.assertEqual(doc["error"]["category"], "input")
                self.assertFalse(doc["success"])

    def test_json_transport_encoding_is_refused(self):
        rc, doc = run("read", "--endpoint", "opc.tcp://localhost:1", "--node", "i=85", "--transport-encoding", "json")
        self.assertEqual((rc, doc["error"]["category"]), (2, "input"))

    def test_ecc_policy_is_refused(self):
        rc, doc = run("read", "--endpoint", "opc.tcp://localhost:1", "--node", "i=85",
                      "--security-policy", "ECC_nistP256", "--security-mode", "Sign")
        self.assertEqual(rc, 2)
        self.assertIn("ECC", doc["error"]["message"])

    def test_malformed_node_is_an_input_error(self):
        rc, doc = run("read", "--endpoint", "opc.tcp://localhost:1", "--node", "i=abc")
        self.assertEqual((rc, doc["serviceResult"]["name"]), (2, "BadInvalidArgument"))

    def test_missing_endpoint(self):
        rc, doc = run("read", "--node", "i=85")
        self.assertEqual(rc, 2)

    def test_unreachable_server_is_a_transport_error(self):
        rc, doc = run("read", "--endpoint", "opc.tcp://127.0.0.1:1", "--node", "i=85", "--connect-timeout", "1")
        self.assertEqual(rc, 3)
        self.assertEqual(doc["error"]["category"], "transport")


class CapabilitiesTest(unittest.TestCase):
    def test_operations_are_dispatched(self):
        caps = capabilities.capabilities()
        self.assertEqual(set(caps["clientOperations"]), set(client.COMMANDS))
        self.assertFalse(set(client.COMMANDS) & set(client.UNSUPPORTED_OPS))

    def test_document(self):
        caps = capabilities.capabilities()
        for key in ("schemaVersion", "adapter", "stack", "fixtureSchemaVersions", "roles", "transports", "encodings",
                    "clientOperations", "serverServices", "securityProfiles", "userTokenTypes"):
            self.assertIn(key, caps)
        self.assertEqual(caps["adapter"]["name"], "o6-python")
        self.assertFalse(caps["pubsub"]["supported"])
        self.assertNotIn("upstream", caps)  # an independent engine
        for undeclared in ("percent-deadband", "history-events", "lds", "mdns", "ecc-security", "pubsub", "alarms"):
            self.assertNotIn(undeclared, caps["serverFeatures"])


if __name__ == "__main__":
    unittest.main()
