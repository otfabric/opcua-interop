# SPDX-License-Identifier: AGPL-3.0-or-later
"""The certificate helpers of pki.py. testdata/pki holds public certificates
only: ca.crt (a self-signed CA), leaf.crt / leaf.der (issued by it, SAN URI
urn:otfabric:opcua-interop:test:leaf), self-signed.crt (SAN URI
urn:otfabric:opcua-interop:test:self-signed)."""

import tempfile
import unittest
from pathlib import Path

from opcua_interop_o6 import pki

DATA = Path(__file__).resolve().parent.parent / "testdata" / "pki"


class PkiTest(unittest.TestCase):
    def test_application_uri(self):
        self.assertEqual(pki.certificate_uri(DATA / "leaf.crt"), "urn:otfabric:opcua-interop:test:leaf")
        self.assertEqual(pki.certificate_uri(DATA / "leaf.der"), "urn:otfabric:opcua-interop:test:leaf")
        self.assertEqual(pki.certificate_uri(DATA / "self-signed.crt"), "urn:otfabric:opcua-interop:test:self-signed")
        self.assertIsNone(pki.certificate_uri(DATA / "missing.crt"))
        self.assertIsNone(pki.application_uri(b"\x30\x03\x02\x01\x00"))

    def test_pem_and_der_agree(self):
        self.assertEqual(pki.read_der(DATA / "leaf.crt"), (DATA / "leaf.der").read_bytes())
        self.assertEqual(pki.thumbprint(pki.read_der(DATA / "leaf.crt")), "4D78D6D654563A781632EE787892E075FE031091")

    def test_pki_dir_layout(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for sub in ("trusted/certs", "trusted/crl", "issuers/certs", "issuers/crl"):
                (root / sub).mkdir(parents=True)
            (root / "trusted/certs/ca.crt").write_bytes((DATA / "ca.crt").read_bytes())
            (root / "trusted/certs/notes.txt").write_text("ignored")
            (root / "issuers/certs/leaf.der").write_bytes((DATA / "leaf.der").read_bytes())
            (root / "trusted/crl/ca.crl").write_bytes(b"x")
            trusted, issuers, crls = pki.pki_dir_lists(root)
            self.assertEqual([Path(p).name for p in trusted], ["ca.crt"])
            self.assertEqual([Path(p).name for p in issuers], ["leaf.der"])
            self.assertEqual([Path(p).name for p in crls], ["ca.crl"])
            self.assertEqual(pki.pki_dir_lists(root / "missing"), ([], [], []))


if __name__ == "__main__":
    unittest.main()
