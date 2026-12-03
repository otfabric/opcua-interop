# SPDX-License-Identifier: AGPL-3.0-or-later
"""Certificates and trust lists in the layout of the test PKI
(certs/generate.sh): PEM or DER in *.crt / *.der / *.pem files, CRLs in *.crl
files, `<pki-dir>/trusted/{certs,crl}` and `<pki-dir>/issuers/{certs,crl}`.

o6 takes certificates, trust lists and revocation lists as files or bytes
and validates with open62541's OpenSSL certificate verification; the helpers
here only find the files and read the one thing o6 does not: the
ApplicationUri (the URI of the SubjectAltName) of an application certificate,
with a minimal DER reader (the image has no X.509 library besides OpenSSL in
o6)."""

from __future__ import annotations

import base64
import hashlib
from pathlib import Path

CERT_SUFFIXES = (".crt", ".cer", ".der", ".pem")
CRL_SUFFIXES = (".crl",)

_SAN_OID = bytes.fromhex("551d11")  # 2.5.29.17 subjectAltName


def der_of(data: bytes) -> bytes:
    """The DER bytes of a PEM or DER certificate (the first PEM block)."""
    text = data.lstrip()
    if text.startswith(b"-----"):
        lines = text.decode("ascii", "replace").splitlines()
        body = []
        inside = False
        for line in lines:
            if line.startswith("-----BEGIN"):
                inside = True
                continue
            if line.startswith("-----END"):
                break
            if inside:
                body.append(line.strip())
        return base64.b64decode("".join(body))
    return data


def read_der(path) -> bytes:
    return der_of(Path(path).read_bytes())


def _tlv(buf: bytes, i: int):
    """(tag, start of content, end of content) of the DER element at i."""
    tag = buf[i]
    n = buf[i + 1]
    j = i + 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[j : j + k], "big")
        j += k
    return tag, j, j + n


def _children(buf: bytes, start: int, end: int):
    i = start
    while i < end:
        tag, s, e = _tlv(buf, i)
        yield tag, s, e
        i = e


def application_uri(der: bytes) -> str | None:
    """The first URI (tag [6]) of the certificate's SubjectAltName."""
    try:
        _, s, e = _tlv(der, 0)  # Certificate
        _, ts, te = next(_children(der, s, e))  # TBSCertificate
        for tag, cs, ce in _children(der, ts, te):
            if tag != 0xA3:  # [3] extensions
                continue
            _, xs, xe = _tlv(der, cs)
            for _, es, ee in _children(der, xs, xe):
                parts = list(_children(der, es, ee))
                if not parts or der[parts[0][1] : parts[0][2]] != _SAN_OID:
                    continue
                _, os_, oe = parts[-1]  # OCTET STRING with GeneralNames
                _, gs, ge = _tlv(der, os_)
                for gtag, vs, ve in _children(der, gs, ge):
                    if gtag == 0x86:
                        return der[vs:ve].decode("ascii", "replace")
        return None
    except (IndexError, StopIteration, ValueError):
        return None


def certificate_uri(path) -> str | None:
    try:
        return application_uri(read_der(path))
    except OSError:
        return None


def thumbprint(der: bytes) -> str:
    return hashlib.sha1(der).hexdigest().upper()


def files(location, suffixes) -> list[str]:
    p = Path(location)
    if p.is_file():
        return [str(p)]
    if not p.is_dir():
        return []
    return sorted(str(f) for f in p.iterdir() if f.is_file() and f.suffix.lower() in suffixes)


def pki_dir_lists(pki_dir) -> tuple[list[str], list[str], list[str]]:
    """(trusted certificates, issuer certificates, CRLs) of a PKI directory."""
    d = Path(pki_dir)
    trusted = files(d / "trusted" / "certs", CERT_SUFFIXES)
    issuers = files(d / "issuers" / "certs", CERT_SUFFIXES)
    crls = files(d / "trusted" / "crl", CRL_SUFFIXES) + files(d / "issuers" / "crl", CRL_SUFFIXES)
    return trusted, issuers, crls
