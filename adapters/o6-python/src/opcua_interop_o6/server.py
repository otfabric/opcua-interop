# SPDX-License-Identifier: AGPL-3.0-or-later
"""`server` subcommand: an o6 server (open62541 underneath) exposing a
fixture's address space (docs/CONTAINER_CONTRACT.md §10, §11, §15).

o6's Server runs open62541 on its own event-loop thread; this thread only
configures it, waits for SIGTERM / SIGINT and renews the LDS registration."""

from __future__ import annotations

import json
import os
import re
import signal
import threading
from pathlib import Path

import o6
from o6.ns import ns0

from . import fixture as fx
from . import pki
from .common import ADAPTER, Args, log

D = ns0.datatypes

# Flags of §11 that the adapter cannot provide: refused (exit 2), never ignored.
_REFUSED = {
    "--lds": "the adapter does not run o6 as a Local Discovery Server",
    "--lds-cleanup-timeout": "the adapter does not run o6 as a Local Discovery Server",
    "--mdns-name": "the adapter does not configure o6's mDNS announcement",
    "--mdns-capability": "the adapter does not configure o6's mDNS announcement",
    "--pubsub-config": "the adapter does not wire o6's PubSub (o6.pubsub) to --pubsub-config",
    "--https-port": "o6 has only the opc.tcp transport",
    "--wss-port": "o6 has only the opc.tcp transport",
    "--auditing": "the adapter does not turn on o6's auditing",
    "--no-certificate-chain": "unknown flag for o6-python",
}

# RSA policies of the fixture's securityProfiles that o6 can offer (o6.Server
# securityPolicies; each with a Sign and a SignAndEncrypt endpoint).
RSA_POLICIES = ("Basic128Rsa15", "Basic256", "Basic256Sha256", "Aes128_Sha256_RsaOaep", "Aes256_Sha256_RsaPss")

_CAMEL = re.compile(r"(?<!^)(?=[A-Z])")


def role_of(name: str):
    """A fixture role name ("SecurityAdmin") as o6's well-known role
    (o6.roles.security_admin), None for one o6 does not know."""
    return getattr(o6.roles, _CAMEL.sub("_", name).lower(), None)


class FixtureAccessControl(o6.AccessControl):
    """Anonymous, the fixture's username / password users and, with a server
    certificate, X.509 user tokens. open62541 verifies the token signature
    and the user certificate against the server's trust list (sessionPKI)
    before activateSession runs. Users get the well-known roles named in the
    fixture (§15); SecurityAdmin only on a SignAndEncrypt channel."""

    def __init__(self, users: list[dict], x509: bool):
        super().__init__(anonymous=True, username=bool(users))
        if x509:
            self.user_token_policies.append(
                D.UserTokenPolicy(policyId="certificate", tokenType=D.UserTokenType.CERTIFICATE)
            )
        self.users = {u.get("username"): u for u in users}

    def activateSession(self, endpoint, remoteCertificate, session, userIdentityToken):  # noqa: N802 (o6 hook name)
        tok = userIdentityToken
        if isinstance(tok, D.AnonymousIdentityToken):
            return None
        if isinstance(tok, D.UserNameIdentityToken):
            user = self.users.get(str(tok.userName))
            password = bytes(tok.password or b"")
            if user is None or password != str(user.get("password") or "").encode():
                raise o6.StatusCodeError(o6.StatusCode.BAD_USER_ACCESS_DENIED)
            roles = []
            for name in user.get("roles") or []:
                role = role_of(name)
                if role is None:
                    continue
                if role == o6.roles.security_admin and endpoint.securityMode != o6.SecurityMode.SIGN_AND_ENCRYPT:
                    continue
                if role not in roles:
                    roles.append(role)
            if o6.roles.authenticated_user not in roles:
                roles.append(o6.roles.authenticated_user)
            return o6.SessionActivation(context=str(tok.userName), roles=tuple(roles))
        if isinstance(tok, D.X509IdentityToken):
            return o6.SessionActivation(context="x509", roles=(o6.roles.authenticated_user,))
        raise o6.StatusCodeError(o6.StatusCode.BAD_IDENTITY_TOKEN_INVALID)


def _write_ready(path: str, fixture_id: str, endpoint: str) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps({"ready": True, "adapter": ADAPTER, "fixture": fixture_id, "endpoint": endpoint}) + "\n")
    os.replace(tmp, p)
    log(f"ready file written: {path}")


def _read(paths: list[str]) -> list[bytes]:
    """DER: open62541 keeps the trust list entries as it gets them and hands
    them out as they are, in the TrustList of push management (Part 12
    TrustListDataType: DER) among others."""
    return [pki.der_of(Path(p).read_bytes()) for p in paths]


def run(argv: list[str]) -> int:
    for a in argv:
        if a in _REFUSED:
            log(f"error: {a} is not supported: {_REFUSED[a]}")
            return 2
    args = Args(argv)
    if args.has("--ecc-dir"):
        log("warn: --ecc-dir ignored: the adapter configures no ECC security policies")

    fixture_path = args.get("--fixture") or os.environ.get("OPCUA_FIXTURE")
    if not fixture_path:
        log("error: missing --fixture")
        return 1
    ready_file = args.get("--ready-file") or os.environ.get("OPCUA_READY_FILE") or "/run/opcua-interop/ready"
    try:
        Path(ready_file).unlink(missing_ok=True)
    except OSError:
        pass
    try:
        fixture = fx.load(fixture_path)
    except Exception as e:  # noqa: BLE001
        log(f"error: fixture {fixture_path}: {e}")
        return 5

    bind_address = args.get("--bind-address", "0.0.0.0")
    bind_port = args.int("--bind-port", int(fixture.get("endpoint", {}).get("port", 4840)))
    adv_host = args.get("--advertised-host", "localhost")
    adv_port = args.int("--advertised-port", bind_port)
    path = args.get("--endpoint-path") or fixture.get("endpoint", {}).get("path") or ""
    advertised = f"opc.tcp://{adv_host}:{adv_port}{path}"
    pki_dir = args.get("--pki-dir", "/run/opcua-interop/pki")
    cert_file, key_file = args.get("--certificate"), args.get("--private-key")
    register_with = args.get("--register-with")
    register_interval = max(1000, args.int("--register-interval-ms", 30000))
    reverse = args.all("--reverse-connect")
    if args.has("--reverse-connect-interval-ms"):
        log("warn: --reverse-connect-interval-ms: o6 exposes no reconnect interval; open62541's default applies")

    meta = fixture.get("server", {})
    users = fixture.get("users", []) or []
    have_cert = bool(cert_file and key_file)
    app_uri = meta.get("applicationUri", "urn:otfabric:opcua-interop:server")
    kw: dict = {}
    if have_cert:
        try:
            kw["certificate"] = Path(cert_file).read_bytes()
            kw["privateKey"] = Path(key_file).read_bytes()
        except OSError as e:
            log(f"FATAL: cannot read the server certificate or key: {e}")
            return 6
        app_uri = pki.certificate_uri(cert_file) or app_uri
        trusted, issuers, crls = pki.pki_dir_lists(pki_dir)
        kw["trustList"] = _read(trusted)
        kw["issuerList"] = _read(issuers)
        kw["revocationList"] = _read(crls)
        policies = ["None"]
        for sp in fixture.get("securityProfiles", []) or []:
            p = sp.get("securityPolicy")
            if p in RSA_POLICIES and p not in policies:
                policies.append(p)
            elif p not in policies and p != "None":
                log(f"info: skipping security profile {p}/{sp.get('securityMode')}: not configured by the adapter")
        kw["securityPolicies"] = policies
        log(f"security policies {policies}; trust {len(trusted)} certificate(s), {len(issuers)} issuer(s), {len(crls)} CRL(s)")

    try:
        srv = o6.Server(
            port=bind_port,
            applicationUri=app_uri,
            applicationName=o6.LocalizedText(meta.get("applicationName", "opcua-interop o6-python server"), "en"),
            productUri=meta.get("productUri", "urn:otfabric:opcua-interop"),
            accessControl=FixtureAccessControl(users, x509=have_cert),
            allowNonePolicyPassword=True,
            **kw,
        )
    except (ValueError, TypeError, o6.StatusCodeError) as e:
        log(f"FATAL: cannot configure the o6 server: {e!r}")
        return 6
    # serverUrls are the listen sockets (an empty host: every interface); the
    # advertised URL goes first into the ApplicationDescription's
    # DiscoveryUrls, which open62541 keeps when it adds the URLs of its listen
    # sockets at startup (it cannot be changed once the server runs). FindServers
    # and GetEndpoints answer with the EndpointUrl of the request, as open62541
    # does; the LDS registration carries the advertised URL first.
    host = "" if bind_address in ("0.0.0.0", "") else bind_address
    srv.config.serverUrls = [f"opc.tcp://{host}:{bind_port}{path}"]
    desc = srv.config.applicationDescription
    desc.discoveryUrls = [advertised]
    srv.config.applicationDescription = desc
    srv.config.setHistoryDatabase()

    space = fx.AddressSpace(srv, fixture)
    try:
        space.build()
    except Exception as e:  # noqa: BLE001
        log(f"FATAL: {e}")
        return 5

    if have_cert:
        try:
            srv.enablePushManagement()
            log("push management (ServerConfiguration) enabled")
        except (NotImplementedError, o6.StatusCodeError) as e:
            log(f"warn: push management not available: {e!r}")

    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())

    try:
        srv.start()
    except Exception as e:  # noqa: BLE001
        log(f"FATAL: cannot start the server on {advertised}: {e!r}")
        return 6
    log(f"server started, advertised {advertised}")
    space.seed()
    space.start_behaviors()
    for url in reverse:
        try:
            srv.addReverseConnect(url)
            log(f"reverse connect to {url}")
        except Exception as e:  # noqa: BLE001
            log(f"FATAL: reverse connect to {url}: {e!r}")
            srv.stop()
            return 6
    try:
        _write_ready(ready_file, fixture.get("id", ""), advertised)
    except OSError as e:
        log(f"FATAL: cannot write ready file {ready_file}: {e}")
        srv.stop()
        return 6

    reg = {} if not have_cert else {"securityMode": 3, "securityPolicy": "Basic256Sha256"}
    while not stop.is_set():
        if register_with:
            try:
                srv.registerDiscovery(register_with, **reg)
                log(f"registration with {register_with} sent")
            except Exception as e:  # noqa: BLE001
                log(f"warn: registration with {register_with} failed: {e!r}")
            stop.wait(register_interval / 1000.0)
        else:
            stop.wait(3600)
    log("shutdown signal received")
    if register_with:
        try:
            srv.deregisterDiscovery(register_with, **reg)
            stop.clear()
            stop.wait(1.0)
            log(f"deregistration from {register_with} sent")
        except Exception as e:  # noqa: BLE001
            log(f"warn: deregistration from {register_with} failed: {e!r}")
    space.stop_behaviors()
    try:
        srv.stop()
    except Exception as e:  # noqa: BLE001
        log(f"warn: error during shutdown: {e!r}")
    try:
        Path(ready_file).unlink(missing_ok=True)
    except OSError:
        pass
    return 0
