"""`server` subcommand: an asyncua (opcua-asyncio) server exposing a fixture's
address space (docs/CONTAINER_CONTRACT.md §10, §11)."""

from __future__ import annotations

import asyncio
import json
import os
import signal
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from asyncua import Client, Server, ua
from asyncua.crypto import security_policies, uacrypto
from asyncua.crypto.permission_rules import User, UserRole
from asyncua.server.reverse_connect import (
    ReverseConnectClientEntry,
    ReverseConnectConfig,
)

from . import fixture as fx
from . import pki
from .common import ADAPTER, ADAPTER_VERSION, Args, file_format, log, stack_version

# Flags of §11 that asyncua cannot provide: refused (exit 2), never ignored.
_REFUSED = {
    "--lds": "asyncua has no mDNS / FindServersOnNetwork (LDS-ME); see README",
    "--lds-cleanup-timeout": "asyncua has no Local Discovery Server mode; see README",
    "--mdns-name": "asyncua has no mDNS support",
    "--mdns-capability": "asyncua has no mDNS support",
    "--pubsub-config": "the adapter does not wire asyncua's experimental PubSub; see README",
}

_POLICY_TYPES = {
    ("Basic128Rsa15", "Sign"): ua.SecurityPolicyType.Basic128Rsa15_Sign,
    ("Basic128Rsa15", "SignAndEncrypt"): ua.SecurityPolicyType.Basic128Rsa15_SignAndEncrypt,
    ("Basic256", "Sign"): ua.SecurityPolicyType.Basic256_Sign,
    ("Basic256", "SignAndEncrypt"): ua.SecurityPolicyType.Basic256_SignAndEncrypt,
    ("Basic256Sha256", "Sign"): ua.SecurityPolicyType.Basic256Sha256_Sign,
    ("Basic256Sha256", "SignAndEncrypt"): ua.SecurityPolicyType.Basic256Sha256_SignAndEncrypt,
    ("Aes128_Sha256_RsaOaep", "Sign"): ua.SecurityPolicyType.Aes128Sha256RsaOaep_Sign,
    ("Aes128_Sha256_RsaOaep", "SignAndEncrypt"): ua.SecurityPolicyType.Aes128Sha256RsaOaep_SignAndEncrypt,
    ("Aes256_Sha256_RsaPss", "Sign"): ua.SecurityPolicyType.Aes256Sha256RsaPss_Sign,
    ("Aes256_Sha256_RsaPss", "SignAndEncrypt"): ua.SecurityPolicyType.Aes256Sha256RsaPss_SignAndEncrypt,
}


class FixtureUserManager:
    """Anonymous plus the fixture's username/password users. Every accepted
    identity gets asyncua's `User` role: Read/Write/Browse/Call/Subscribe…
    with AccessLevel enforced on Write. (asyncua's Admin role would bypass the
    AccessLevel checks and is the only role allowed to AddNodes/DeleteNodes.)"""

    def __init__(self, users: list[dict]):
        self.users = {u.get("username"): (u.get("password") or "") for u in users}

    def get_user(self, iserver, username=None, password=None, certificate=None):
        # `certificate` is the SecureChannel's client certificate (asyncua passes
        # it for every token type); X509 user tokens are not offered.
        if username is None:
            return User(role=UserRole.User)
        if username is not None and username in self.users and self.users[username] == (password or ""):
            return User(role=UserRole.User, name=username)
        return None


def reverse_connect_config(args: Args) -> ReverseConnectConfig | None:
    """--reverse-connect (repeatable) and --reverse-connect-interval-ms (§11):
    the server dials each opc.tcp:// URL and sends ReverseHello (Part 6 §7.1.3),
    again after every disconnect and, every interval, until the client is there.
    asyncua waits reject_timeout after a refused connection, 60 s by default; the
    interval is used for that too, since a refusal here means the client does not
    listen yet. None without --reverse-connect."""
    urls = args.all("--reverse-connect")
    if not urls:
        return None
    for url in urls:
        u = urlparse(url)
        if u.scheme != "opc.tcp" or not u.hostname:
            raise ValueError(f"--reverse-connect {url!r}: want opc.tcp://<client-host>:<port>")
    interval = args.int("--reverse-connect-interval-ms", 1000)
    if interval <= 0:
        raise ValueError(f"--reverse-connect-interval-ms {interval}: want a positive number")
    return ReverseConnectConfig(
        clients=[ReverseConnectClientEntry(endpoint_url=url) for url in urls],
        connect_interval=interval,
        reject_timeout=interval,
    )


def _write_ready(path: str, fixture_id: str, endpoint: str) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_name(p.name + ".tmp")
    tmp.write_text(json.dumps({"ready": True, "adapter": ADAPTER, "fixture": fixture_id, "endpoint": endpoint}) + "\n")
    os.replace(tmp, p)
    log(f"ready file written: {path}")


async def run(argv: list[str]) -> int:
    for a in argv:
        if a in _REFUSED:
            log(f"error: {a} is not supported: {_REFUSED[a]}")
            return 2
    args = Args(argv)
    if args.has("--ecc-dir"):
        log("warn: --ecc-dir ignored: asyncua has no ECC security policies")
    try:
        reverse = reverse_connect_config(args)
    except ValueError as e:
        log(f"error: {e}")
        return 2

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
    path = args.get("--endpoint-path") or fixture.get("endpoint", {}).get("path") or "/"
    advertised = f"opc.tcp://{adv_host}:{adv_port}{path}"
    pki_dir = args.get("--pki-dir", "/run/opcua-interop/pki")
    cert_file = args.get("--certificate")
    key_file = args.get("--private-key")
    register_with = args.get("--register-with")
    register_interval_ms = max(1000, args.int("--register-interval-ms", 30000))

    srv_meta = fixture.get("server", {})
    users = fixture.get("users", []) or []

    server = Server(user_manager=FixtureUserManager(users))
    server.name = srv_meta.get("applicationName", "opcua-interop asyncua server")
    server.product_uri = srv_meta.get("productUri", "urn:otfabric:opcua-interop")
    server.manufacturer_name = "OTFabric"
    await server.init()
    # Advertise exactly --advertised-host / --advertised-port (no per-client rewriting).
    server.set_match_discovery_endpoint_url(False)
    server.set_match_discovery_client_ip(False)
    server.set_endpoint(advertised)
    server.socket_address = (bind_address, bind_port)
    server.set_server_name(server.name)

    app_uri = srv_meta.get("applicationUri", "urn:otfabric:opcua-interop:server")
    have_cert = False
    if cert_file and key_file:
        try:
            await server.load_certificate(cert_file, format=file_format(cert_file))
            await server.load_private_key(key_file, format=file_format(key_file))
            app_uri = pki.application_uri(pki.load_certificate(cert_file)) or app_uri
            have_cert = True
            log(f"server certificate loaded from {cert_file}")
        except Exception as e:  # noqa: BLE001
            log(f"FATAL: cannot load server certificate or key: {e}")
            return 6
    await server.set_application_uri(app_uri)
    await server.set_build_info(
        server.product_uri, "OTFabric", "opcua-interop-asyncua", ADAPTER_VERSION, stack_version(), datetime.now(timezone.utc)
    )

    policies = [ua.SecurityPolicyType.NoSecurity]
    if have_cert:
        for sp in fixture.get("securityProfiles", []) or []:
            key = (sp.get("securityPolicy"), sp.get("securityMode"))
            if key == ("None", "None"):
                continue
            pt = _POLICY_TYPES.get(key)
            if pt is None:
                log(f"info: skipping security profile {key[0]}/{key[1]}: not implemented by asyncua")
                continue
            if pt not in policies:
                policies.append(pt)
                log(f"registered secure endpoint: policy={key[0]} mode={key[1]}")
        server.set_certificate_validator(await pki.server_validator(pki_dir))
    server.set_security_policy(policies)

    tokens = [ua.AnonymousIdentityToken]
    if users:
        tokens.append(ua.UserNameIdentityToken)
    server.set_identity_tokens(tokens)

    history = fx.History(server)
    server.iserver.history_manager.set_storage(history)

    space = fx.AddressSpaceBuilder(server, fixture, history)
    await space.build()

    # The ReverseHello names the advertised endpoint and the ApplicationUri.
    server.reverse_connect = reverse
    await server.start()
    log(f"server started on {bind_address}:{bind_port}, advertised {advertised}")
    if reverse is not None:
        log(f"reverse connect to {', '.join(c.endpoint_url for c in reverse.clients)} every {reverse.connect_interval} ms")
    await space.start_behaviors()

    try:
        _write_ready(ready_file, fixture.get("id", ""), advertised)
    except OSError as e:
        log(f"FATAL: cannot write ready file {ready_file}: {e}")
        await server.stop()
        return 6

    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)

    reg_task = None
    if register_with:
        reg_sec = None
        if have_cert:
            reg_sec = {
                "uri": app_uri,
                "cert": cert_file,
                "key": key_file,
                "validator": await pki.client_validator([str(Path(pki_dir) / "trusted" / "certs")]),
            }
        reg_task = asyncio.create_task(_register_loop(server, register_with, register_interval_ms, reg_sec))

    await stop.wait()
    log("shutdown signal received")
    if reg_task:
        reg_task.cancel()
        try:
            await asyncio.wait_for(_register_once(server, register_with, reg_sec, online=False), 3)
            log(f"unregistered from {register_with}")
        except Exception as e:  # noqa: BLE001
            log(f"warn: unregistration from {register_with} failed: {e}")
    await space.stop_behaviors()
    try:
        await asyncio.wait_for(server.stop(), 5)
    except Exception as e:  # noqa: BLE001
        log(f"warn: error during shutdown: {e}")
    try:
        Path(ready_file).unlink(missing_ok=True)
    except OSError:
        pass
    return 0


async def _register_once(server: Server, url: str, sec: dict | None, online: bool = True) -> None:
    """One RegisterServer of the server (asyncua's Client.register_server /
    unregister_server) on a channel without a session: Basic256Sha256 /
    SignAndEncrypt with the server certificate when the server has one (sec),
    None / None otherwise. Server.register_to_discovery always uses None, which
    an LDS that authenticates registrations refuses."""
    c = Client(url)
    c.name = c.description = "opcua-interop asyncua server registration"
    if sec:
        c.application_uri = sec["uri"]
        await c.set_security(
            security_policies.SecurityPolicyBasic256Sha256,
            uacrypto.CertProperties(sec["cert"], extension=file_format(sec["cert"])),
            uacrypto.CertProperties(sec["key"], extension=file_format(sec["key"])),
            mode=ua.MessageSecurityMode.SignAndEncrypt,
        )
        c.certificate_validator = sec["validator"]
    await c.connect_sessionless()
    try:
        if online:
            await c.register_server(server)
        else:
            await c.unregister_server(server)
    finally:
        await c.disconnect_sessionless()


async def _register_loop(server: Server, url: str, interval_ms: int, sec: dict | None) -> None:
    """--register-with: RegisterServer with IsOnline=true, repeated every interval."""
    while True:
        try:
            await asyncio.wait_for(_register_once(server, url, sec), 5)
            log(f"registered with {url} via RegisterServer")
        except Exception as e:  # noqa: BLE001
            log(f"warn: registration with {url} failed: {e!r}")
        await asyncio.sleep(interval_ms / 1000.0)
