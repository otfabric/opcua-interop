# SPDX-License-Identifier: AGPL-3.0-or-later
"""`print-capabilities` (docs/CAPABILITIES.md). Lists only what the adapter
can do on top of o6; see README.md for everything left out and why."""

from __future__ import annotations

import json

from .client import OPERATIONS
from .common import ADAPTER, ADAPTER_VERSION, SCHEMA_VERSION, stack_version

# The profiles of the baseline fixture the server offers (with --certificate)
# and the client uses. o6 also offers the deprecated Basic128Rsa15 / Basic256
# and the Aes policies in Sign mode, and has ECC policies the adapter does not
# configure; nothing exercises them, so they are not declared.
SECURITY_PROFILES = [
    ("None", "None"),
    ("Basic256Sha256", "Sign"),
    ("Basic256Sha256", "SignAndEncrypt"),
    ("Aes128_Sha256_RsaOaep", "SignAndEncrypt"),
    ("Aes256_Sha256_RsaPss", "SignAndEncrypt"),
]


def capabilities() -> dict:
    return {
        "schemaVersion": SCHEMA_VERSION,
        "adapter": {"name": ADAPTER, "version": ADAPTER_VERSION},
        "stack": {"name": "o6-python", "version": stack_version()},
        "fixtureSchemaVersions": ["1.0"],
        "roles": ["client", "server"],
        "transports": ["opc.tcp"],
        "encodings": ["binary"],
        "clientOperations": list(OPERATIONS),
        # channel-lifetime: ClientConfig.secureChannelLifeTime (open62541 renews at 75 %).
        # deadband: the client sends DataChangeFilters (absolute / percent / trigger).
        # reverse-listen: Client.startReverseConnect.
        # application-uri: --application-uri, else the URI SAN of --certificate.
        # register-server2: `register-server` calls RegisterServer2 (fallback RegisterServer).
        # x509-user-token: ClientConfig.setAuthenticationCert.
        # Not listed: ECC (not configured), codec-* (not wired), structured-values,
        # push-* / gds-pull (no client for them in o6).
        "clientFeatures": [
            "channel-lifetime",
            "deadband",
            "reverse-listen",
            "application-uri",
            "register-server2",
            "x509-user-token",
        ],
        # deadband, percent-deadband: open62541's DataChangeFilter. The bundled core takes
        # the band from the EURange Property (src/server/ua_services_monitoreditem.c).
        # reverse-connect: Server.addReverseConnect. register-with: Server.registerDiscovery.
        # node-management: AddNodes / DeleteNodes of open62541 (permitted to every session).
        # push-management: Server.enablePushManagement (with --certificate).
        # x509-user-token: a CERTIFICATE UserTokenPolicy, checked against the trust list.
        # Not listed: lds / mdns, pubsub, alarms, history-events (o6 has no event
        # history), ECC, transports other than opc.tcp.
        "serverFeatures": [
            "deadband",
            "percent-deadband",
            "reverse-connect",
            "register-with",
            "node-management",
            "push-management",
            "x509-user-token",
        ],
        "pubsub": {
            "supported": False,
            "reason": "o6's PubSub (o6.pubsub) is not wired to the adapter: no --pubsub-config / codec pubsub-* "
            "implementation (see README)",
            "transports": [],
            "encodings": [],
            "roles": [],
            "securityPolicies": [],
            "sks": {"server": False, "pull": False, "push": False},
            "informationModel": False,
            "codecOps": [],
        },
        "serverServices": [
            "GetEndpoints",
            "FindServers",
            "Browse",
            "BrowseNext",
            "TranslateBrowsePathsToNodeIds",
            "RegisterNodes",
            "UnregisterNodes",
            "Read",
            "Write",
            "HistoryRead",
            "Call",
            "AddNodes",
            "DeleteNodes",
            "CreateSubscription",
            "ModifySubscription",
            "SetPublishingMode",
            "DeleteSubscriptions",
            "TransferSubscriptions",
            "Publish",
            "Republish",
            "CreateMonitoredItems",
            "ModifyMonitoredItems",
            "SetMonitoringMode",
            "SetTriggering",
            "DeleteMonitoredItems",
        ],
        "securityProfiles": [{"policy": p, "mode": m} for p, m in SECURITY_PROFILES],
        "userTokenTypes": ["Anonymous", "UserName", "X509"],
    }


def run() -> int:
    print(json.dumps(capabilities()))
    return 0
