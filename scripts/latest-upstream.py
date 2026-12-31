#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Compares the upstream pin of one adapter with the latest upstream release.

    scripts/latest-upstream.py <adapter>

Prints key=value lines (the format of $GITHUB_OUTPUT):

    pin=<pinned release of the adapter's stack>
    latest=<latest stable upstream release>
    latest_sha=<empty: every stack is pinned by release>
    update=yes|no
    source=<where the latest release was looked up>

Pin locations and lookups:

    open62541    adapters/open62541/Dockerfile ARG OPEN62541_COMMIT   latest GitHub release
    milo         adapters/milo/pom.xml <milo.version>                 latest GitHub release
    async-opcua  adapters/async-opcua/Cargo.toml (=X.Y.Z)             crates.io max_stable_version
    dotnet       adapters/dotnet/Dockerfile ARG OPCUA_VERSION         newest stable NuGet release of Opc.Ua.Server
    dotnet-gds   adapters/dotnet-gds/Dockerfile ARG OPCUA_VERSION     newest stable NuGet release with both
                                                             Gds.Server and Gds.Client
    node-opcua   adapters/node-opcua/package.json (exact)             npm dist-tag latest
    asyncua      adapters/asyncua/requirements.in (asyncua==X.Y.Z)    PyPI (latest non-pre-release)
    o6-python    adapters/o6-python/Dockerfile ARG O6_VERSION         highest vX.Y.Z tag of the AGPL source
                                                             (o6-automation/o6-python-agpl publishes
                                                             tags, no GitHub releases), never PyPI
                                                             (the commercial build)
    awcullen     adapters/awcullen/go.mod (awcullen/opcua)            module proxy @latest (proxy.golang.org)

Nothing is modified. GITHUB_TOKEN, when set, authenticates the GitHub API calls.
"""

import json
import os
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
AGENT = "opcua-interop latest-upstream (https://github.com/otfabric/opcua-interop)"


def fetch(url, headers=None):
    request = urllib.request.Request(url, headers={"User-Agent": AGENT, "Accept": "application/json, */*",
                                                   **(headers or {})})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.loads(response.read().decode())


def github_headers():
    headers = {"Accept": "application/vnd.github+json"}
    if os.environ.get("GITHUB_TOKEN"):
        headers["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    return headers


def github_latest(repository):
    """tag_name of the latest GitHub release (never a draft or pre-release)."""
    return fetch(f"https://api.github.com/repos/{repository}/releases/latest", github_headers())["tag_name"]


STABLE_TAG = re.compile(r"v?(\d+)\.(\d+)\.(\d+)")


def newest_tag(tags):
    """(version, commit) of the highest stable vX.Y.Z tag in tags, a list of GitHub tag
    objects; pre-releases and other names are ignored."""
    stable = [(tuple(int(x) for x in m.groups()), t) for t in tags
              if (m := STABLE_TAG.fullmatch(t["name"]))]
    if not stable:
        raise SystemExit("no stable vX.Y.Z tag found")
    version, tag = max(stable, key=lambda vt: vt[0])
    return ".".join(map(str, version)), tag["commit"]["sha"]


def github_tags(repository):
    """Every tag of repository, following the pages of the GitHub API."""
    tags, page = [], 1
    while True:
        batch = fetch(f"https://api.github.com/repos/{repository}/tags?per_page=100&page={page}", github_headers())
        tags += batch
        if len(batch) < 100:
            return tags
        page += 1


def pinned(path, pattern):
    match = re.search(pattern, (ROOT / path).read_text(), re.M)
    if not match:
        raise SystemExit(f"could not read the pin from {path}")
    return match.group(1).strip()


def nuget_stable(package):
    versions = fetch(f"https://api.nuget.org/v3-flatcontainer/{package}/index.json")["versions"]
    return {v for v in versions if re.fullmatch(r"\d+\.\d+\.\d+(\.\d+)?", v)}


def newest(versions, what):
    if not versions:
        raise SystemExit(f"no stable {what} release found")
    return max(versions, key=lambda v: tuple(int(x) for x in v.split(".")))


def open62541():
    pin = pinned("adapters/open62541/Dockerfile", r"^ARG OPEN62541_COMMIT=(.+)$")
    return pin, github_latest("open62541/open62541"), "GitHub release of open62541/open62541"


def milo():
    pin = pinned("adapters/milo/pom.xml", r"<milo\.version>([^<]+)</milo\.version>")
    return pin, github_latest("eclipse/milo").removeprefix("v"), "GitHub release of eclipse/milo"


def async_opcua():
    pin = pinned("adapters/async-opcua/Cargo.toml", r'^async-opcua = \{ version = "=([0-9.]+)"')
    latest = fetch("https://crates.io/api/v1/crates/async-opcua")["crate"]["max_stable_version"]
    return pin, latest, "crates.io"


def dotnet():
    pin = pinned("adapters/dotnet/Dockerfile", r"^ARG OPCUA_VERSION=(.+)$")
    latest = newest(nuget_stable("opcfoundation.netstandard.opc.ua.server"), "OPCFoundation.NetStandard.Opc.Ua.Server")
    return pin, latest, "nuget.org (Opc.Ua.Server)"


def dotnet_gds():
    # The GDS adapter follows the newest UA-.NETStandard release that has both GDS
    # packages (Gds.Server and Gds.Client; 1.5.x named them Gds.*.Common).
    pin = pinned("adapters/dotnet-gds/Dockerfile", r"^ARG OPCUA_VERSION=(.+)$")
    both = nuget_stable("opcfoundation.netstandard.opc.ua.gds.server") & \
        nuget_stable("opcfoundation.netstandard.opc.ua.gds.client")
    return pin, newest(both, "UA-.NETStandard GDS"), "nuget.org (Gds.Server + Gds.Client)"


def node_opcua():
    pin = json.loads((ROOT / "adapters/node-opcua/package.json").read_text())["dependencies"]["node-opcua"]
    return pin, fetch("https://registry.npmjs.org/node-opcua/latest")["version"], "npm"


def asyncua():
    pin = pinned("adapters/asyncua/requirements.in", r"^asyncua==([0-9.]+)$")
    # info.version is the latest release that is not a pre-release.
    return pin, fetch("https://pypi.org/pypi/asyncua/json")["info"]["version"], "PyPI"


def awcullen():
    # A Go module: the pin is in adapters/awcullen/go.mod; the latest version is
    # what the module proxy serves as @latest (GOPROXY default proxy.golang.org).
    pin = pinned("adapters/awcullen/go.mod", r"^\tgithub.com/awcullen/opcua v([0-9.]+)$")
    info = fetch("https://proxy.golang.org/github.com/awcullen/opcua/@latest")
    return pin, info["Version"].removeprefix("v"), "proxy.golang.org (awcullen/opcua @latest)"


def o6_python():
    pin = pinned("adapters/o6-python/Dockerfile", r"^ARG O6_VERSION=(.+)$")
    latest, sha = newest_tag(github_tags("o6-automation/o6-python-agpl"))
    return pin, latest, "highest tag of o6-automation/o6-python-agpl", sha


RESOLVERS = {
    "open62541": open62541,
    "milo": milo,
    "async-opcua": async_opcua,
    "dotnet": dotnet,
    "dotnet-gds": dotnet_gds,
    "node-opcua": node_opcua,
    "asyncua": asyncua,
    "o6-python": o6_python,
    "awcullen": awcullen,
}


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in RESOLVERS:
        raise SystemExit(f"usage: latest-upstream.py {'|'.join(RESOLVERS)}")
    pin, latest, source, *sha = RESOLVERS[sys.argv[1]]()
    print(f"pin={pin}")
    print(f"latest={latest}")
    print(f"latest_sha={sha[0] if sha else ''}")
    print(f"update={'yes' if latest != pin else 'no'}")
    print(f"source={source}")


if __name__ == "__main__":
    main()
