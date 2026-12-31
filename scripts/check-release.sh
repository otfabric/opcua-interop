#!/usr/bin/env bash
# Checks that a release tag is consistent with the repository before anything
# is built: the tag is vMAJOR.MINOR.PATCH, every adapter reports that version
# (print-capabilities adapter.version, Milo BuildInfo; the dotnet and dotnet-gds
# BuildInfo is their adapter.version), and RELEASE.md has a
# non-empty section for it that ends with a "---" line.
#
#   scripts/check-release.sh v0.8.0
set -euo pipefail

TAG="${1:?usage: $0 vX.Y.Z}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${ROOT}"

fail() { echo "error: $*" >&2; exit 1; }

[[ "${TAG}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "tag ${TAG} is not of the form vMAJOR.MINOR.PATCH"
VERSION="${TAG#v}"

# The version string each file reports, extracted by a sed expression.
reported() { sed -nE "$2" "$1" | head -1; }
check() { # file, sed expression printing the version, what
    local got
    got="$(reported "$1" "$2")"
    [[ "${got}" == "${VERSION}" ]] || fail "$1: $3 is '${got:-missing}', not ${VERSION}"
}
check adapters/open62541/src/main.c 's/.*"adapter\\": \{\\"name\\": \\"open62541\\", \\"version\\": \\"([0-9.]+)\\".*/\1/p' "open62541 adapter.version"
check adapters/milo/src/main/java/io/otfabric/opcuainterop/CapabilitiesCommand.java 's/.*adapter\.put\("version", "([0-9.]+)"\).*/\1/p' "Milo adapter.version"
check adapters/milo/src/main/java/io/otfabric/opcuainterop/ServerCommand.java 's/^ +"([0-9]+\.[0-9]+\.[0-9]+)",$/\1/p' "Milo server BuildInfo version"
check adapters/async-opcua/src/common.rs 's/^pub const ADAPTER_VERSION: &str = "([0-9.]+)";$/\1/p' "async-opcua adapter.version"
check adapters/async-opcua/Cargo.toml 's/^version = "([0-9.]+)"$/\1/p' "async-opcua crate version"
check adapters/dotnet/src/Capabilities.cs 's/.*const string AdapterVersion = "([0-9.]+)";.*/\1/p' "dotnet adapter.version (also its BuildInfo version)"
check adapters/dotnet-gds/src/Capabilities.cs 's/.*const string AdapterVersion = "([0-9.]+)";.*/\1/p' "dotnet-gds adapter.version (also its BuildInfo version)"
check adapters/node-opcua/src/util.ts 's/^export const ADAPTER_VERSION = "([0-9.]+)";$/\1/p' "node-opcua adapter.version"
check adapters/node-opcua/package.json 's/^  "version": "([0-9.]+)",$/\1/p' "node-opcua package version"
check adapters/asyncua/src/opcua_interop_asyncua/common.py 's/^ADAPTER_VERSION = "([0-9.]+)"$/\1/p' "asyncua adapter.version (also its BuildInfo version)"
check adapters/o6-python/src/opcua_interop_o6/common.py 's/^ADAPTER_VERSION = "([0-9.]+)"$/\1/p' "o6-python adapter.version"
check adapters/awcullen/main.go 's/.*adapterVersion[[:space:]]*=[[:space:]]*"([0-9.]+)".*/\1/p' "awcullen adapter.version"

# release-notes.sh fails when the section is missing, empty or not closed by "---".
notes="$("${ROOT}/scripts/release-notes.sh" "${TAG}")" || fail "RELEASE.md has no closed, non-empty section \"## ${TAG}\""
if grep -qiE '^\*\*Date:\*\* *(unreleased|tbd)' <<<"${notes}"; then
    fail "RELEASE.md section \"## ${TAG}\" has no release date"
fi

echo "release ${TAG}: versions and RELEASE.md are consistent"
