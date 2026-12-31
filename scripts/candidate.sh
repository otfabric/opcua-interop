#!/usr/bin/env bash
# Builds one adapter at a candidate upstream release and tests it like a
# release: the smoke test (with its `test` command; open62541 also the PubSub
# self-test), then the cross-stack self-test against the pinned open62541 and
# Milo. The Upstream workflow (.github/workflows/upstream.yml) runs it, through
# make candidate-<adapter>, for every stack whose pin is behind the latest
# release (scripts/latest-upstream.py).
#
# Usage:
#   candidate.sh <open62541|milo|async-opcua|dotnet|dotnet-gds|node-opcua|asyncua|o6-python|awcullen> <version>
#
# The image is tagged ghcr.io/otfabric/opcua-interop-<adapter>:candidate. Pins are not changed:
# async-opcua, node-opcua and asyncua pin exactly and build from a lock file,
# so their manifest and lock file (async-opcua: also STACK_VERSION in
# src/common.rs) are pointed at the candidate for the build and restored on
# exit. o6-python builds from the commit of the candidate tag with the
# submodule commits that commit records, resolved here with git (nothing of
# it is executed).
#
# Exit codes:
#   0  — built and every test passed
#   1  — build or a test failed

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

ADAPTER="${1:?Usage: candidate.sh <adapter> <version>}"
UPSTREAM="${2:?Usage: candidate.sh <adapter> <version>}"
REGISTRY="${REGISTRY:-ghcr.io/otfabric}"
BASE_REGISTRY="${BASE_REGISTRY:-docker.io/library}"
IMAGE="${REGISTRY}/opcua-interop-${ADAPTER}:candidate"

log() { echo "[candidate] $*" >&2; }

# Files edited for the build; their originals are put back on exit.
BACKUP="$(mktemp -d)"
EDITED=()
restore() {
    local f
    for f in "${EDITED[@]+"${EDITED[@]}"}"; do
        cp "${BACKUP}/$(echo "${f}" | tr / _)" "${f}"
    done
    rm -rf "${BACKUP}"
}
trap restore EXIT
edit() {
    local f
    for f in "$@"; do
        cp "${f}" "${BACKUP}/$(echo "${f}" | tr / _)"
        EDITED+=("${f}")
    done
}

build() {
    log "Building ${IMAGE}..."
    scripts/retry.sh docker build --build-arg "BASE_REGISTRY=${BASE_REGISTRY}" --tag "${IMAGE}" --file "adapters/${ADAPTER}/Dockerfile" "$@" .
}

# The pinned stacks it is tested against, tagged like the candidate.
peers() {
    local peer
    for peer in open62541 milo; do
        [[ "${peer}" != "${ADAPTER}" ]] || continue
        make --no-print-directory "image-${peer}" VERSION=dev
        docker tag "${REGISTRY}/opcua-interop-${peer}:dev" "${REGISTRY}/opcua-interop-${peer}:candidate"
    done
}

self_test() {
    VERSION=candidate scripts/smoke.sh "${ADAPTER}"
    if [[ "${ADAPTER}" == dotnet-gds ]]; then return; fi
    peers
    local others=(open62541 milo) list=("${ADAPTER}") peer
    for peer in "${others[@]}"; do
        [[ "${peer}" == "${ADAPTER}" ]] || list+=("${peer}")
    done
    VERSION=candidate scripts/interop.sh "${list[@]}"
}

case "${ADAPTER}" in
    open62541)
        # A candidate tag has no recorded commit: OPEN62541_SHA is empty.
        build --build-arg "OPEN62541_COMMIT=${UPSTREAM}" --build-arg "OPEN62541_SHA="
        self_test
        VERSION=candidate scripts/pubsub-smoke.sh open62541
        ;;
    milo)
        build --build-arg "MILO_VERSION=${UPSTREAM}"
        self_test
        ;;
    async-opcua)
        # The pin is exact (=X.Y.Z) and the build is --locked.
        edit adapters/async-opcua/Cargo.toml adapters/async-opcua/Cargo.lock adapters/async-opcua/src/common.rs
        sed -i.orig -E "s/^async-opcua = \{ version = \"=[0-9.]+\"/async-opcua = { version = \"=${UPSTREAM}\"/" adapters/async-opcua/Cargo.toml
        sed -i.orig -E "s/^pub const STACK_VERSION: &str = \"[0-9.]+\";/pub const STACK_VERSION: \&str = \"${UPSTREAM}\";/" adapters/async-opcua/src/common.rs
        rm -f adapters/async-opcua/Cargo.toml.orig adapters/async-opcua/src/common.rs.orig
        cargo update --manifest-path adapters/async-opcua/Cargo.toml -p async-opcua
        git diff --stat -- adapters/async-opcua
        build
        self_test
        ;;
    dotnet | dotnet-gds)
        build --build-arg "OPCUA_VERSION=${UPSTREAM}"
        self_test
        ;;
    node-opcua)
        # The pin is exact and the build is `npm ci`: every node-opcua-* package
        # moves with node-opcua, to the version node-opcua depends on
        # (node-opcua-types) or else to its newest release up to node-opcua's
        # (node-opcua-server-configuration, node-opcua-extension-object). A
        # package is only published again when it changed, so it can stay
        # behind node-opcua's version (2.191.0 has no node-opcua-extension-object
        # 2.191.0), and then that is the one its dependents require. A package
        # left behind puts a second node-opcua-server in the tree and the build
        # fails.
        edit adapters/node-opcua/package.json adapters/node-opcua/package-lock.json
        packages=("node-opcua@${UPSTREAM}")
        for pkg in $(jq -r '.dependencies | keys[] | select(startswith("node-opcua-"))' adapters/node-opcua/package.json); do
            version=$(npm view "node-opcua@${UPSTREAM}" "dependencies.${pkg}")
            if [ -z "${version}" ]; then
                version=$(npm view "${pkg}@<=${UPSTREAM}" version --json | jq -r 'if type == "array" then .[] else . end' | sort -V | tail -1)
            fi
            [ -n "${version}" ] || { log "no release of ${pkg} up to ${UPSTREAM}"; exit 1; }
            packages+=("${pkg}@${version}")
        done
        log "Pointing adapters/node-opcua/package.json at: ${packages[*]}"
        (cd adapters/node-opcua && npm install --package-lock-only --save-exact --no-audit --no-fund "${packages[@]}")
        git diff --stat -- adapters/node-opcua
        build
        self_test
        ;;
    asyncua)
        # The pin is exact (asyncua==X.Y.Z) and the lock carries hashes. The
        # image build runs the unit tests.
        edit adapters/asyncua/requirements.in adapters/asyncua/requirements.txt
        sed -i.orig -E "s/^asyncua==[0-9.]+$/asyncua==${UPSTREAM}/" adapters/asyncua/requirements.in
        rm -f adapters/asyncua/requirements.in.orig
        command -v uv >/dev/null 2>&1 || pip install --quiet uv
        (cd adapters/asyncua && uv pip compile requirements.in --universal --python-version 3.14 --generate-hashes -o requirements.txt)
        git diff --stat -- adapters/asyncua
        build
        self_test
        ;;
    o6-python)
        # The Dockerfile checks every submodule commit against its pin, so the
        # candidate passes the ones the tag records (deps/open62541 and
        # deps/UA-Nodeset of o6, deps/mdnsd and deps/mqtt-c of that open62541).
        o6_repo=https://github.com/o6-automation/o6-python-agpl
        src="${BACKUP}/o6-src"
        git init -q "${src}/o6" && git init -q "${src}/open62541"
        git -C "${src}/o6" fetch -q --depth 1 "${o6_repo}" "refs/tags/v${UPSTREAM}"
        o6_commit=$(git -C "${src}/o6" rev-parse 'FETCH_HEAD^{commit}')
        gitlink() { git -C "$1" ls-tree "$2" "$3" | awk '$2 == "commit" { print $3 }'; }
        open62541_commit=$(gitlink "${src}/o6" "${o6_commit}" deps/open62541)
        nodeset_commit=$(gitlink "${src}/o6" "${o6_commit}" deps/UA-Nodeset)
        git -C "${src}/o6" show "${o6_commit}:.gitmodules" > "${src}/gitmodules"
        open62541_url=$(git config -f "${src}/gitmodules" --get submodule.deps/open62541.url)
        git -C "${src}/open62541" fetch -q --depth 1 "${open62541_url}" "${open62541_commit}"
        mdnsd_commit=$(gitlink "${src}/open62541" FETCH_HEAD deps/mdnsd)
        mqttc_commit=$(gitlink "${src}/open62541" FETCH_HEAD deps/mqtt-c)
        log "o6 v${UPSTREAM}: ${o6_commit}; open62541 ${open62541_commit}, UA-Nodeset ${nodeset_commit}, mdnsd ${mdnsd_commit}, MQTT-C ${mqttc_commit}"
        build --build-arg "O6_VERSION=${UPSTREAM}" --build-arg "O6_COMMIT=${o6_commit}" \
            --build-arg "OPEN62541_COMMIT=${open62541_commit}" --build-arg "UA_NODESET_COMMIT=${nodeset_commit}" \
            --build-arg "MDNSD_COMMIT=${mdnsd_commit}" --build-arg "MQTTC_COMMIT=${mqttc_commit}"
        self_test
        ;;
    awcullen)
        # A Go module pinned by version in adapters/awcullen/go.mod. The candidate
        # points it at the new release; the Dockerfile verifies the module's
        # origin commit is UPSTREAM_SHA, so a candidate tag passes the commit the
        # proxy records for it. gen-tables.sh is re-run for the new StatusCode set.
        edit adapters/awcullen/go.mod adapters/awcullen/go.sum adapters/awcullen/tables.go
        (cd adapters/awcullen && GOFLAGS=-mod=mod go get "github.com/awcullen/opcua@v${UPSTREAM}" && go mod tidy && ./gen-tables.sh)
        sha=$(cd adapters/awcullen && go mod download -json "github.com/awcullen/opcua@v${UPSTREAM}" \
            | sed -nE 's/^[[:space:]]*"Hash": "([0-9a-f]{40})".*/\1/p')
        log "awcullen v${UPSTREAM}: ${sha}"
        git diff --stat -- adapters/awcullen
        build --build-arg "UPSTREAM_VERSION=v${UPSTREAM}" --build-arg "UPSTREAM_SHA=${sha}"
        self_test
        ;;
    *)
        echo "Unknown adapter: ${ADAPTER}. Use open62541, milo, async-opcua, dotnet, dotnet-gds, node-opcua, asyncua, o6-python or awcullen." >&2
        exit 1
        ;;
esac
