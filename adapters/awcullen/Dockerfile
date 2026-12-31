# SPDX-License-Identifier: MIT
#
# opcua-interop-awcullen: awcullen/opcua behind the opcua-interop client command
# contract (docs/CONTAINER_CONTRACT.md). awcullen/opcua is an independent Go
# implementation of OPC UA (MIT), not a fork of another stack here.
#
# Build from the repository root:
#   docker build --file adapters/awcullen/Dockerfile --tag opcua-interop-awcullen .
#
# The pin is in adapters/awcullen/go.mod (github.com/awcullen/opcua vX.Y.Z); the
# build verifies that the module's origin commit is UPSTREAM_SHA. Bump the pin
# with the Upstream workflow (go get, go mod tidy, gen-tables.sh), not here.

ARG BASE_REGISTRY=docker.io/library
# golang:1.27.5-trixie and debian:bookworm-slim, multi-arch indexes
# (linux/amd64 and linux/arm64).
ARG GOLANG_DIGEST=sha256:9e90ede802d84ae4c908cea5ebd9751386bd5c925d94e51c45b38844341e4e50
ARG DEBIAN_DIGEST=sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c

FROM ${BASE_REGISTRY}/golang:1.27.5-trixie@${GOLANG_DIGEST} AS build

# The version of awcullen/opcua the module is pinned to, and its commit. Defaults
# match adapters/awcullen/go.mod; the build fails when they disagree.
ARG UPSTREAM_VERSION=v1.5.0
ARG UPSTREAM_SHA=e3c6e300c58bb8dd84d7fa7aff16237c65cb6b29
ARG GOPROXY=https://proxy.golang.org

ENV CGO_ENABLED=0 GOPROXY=${GOPROXY} GOSUMDB=sum.golang.org GOTOOLCHAIN=local
WORKDIR /src
COPY adapters/awcullen/go.mod adapters/awcullen/go.sum ./
COPY adapters/awcullen/*.go ./
COPY fixtures /fixtures

RUN set -eu; \
    echo "${UPSTREAM_SHA}" | grep -Eq '^[0-9a-f]{40}$' || { echo "UPSTREAM_SHA is required" >&2; exit 1; }; \
    pinned="$(go list -m -f '{{.Version}}' github.com/awcullen/opcua)"; \
    test "${pinned}" = "${UPSTREAM_VERSION}" || { echo "go.mod has awcullen/opcua ${pinned}, want ${UPSTREAM_VERSION}" >&2; exit 1; }; \
    go mod download && go mod verify; \
    origin="$(go mod download -json "github.com/awcullen/opcua@${UPSTREAM_VERSION}" \
        | sed -nE 's/^[[:space:]]*"Hash": "([0-9a-f]{40})".*/\1/p')"; \
    if [ -n "${origin}" ] && [ "${origin}" != "${UPSTREAM_SHA}" ]; then \
        echo "awcullen/opcua ${UPSTREAM_VERSION} is commit ${origin}, not ${UPSTREAM_SHA}" >&2; exit 1; \
    fi

# tables.go is generated (gen-tables.sh); check-gen in the test run guards it.
RUN set -eu; \
    test -z "$(gofmt -l .)"; \
    go vet ./...; \
    go test ./...; \
    go build -trimpath -ldflags "-s -w" -o /out/opcua-interop .; \
    mkdir -p /out/licenses/go; \
    cp "$(go env GOROOT)/LICENSE" /out/licenses/go/LICENSE; \
    go version -m /out/opcua-interop | awk '$1 == "dep" { print $2, $3 }' > /out/licenses/BUNDLED-MODULES.txt; \
    test -s /out/licenses/BUNDLED-MODULES.txt; \
    while read -r module modversion; do \
        dir="$(go list -m -f '{{.Dir}}' "${module}")"; \
        mkdir -p "/out/licenses/${module}"; \
        for file in "${dir}"/LICENSE* "${dir}"/LICENCE* "${dir}"/COPYING* "${dir}"/NOTICE*; do \
            if [ -f "${file}" ]; then cp "${file}" "/out/licenses/${module}/"; fi; \
        done; \
        test -n "$(ls "/out/licenses/${module}")" || { echo "no licence file in ${module} ${modversion}" >&2; exit 1; }; \
    done < /out/licenses/BUNDLED-MODULES.txt

FROM ${BASE_REGISTRY}/debian:bookworm-slim@${DEBIAN_DIGEST} AS runtime

ARG UPSTREAM_VERSION=v1.5.0

RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin interop \
    && mkdir -p /run/opcua-interop \
    && chown interop /run/opcua-interop

COPY --from=build /out/opcua-interop /usr/local/bin/opcua-interop
COPY --from=build /out/licenses /licenses
COPY LICENSE /licenses/opcua-interop/LICENSE
COPY --from=build /fixtures /fixtures

LABEL org.opencontainers.image.title="opcua-interop-awcullen" \
      org.opencontainers.image.description="awcullen/opcua (independent Go OPC UA stack) behind the opcua-interop client command contract, for interoperability testing." \
      org.opencontainers.image.source="https://github.com/otfabric/opcua-interop" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${UPSTREAM_VERSION}"

USER interop
EXPOSE 4840

HEALTHCHECK --interval=2s --timeout=2s --start-period=10s --retries=15 \
  CMD test -f /run/opcua-interop/ready

ENTRYPOINT ["/usr/local/bin/opcua-interop"]
