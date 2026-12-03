# SPDX-License-Identifier: AGPL-3.0-or-later
#
# opcua-interop adapter for o6-python (o6 Automation GmbH), see README.md.
# Build from the repository root:
#   docker build -f adapters/o6-python/Dockerfile -t opcua-interop-o6-python:local .
#
# o6 is built here from its AGPL-3.0-or-later source, never taken from PyPI:
# the PyPI wheel "o6" is the commercial build. The source is the repository
# o6-automation/o6-python-agpl at the commit of tag v3.1.1, with the submodules
# the build uses (open62541 and its mdnsd / MQTT-C, UA-Nodeset), each pinned by
# commit and checked. The image carries that source as one archive
# (/usr/src/o6-python, the Corresponding Source of AGPL-3.0 §6), the adapter
# source and this Dockerfile, and the licence texts under /licenses.
#
# The base image is pinned by its multi-arch index digest
# (python:3.15.0-slim-trixie); the same Dockerfile builds natively on
# linux/amd64 and linux/arm64. Python packages come from the hashed locks
# requirements.txt (runtime: numpy) and requirements-build.txt (o6's build
# requirements), as binary wheels.

ARG BASE_REGISTRY=docker.io/library

# ---------------------------------------------------------------------------
# Stage 1: the source, fetched by commit, and its archive.
# ---------------------------------------------------------------------------
FROM ${BASE_REGISTRY}/python:3.15.0-slim-trixie@sha256:f5b92f2a669a4c347044f29367f31983280b648250ca94dea66f98c53bc87e58 AS source

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git xz-utils \
 && rm -rf /var/lib/apt/lists/*

# Pins (versions.yaml: implementations.o6-python); scripts/check-versions.sh
# compares them.
ARG O6_REPO=https://github.com/o6-automation/o6-python-agpl
ARG O6_VERSION=3.1.1
ARG O6_COMMIT=4d34812d5a3fd020a146d3bda60fa6e03a26d311
ARG OPEN62541_COMMIT=c100bd57e35fb262d0cdbc661bf9a40cb2606c9b
ARG UA_NODESET_COMMIT=6338cced8e6cc2fa2c3816bc6b3bad5daee3f101
ARG MDNSD_COMMIT=3b1ac21b9b3a9f672793fc34f6c292d528df8ff7
ARG MQTTC_COMMIT=102e59c14dd0e01770b357a462bd462c83de62e2

WORKDIR /src
# The submodule commits are the ones the o6 commit records; each is checked
# against its pin, so a moved pin fails the build instead of building other code.
RUN set -eu \
 && git init -q o6-python && cd o6-python \
 && git remote add origin "${O6_REPO}" \
 && git fetch -q --depth 1 origin "${O6_COMMIT}" && git checkout -q FETCH_HEAD \
 && test "$(git rev-parse HEAD)" = "${O6_COMMIT}" \
 && git submodule update --init --depth 1 deps/open62541 deps/UA-Nodeset \
 && git -C deps/open62541 submodule update --init --depth 1 deps/mdnsd deps/mqtt-c \
 && test "$(git -C deps/open62541 rev-parse HEAD)" = "${OPEN62541_COMMIT}" \
 && test "$(git -C deps/UA-Nodeset rev-parse HEAD)" = "${UA_NODESET_COMMIT}" \
 && test "$(git -C deps/open62541/deps/mdnsd rev-parse HEAD)" = "${MDNSD_COMMIT}" \
 && test "$(git -C deps/open62541/deps/mqtt-c rev-parse HEAD)" = "${MQTTC_COMMIT}" \
 && grep -q "^version = \"${O6_VERSION}\"$" pyproject.toml \
 && git submodule status --recursive > /src/SUBMODULES \
 && find . -name .git -prune -exec rm -rf {} + \
 && mkdir -p /out/usr/src/o6-python \
 && cd /src \
 && tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner \
        -cf - o6-python SUBMODULES \
    | xz -T0 -6 > "/out/usr/src/o6-python/o6-python-${O6_VERSION}-${O6_COMMIT}.tar.xz" \
 && cd /out/usr/src/o6-python && sha256sum ./*.tar.xz > SHA256SUMS

# ---------------------------------------------------------------------------
# Stage 2: build o6 (open62541 static, OpenSSL, full namespace zero) into a
# wheel, install it with numpy into a virtualenv and run the unit tests there,
# so an image is only produced when they pass.
# ---------------------------------------------------------------------------
FROM ${BASE_REGISTRY}/python:3.15.0-slim-trixie@sha256:f5b92f2a669a4c347044f29367f31983280b648250ca94dea66f98c53bc87e58 AS builder

# OpenSSL's static pkg-config flags, which o6's setup.py links with, name zlib and zstd.
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential cmake pkg-config libssl-dev zlib1g-dev libzstd-dev \
 && rm -rf /var/lib/apt/lists/*

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

COPY adapters/o6-python/requirements.txt adapters/o6-python/requirements-build.txt /tmp/
RUN python -m venv /opt/build \
 && /opt/build/bin/pip install --require-hashes --no-deps --only-binary=:all: -r /tmp/requirements-build.txt

COPY --from=source /src/o6-python /src/o6-python
# CIBUILDWHEEL selects o6's release build (-O2, CMake Release) instead of its
# debug default (-O0 -g); it is the switch of setup.py, nothing else.
RUN cd /src/o6-python \
 && CIBUILDWHEEL=1 /opt/build/bin/pip wheel --no-build-isolation --no-deps -w /wheels .

RUN python -m venv /opt/venv \
 && /opt/venv/bin/pip install --require-hashes --no-deps --only-binary=:all: -r /tmp/requirements.txt \
 && /opt/venv/bin/pip install --no-deps --no-index /wheels/o6-*.whl \
 && /opt/venv/bin/pip uninstall -y pip \
 && /opt/venv/bin/python -c "import o6, sys; s = o6.license; print('o6', o6.__version__, s); sys.exit(0 if s.edition == 'agpl' else 1)"

COPY adapters/o6-python/src/ /opt/app/
COPY adapters/o6-python/tests/ /opt/test/tests/
COPY adapters/o6-python/testdata/ /opt/test/testdata/
COPY fixtures/baseline/fixture.json /opt/test/testdata/fixture.json
COPY fixtures/gds/fixture.json /opt/test/testdata/gds-fixture.json
RUN cd /opt/test && PYTHONPATH=/opt/app /opt/venv/bin/python -m unittest discover -s tests -v \
 && /opt/venv/bin/python -m compileall -q /opt/app /opt/venv/lib

# Licence texts: o6, the open62541 tree it bundles (its vendored code is listed
# with licences in deps/README.md), mdnsd, MQTT-C, the UA-Nodeset (it has no
# licence file at the pinned commit: the header of the namespace-zero NodeSet2
# that is compiled in, OPC Foundation MIT License 1.00), numpy (with
# the libraries its wheel bundles), and OpenSSL as Debian ships it.
RUN set -eu \
 && L=/out/licenses \
 && mkdir -p "$L/o6-python" "$L/open62541" "$L/mdnsd" "$L/mqtt-c" "$L/ua-nodeset" "$L/numpy" "$L/openssl" "$L/opcua-interop-o6-python-adapter" \
 && cp /src/o6-python/LICENSE "$L/o6-python/LICENSE" \
 && cp /src/o6-python/deps/open62541/LICENSE /src/o6-python/deps/open62541/LICENSE-CC0 "$L/open62541/" \
 && cp /src/o6-python/deps/open62541/deps/README.md "$L/open62541/deps-README.md" \
 && cp /src/o6-python/deps/open62541/deps/mdnsd/LICENSE "$L/mdnsd/LICENSE" \
 && cp /src/o6-python/deps/open62541/deps/mqtt-c/LICENSE "$L/mqtt-c/LICENSE" \
 && sed -n '2,/^-->/p' /src/o6-python/deps/UA-Nodeset/Schema/Opc.Ua.NodeSet2.xml > "$L/ua-nodeset/LICENSE" \
 && grep -q "OPC Foundation MIT License 1.00" "$L/ua-nodeset/LICENSE" \
 && cp -r /opt/venv/lib/python*/site-packages/numpy-*.dist-info/licenses/. "$L/numpy/" \
 && cp /usr/share/doc/libssl3t64/copyright "$L/openssl/copyright"

COPY adapters/o6-python/LICENSE /out/licenses/opcua-interop-o6-python-adapter/LICENSE
COPY THIRD_PARTY_NOTICES.md /out/licenses/THIRD_PARTY_NOTICES.md
COPY adapters/o6-python/ /out/usr/src/opcua-interop-o6-python/
RUN rm -rf /src/o6-python/build /wheels

# ---------------------------------------------------------------------------
# Stage 3: runtime (no compiler, no pip, non-root)
# ---------------------------------------------------------------------------
FROM ${BASE_REGISTRY}/python:3.15.0-slim-trixie@sha256:f5b92f2a669a4c347044f29367f31983280b648250ca94dea66f98c53bc87e58 AS runtime

RUN groupadd --system --gid 10001 opcua \
 && useradd --system --uid 10001 --gid opcua --home-dir /nonexistent --shell /usr/sbin/nologin opcua \
 && mkdir -p /run/opcua-interop/pki /fixtures \
 && chown -R opcua:opcua /run/opcua-interop

COPY --from=builder /opt/venv /opt/venv
COPY --from=builder /opt/app /opt/app
COPY --from=builder /out/licenses /licenses
COPY --from=builder /out/usr/src/opcua-interop-o6-python /usr/src/opcua-interop-o6-python
COPY --from=source /out/usr/src/o6-python /usr/src/o6-python

ENV PATH=/opt/venv/bin:$PATH \
    PYTHONPATH=/opt/app \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    OPCUA_FIXTURE=/fixtures/fixture.json

LABEL org.opencontainers.image.licenses="AGPL-3.0-or-later"

USER opcua
WORKDIR /tmp
EXPOSE 4840

HEALTHCHECK --interval=2s --timeout=2s --start-period=30s --retries=30 \
  CMD test -f /run/opcua-interop/ready

ENTRYPOINT ["python", "-m", "opcua_interop_o6"]
CMD ["server"]
