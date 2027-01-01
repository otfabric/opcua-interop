# Third-party notices

The repository's own adapters, fixtures, scripts and documentation are MIT ([LICENSE](LICENSE)), except the o6-python adapter: `adapters/o6-python/` is AGPL-3.0-or-later ([adapters/o6-python/LICENSE](adapters/o6-python/LICENSE)), see [o6-python (AGPL)](#o6-python-agpl) below. Each published image also contains its upstream stack under that stack's licence. Consumers talk to the images over the network and are not linked to them.

| Image | Upstream | Pin | Upstream licence | Source |
|---|---|---|---|---|
| `opcua-interop-open62541` | open62541 | v1.5.11 | MPL-2.0 | https://github.com/open62541/open62541 |
| `opcua-interop-milo` | Eclipse Milo | 1.2.1 | EPL-2.0 | https://github.com/eclipse-milo/milo |
| `opcua-interop-async-opcua` | async-opcua | 0.20.1 | MPL-2.0 | https://github.com/FreeOpcUa/async-opcua |
| `opcua-interop-dotnet` | OPC Foundation UA-.NETStandard | 2.0.4 | OPC Foundation MIT License 1.00 (`requireLicenseAcceptance` on NuGet) | https://github.com/OPCFoundation/UA-.NETStandard |
| `opcua-interop-dotnet-gds` | OPC Foundation UA-.NETStandard GDS | 2.0.4 | OPC Foundation MIT License 1.00 (`requireLicenseAcceptance` on NuGet) | https://github.com/OPCFoundation/UA-.NETStandard |
| `opcua-interop-node-opcua` | node-opcua | 2.199.3 | MIT | https://github.com/node-opcua/node-opcua |
| `opcua-interop-asyncua` | opcua-asyncio (PyPI `asyncua`) | 3.0.1 | LGPL-3.0-or-later | https://github.com/FreeOpcUa/opcua-asyncio |
| `opcua-interop-o6-python` | o6-python (o6 Automation GmbH), AGPL edition, built from source | 3.1.2, commit `f3fbe147e2ef9eab85a9c38e7239ba8e931435b5` | AGPL-3.0-or-later (the image as a whole; bundled components below) | https://github.com/o6-automation/o6-python-agpl |
| `opcua-interop-awcullen` | awcullen/opcua (independent Go OPC UA stack) | v1.5.0, commit `e3c6e300c58bb8dd84d7fa7aff16237c65cb6b29` | MIT | https://github.com/awcullen/opcua |
| `opcua-interop-otfabric` | go-opcua (OT Fabric's own stack, not in a harness release) | latest release when built | MIT | https://github.com/otfabric/go-opcua |

The PubSub smoke test runs `eclipse-mosquitto:2.0.22` (EPL-2.0 OR BSD-3-Clause), pulled from Docker Hub by digest and not redistributed here. Transitive dependencies are locked per adapter and keep their own licences; those of `opcua-interop-otfabric` and `opcua-interop-awcullen` (awcullen/opcua and the Go standard library, 1.27.5, BSD-3-Clause) are in those images under `/licenses`.

Redistributing an image means keeping the upstream notices and meeting the source obligations of its licence. The images other than `opcua-interop-o6-python`, `opcua-interop-otfabric` and `opcua-interop-awcullen` do not yet carry licence texts under `/licenses/`.

## o6-python (AGPL)

o6 is dual-licensed by o6 Automation GmbH: AGPL-3.0-or-later in
[o6-automation/o6-python-agpl](https://github.com/o6-automation/o6-python-agpl),
and a commercial licence for the wheel `o6` on PyPI. The image is built from the
AGPL source only; the PyPI wheel is never installed (it is the commercial build:
without a licence key it stops after about ten minutes). The build checks that
the installed o6 reports `o6.license.edition == "agpl"`.

Because the adapter imports o6, the adapter code in `adapters/o6-python/` (its
Dockerfile, `src/`, `tests/`, `testdata/` and lock files) is licensed
AGPL-3.0-or-later (SPDX header in every source file, `LICENSE` beside it), and
`opcua-interop-o6-python` as a whole is distributed under AGPL-3.0-or-later
(`org.opencontainers.image.licenses`). The rest of this repository stays MIT;
the other images do not contain o6 and only talk to it over the network.

Corresponding Source (AGPL-3.0 §6, and §13 for users who interact with the
server over the network) is in every image, next to the object code:

| Path in the image | Content |
|---|---|
| `/usr/src/o6-python/o6-python-3.1.2-<commit>.tar.xz` | the o6 source at the pinned commit with the submodules it was built from (open62541, its mdnsd and MQTT-C, UA-Nodeset; `SUBMODULES` lists their commits), reproducibly archived |
| `/usr/src/o6-python/SHA256SUMS` | its checksum |
| `/usr/src/opcua-interop-o6-python/` | the adapter: Dockerfile (the build instructions), `src/`, `tests/`, lock files, `LICENSE` |
| `/licenses/<component>/` | the licence texts below |
| `/licenses/THIRD_PARTY_NOTICES.md` | this file |

The same source is public at the commits in `versions.yaml` (`implementations.o6-python`).

| Component in `opcua-interop-o6-python` | Version | Licence | Text in the image |
|---|---|---|---|
| o6-python (o6 Automation GmbH) | 3.1.2 (`f3fbe147`) | AGPL-3.0-or-later | `/licenses/o6-python/LICENSE` |
| opcua-interop o6-python adapter | this repository | AGPL-3.0-or-later | `/licenses/opcua-interop-o6-python-adapter/LICENSE` |
| open62541, bundled by o6 and linked statically | master `7a932c1d` (after v1.5.10) | MPL-2.0; some files CC0-1.0; vendored code under its own licences (`deps-README.md`) | `/licenses/open62541/` |
| mdnsd (open62541 dependency) | `3b1ac21b` | BSD-3-Clause | `/licenses/mdnsd/LICENSE` |
| MQTT-C (open62541 dependency) | `102e59c1` | MIT | `/licenses/mqtt-c/LICENSE` |
| UA-Nodeset (OPC Foundation), compiled into the namespace zero | `6338cced` | OPC Foundation MIT License 1.00 | `/licenses/ua-nodeset/` |
| numpy (o6's runtime dependency) | 2.5.5 | BSD-3-Clause, with the licences of the libraries its wheel bundles (OpenBLAS, LAPACK, GCC runtime) | `/licenses/numpy/` |
| OpenSSL (Debian `libssl3t64`, linked by o6's open62541) | Debian trixie | Apache-2.0 | `/licenses/openssl/copyright` |
| CPython and Debian base (`python:3.15.0-slim-trixie`) | 3.15.0 | PSF-2.0; Debian packages under their own licences (`/usr/share/doc/*/copyright`) | in the base image |
