# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `opcua-interop`, please report it responsibly.

**Do not open a public GitHub issue for security vulnerabilities.**

Instead, please email **security@otfabric.io**, or open a private advisory on GitHub (the [Security](https://github.com/otfabric/opcua-interop/security) tab → **Advisories** → **Report a vulnerability**), with a description, steps to reproduce and the affected image tag or digest.

Vulnerabilities in the bundled implementations themselves (open62541, Eclipse Milo, async-opcua, UA-.NETStandard, node-opcua, opcua-asyncio, o6-python, awcullen/opcua) belong upstream; report them there, and tell us so that the pin can be moved.

## Supported Versions

| Version | Supported |
|---------|-----------|
| Latest release | Yes |
| Older releases | No; pull the latest images |

## Security Considerations

### These are test fixtures, not products

The images run **OPC UA reference servers configured for testing, not for protection**, and clients that read, write, call methods and add or delete nodes on whatever endpoint they are given. That is their purpose.

- **Never attach a server to a plant, control or other production network**
- **Never point a client at a real server**: `write`, `call`, `node-management` and `register-server` change what they are sent to
- The baseline fixture advertises a `None`/`None` endpoint and accepts anonymous sessions. Username/password is also accepted on that endpoint, so the fixture credentials (`test-user` / `test-password`) cross the network in clear text
- `compose.yaml` (ports 4840–4847 and the broker's 1883) and the `run-*` Makefile targets publish the servers on `127.0.0.1` only. Another mapping exposes them to the network: do that only on a network you trust

### Test PKI

- The repository contains no private keys. `certs/generate.sh` (or `make certs`) creates a test CA, server and client identities and an intentionally untrusted certificate in `certs/test-pki/`, which is git-ignored
- Everything under `certs/` is test material only: the certificates have long validity (10-year CA, 5-year leaf), and the `.pfx` bundles use the fixed password `password`. Never use them, or a CA that signed them, outside isolated test environments, and never add the test CA to a production trust list

### Image hardening

- Every image runs as a non-root user: `opcua` (uid 10001) in the open62541 and Milo images, the base image's unprivileged user in the others (the `USER` line of each Dockerfile)
- Base images are pinned by digest (every `FROM` line, listed in `versions.yaml` `base_images`; `scripts/check-versions.sh` fails on a `FROM` without one); Dependabot tracks those of the open62541, Milo, async-opcua, node-opcua, asyncua and o6-python adapters. open62541 is cloned from GitHub by release tag, and the build stops when the tag names another commit than `ARG OPEN62541_SHA` (`versions.yaml` `tag_commit`); Eclipse Milo comes from Maven Central at the version in `adapters/milo/pom.xml`; o6-python is fetched from GitHub by commit (`ARG O6_COMMIT`), and the build stops when a submodule (open62541, UA-Nodeset, mdnsd, MQTT-C) is at another commit than its pin
- Consumers should pin images by digest
