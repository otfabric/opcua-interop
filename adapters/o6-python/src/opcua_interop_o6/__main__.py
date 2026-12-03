# SPDX-License-Identifier: AGPL-3.0-or-later
"""opcua-interop o6-python adapter: server | client | validate-fixture | print-capabilities | test.

stdout carries exactly one JSON document (docs/CONTAINER_CONTRACT.md §3). o6
prints its banner with C printf when it is imported, and open62541 logs with
printf too, so file descriptor 1 is pointed at stderr for the whole process
before o6 is loaded; the documents are written to a duplicate of the original
stdout (sys.stdout)."""

from __future__ import annotations

import logging
import os
import sys


def _isolate_stdout() -> None:
    sys.stdout.flush()
    out = os.dup(1)
    os.dup2(2, 1)
    sys.stdout = os.fdopen(out, "w", encoding="utf-8", buffering=1)


def _usage() -> None:
    print(
        "usage: opcua-interop-o6-python <server|client|validate-fixture|print-capabilities|test> [args...]",
        file=sys.stderr,
    )


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    _isolate_stdout()
    level = os.environ.get("OPCUA_INTEROP_LOG", "WARNING").upper()
    logging.basicConfig(
        stream=sys.stderr,
        level=getattr(logging, level, logging.WARNING),
        format="[o6-python] %(levelname)s %(name)s: %(message)s",
    )
    if not argv:
        _usage()
        return 1
    cmd, rest = argv[0], argv[1:]
    if cmd == "server":
        from . import server

        try:
            return server.run(rest)
        except Exception as e:  # noqa: BLE001
            import traceback

            traceback.print_exc()
            print(f"[o6-python] fatal: {e}", file=sys.stderr)
            return 1
    if cmd == "client":
        from . import client

        return client.run(rest)
    if cmd == "print-capabilities":
        from . import capabilities

        return capabilities.run()
    if cmd == "validate-fixture":
        from . import fixture

        path = rest[rest.index("--fixture") + 1] if "--fixture" in rest[:-1] else (rest[0] if rest else None)
        if not path:
            print("usage: validate-fixture --fixture <path>", file=sys.stderr)
            return 2
        try:
            fixture.load(path)
        except Exception as e:  # noqa: BLE001
            print(f"[o6-python] fixture {path} invalid: {e}", file=sys.stderr)
            return 5
        print(f"[o6-python] fixture {path} OK", file=sys.stderr)
        return 0
    if cmd == "test":
        from . import selftest

        return selftest.run()
    print(f"unknown subcommand: {cmd}", file=sys.stderr)
    _usage()
    return 1


if __name__ == "__main__":
    code = main()
    sys.stdout.flush()
    sys.exit(code)
