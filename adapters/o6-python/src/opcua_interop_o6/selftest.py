# SPDX-License-Identifier: AGPL-3.0-or-later
"""`test` subcommand (`make test-o6-python`, `docker run <image> test`): the
capability document against the dispatched operations, and every fixture
mounted under /fixtures loaded and built into an o6 address space on a
server that is not started. The adapter's unit tests (tests/) run in the
image build."""

from __future__ import annotations

import glob
import sys

import numpy as np
import o6

from . import capabilities, client, common, fixture


def _same(got, want) -> bool:
    if isinstance(want, np.ndarray) or isinstance(got, np.ndarray):
        return np.array_equal(np.asarray(got), np.asarray(want)) and np.asarray(got).shape == np.asarray(want).shape
    if isinstance(want, list):
        return list(got) == want
    return got == want


def check_fixture(path: str, port: int) -> list[str]:
    try:
        data = fixture.load(path)
    except Exception as e:  # noqa: BLE001
        return [f"{path}: invalid: {e}"]
    srv = o6.Server(port=port)
    srv.config.setHistoryDatabase()
    space = fixture.AddressSpace(srv, data)
    try:
        space.build()
    except Exception as e:  # noqa: BLE001
        return [f"{path}: cannot build the address space: {e}"]
    problems = []
    for nd in data["nodes"]:
        nid = space.nodes.get(nd["nodeId"])
        if nid is None:
            problems.append(f"{path}: {nd['nodeId']} not created")
            continue
        if nd["nodeClass"] != "Variable" or "CurrentRead" not in nd.get("accessLevel", ["CurrentRead"]):
            continue
        want = space.values.get(nd["nodeId"])
        if want is None:
            continue
        got = srv.read(nid)
        if not _same(got, want):
            problems.append(f"{path}: {nd['nodeId']} = {got!r}, fixture {want!r}")
    return problems


def run() -> int:
    problems = []
    caps = capabilities.capabilities()
    if set(caps["clientOperations"]) != set(client.COMMANDS):
        problems.append(f"clientOperations {caps['clientOperations']} != dispatched {sorted(client.COMMANDS)}")
    if set(client.COMMANDS) & set(client.UNSUPPORTED_OPS):
        problems.append("an operation is both dispatched and refused")
    if common.status_json(0x80340000)["name"] != "BadNodeIdUnknown":
        problems.append(f"status code names: {common.status_json(0x80340000)}")
    paths = sorted(glob.glob("/fixtures/*/fixture.json") + glob.glob("/fixtures/*.json"))
    for i, path in enumerate(paths):
        problems.extend(check_fixture(path, 48400 + i))
    for p in problems:
        print(f"[o6-python] self-test FAIL {p}", file=sys.stderr)
    if problems:
        print(f"[o6-python] self-test: {len(problems)} failure(s)", file=sys.stderr)
        return 1
    print(f"[o6-python] self-test: OK ({len(paths)} fixture(s))", file=sys.stderr)
    return 0
