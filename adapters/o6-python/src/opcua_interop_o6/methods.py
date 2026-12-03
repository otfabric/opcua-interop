# SPDX-License-Identifier: AGPL-3.0-or-later
"""Fixture method behaviours (docs/FIXTURES.md "Methods").

open62541 checks the input arguments of a Call against the method's
InputArguments Property before the callback runs (Part 4 §5.11.2:
BadArgumentsMissing, BadTooManyArguments, BadInvalidArgument with a
per-argument BadTypeMismatch), so the callbacks only compute. o6 calls them
as `callback(objectNode, *inputs)` and takes `(StatusCode, *outputs)`."""

from __future__ import annotations

import numpy as np
import o6


def _int32(n: int):
    return np.int32((int(n) + 2**31) % 2**32 - 2**31)


def make(behavior: str | None):
    def method(_obj, *inputs):
        if behavior == "Add":
            return (o6.StatusCode.GOOD, _int32(int(inputs[0]) + int(inputs[1])))
        if behavior == "Multiply":
            return (o6.StatusCode.GOOD, np.float64(float(inputs[0]) * float(inputs[1])))
        if behavior == "Echo":
            return (o6.StatusCode.GOOD, str(inputs[0]))
        if behavior == "NoArguments":
            return (o6.StatusCode.GOOD, True)
        if behavior == "MultipleOutputs":
            n = int(inputs[0])
            return (o6.StatusCode.GOOD, _int32(n * 2), str(n))
        if behavior == "Fail":
            return (o6.StatusCode.BAD_INTERNAL_ERROR,)
        return (o6.StatusCode.BAD_NOT_IMPLEMENTED,)

    return method
