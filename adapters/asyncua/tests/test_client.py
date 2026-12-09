"""Requests the client commands build (client.py)."""

import unittest

from asyncua import ua
from asyncua.ua.ua_binary import struct_to_binary


class NullViewTest(unittest.TestCase):
    def test_stack_default_is_the_null_view(self):
        # Browse sends the stack's ViewDescription(): ViewId i=0 (TwoByte, 2 bytes),
        # Timestamp null (8), ViewVersion 0 (4). asyncua 2.1.0 filled Timestamp
        # with the current time, which a null ViewId does not allow (Part 4
        # §7.45): UA-.NETStandard and async-opcua servers answered Browse with
        # BadViewTimestampInvalid.
        self.assertEqual(struct_to_binary(ua.ViewDescription()), bytes(14))


if __name__ == "__main__":
    unittest.main()
