#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Tests of the tag selection of scripts/latest-upstream.py, which the o6-python
resolver uses because o6-automation/o6-python-agpl publishes tags and no GitHub
releases."""

import importlib.util
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("latest_upstream", os.path.join(ROOT, "scripts", "latest-upstream.py"))
latest_upstream = importlib.util.module_from_spec(spec)
spec.loader.exec_module(latest_upstream)


def tag(name, sha):
    return {"name": name, "commit": {"sha": sha}}


class NewestTag(unittest.TestCase):
    def test_highest_by_version_not_by_order_or_text(self):
        tags = [tag("v3.1.1", "a"), tag("v3.10.0", "b"), tag("v3.9.2", "c"), tag("v2.0.1", "d")]
        self.assertEqual(latest_upstream.newest_tag(tags), ("3.10.0", "b"))

    def test_pre_releases_and_other_names_are_ignored(self):
        tags = [tag("v4.0.0-rc1", "a"), tag("nightly", "b"), tag("v3.1.1", "c"), tag("v3.2", "d")]
        self.assertEqual(latest_upstream.newest_tag(tags), ("3.1.1", "c"))

    def test_a_tag_without_the_v_prefix(self):
        self.assertEqual(latest_upstream.newest_tag([tag("3.1.1", "a")]), ("3.1.1", "a"))

    def test_no_stable_tag_fails(self):
        with self.assertRaises(SystemExit):
            latest_upstream.newest_tag([tag("v4.0.0-rc1", "a")])


if __name__ == "__main__":
    unittest.main()
