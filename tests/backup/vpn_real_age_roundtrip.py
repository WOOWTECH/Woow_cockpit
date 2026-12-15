"""Run one existing native archive round-trip with pinned, pre-existing age tools.

Offline synthetic fixture only. No PATH or system state is modified.
"""
import hashlib
from pathlib import Path
import unittest
from unittest import mock

from woowbackup import util
from tests.backup import test_archive

import shutil

TOOLS = {name: shutil.which(name) for name in ("age", "age-keygen")}
if any(value is None for value in TOOLS.values()) or not shutil.which("zstd"):
    raise SystemExit("needs actual age, age-keygen and zstd")
original = util.find_tool

def find_tool(name):
    return TOOLS[name] if name in TOOLS else original(name)

# The parent module's decorator otherwise skips tests based on the system PATH.
test_archive.needs_age = lambda cls: cls
with mock.patch.object(util, "find_tool", side_effect=find_tool):
    from tests.backup import test_archive_v2
    suite = unittest.defaultTestLoader.loadTestsFromName(
        "RoundTripTests.test_encrypted_round_trip_two_apps", test_archive_v2)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        raise SystemExit(1)
