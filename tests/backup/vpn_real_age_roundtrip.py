"""Run one existing native archive round-trip with pinned, pre-existing age tools.

Offline synthetic fixture only. No PATH or system state is modified.
"""
import hashlib
from pathlib import Path
import unittest
from unittest import mock

from woowbackup import util
from tests.backup import test_archive

BASE = Path("/home/woowtechcluster1/work/paas-portability-evidence-20261201/bin")
PINS = {
    "age": "529450dfeaf3055cb24d76789d0b1f5eb8cd23e03dc4add64f84776df1272b02",
    "age-keygen": "d0396b4f7f9363f600a7093dc72a8641e24995f77436bd9549e3678168d9d144",
}
for name, digest in PINS.items():
    if hashlib.sha256((BASE / name).read_bytes()).hexdigest() != digest:
        raise RuntimeError("Existing age tool digest mismatch")
original = util.find_tool

def find_tool(name):
    return str(BASE / name) if name in PINS else original(name)

# The parent module's decorator otherwise skips tests based on the system PATH.
test_archive.needs_age = lambda cls: cls
with mock.patch.object(util, "find_tool", side_effect=find_tool):
    from tests.backup import test_archive_v2
    suite = unittest.defaultTestLoader.loadTestsFromName(
        "RoundTripTests.test_encrypted_round_trip_two_apps", test_archive_v2)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        raise SystemExit(1)
