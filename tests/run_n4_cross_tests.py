"""Run the pinned N4 cross-repository integration suite without silent skips."""
import os
from pathlib import Path
import sys
import subprocess
import unittest

for name in ('N4_ENGINE_ROOT', 'OMNIGENT_N4_ROOT'):
    if not os.environ.get(name) or not Path(os.environ[name]).is_dir():
        raise SystemExit(f'{name} must name the pinned checkout')
    root = Path(os.environ[name])
    revision = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=root, text=True).strip()
    dirty = subprocess.run(['git', 'diff', '--quiet', 'HEAD', '--'], cwd=root).returncode != 0
    print(f'{name}: {revision}; tracked changes: {dirty}', flush=True)

loader = unittest.TestLoader()
suite = unittest.TestSuite()
for pattern in ('test_settings_replay_integration.py', 'test_omnigent_bound_integration.py',
                'test_omnigent_legacy_browser.py', 'test_omnigent_bound_browser.py'):
    suite.addTests(loader.discover('tests', pattern=pattern))
result = unittest.TextTestRunner(verbosity=2).run(suite)
if not result.wasSuccessful() or result.skipped or result.testsRun != 9:
    print(f'Cross-repository suite incomplete: {result.testsRun} run, {len(result.skipped)} skipped', file=sys.stderr)
    raise SystemExit(1)
