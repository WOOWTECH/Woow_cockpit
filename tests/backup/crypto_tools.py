"""Discover actual crypto tools for offline tests without machine-specific paths.

Only test processes use this lookup; production safe-path resolution is unchanged.
Missing tools are visible skips, and the CI workflow installs all required tools.
"""
from pathlib import Path
import shutil


def age_tools(case):
    tools = {name: shutil.which(name) for name in ("age", "age-keygen")}
    if any(value is None for value in tools.values()) or not shutil.which("zstd"):
        case.skipTest("needs age, age-keygen and zstd (installed by backup CI)")
    return {name: Path(value).resolve() for name, value in tools.items()}
