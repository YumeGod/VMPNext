"""Run core, runtime, and console tests on disposable copies of their input files."""

import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("console", type=Path)
    parser.add_argument("core_tests", type=Path)
    parser.add_argument("runtime_tests", type=Path)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    console_suite = root / "VMProtectCon.Tests" / "test_console.py"
    suites = [
        [args.core_tests.resolve(strict=True)],
        [args.runtime_tests.resolve(strict=True)],
        [sys.executable, console_suite, args.console.resolve(strict=True)],
    ]
    first_error = 0
    with tempfile.TemporaryDirectory(prefix="vmprotect-tests-") as directory:
        shutil.copytree(root / "test-binaries", Path(directory) / "test-binaries")
        for command in suites:
            result = subprocess.run(command, cwd=directory)
            if result.returncode and not first_error:
                first_error = result.returncode
    return first_error


if __name__ == "__main__":
    sys.exit(main())
