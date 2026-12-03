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
    parser.add_argument("--regionvm-msbuild", type=Path)
    parser.add_argument("--regionvm-vsdevcmd", type=Path)
    parser.add_argument("--regionvm-libffi", type=Path)
    parser.add_argument("--regionvm-toolset")
    parser.add_argument("--regionvm-solver", type=Path)
    args = parser.parse_args()
    tests_dir = Path(__file__).resolve().parent
    console_suite = tests_dir / "console" / "test_console.py"
    suites = [
        [args.core_tests.resolve(strict=True)],
        [args.runtime_tests.resolve(strict=True)],
        [sys.executable, console_suite, args.console.resolve(strict=True)],
    ]
    first_error = 0
    with tempfile.TemporaryDirectory(prefix="vmprotect-tests-") as directory:
        shutil.copytree(tests_dir / "fixtures", Path(directory) / "test-binaries")
        for command in suites:
            result = subprocess.run(command, cwd=directory)
            if result.returncode and not first_error:
                first_error = result.returncode
    if args.regionvm_msbuild:
        if not (args.regionvm_vsdevcmd and args.regionvm_libffi and args.regionvm_toolset):
            parser.error("RegionVM native fixtures need VsDevCmd, libffi and the active platform toolset.")
        repository = tests_dir.parent
        fixture_root = repository / "tmp" / "regionvm"
        fixture_root.mkdir(parents=True, exist_ok=True)
        output = Path(tempfile.mkdtemp(prefix="reference-debug-", dir=fixture_root)) / "run"
        command = [
            args.regionvm_msbuild.resolve(strict=True),
            tests_dir / "regionvm" / "fixtures" / "regionvm-fixtures.proj",
            "/nologo", "/verbosity:minimal", "/nr:false", "/t:Test",
            "/p:Configuration=Debug", "/p:Platform=x64",
            f"/p:PlatformToolset={args.regionvm_toolset}",
            f"/p:VmpLibffiDir={args.regionvm_libffi.resolve(strict=True)}",
            f"/p:RegionVMVsDevCmd={args.regionvm_vsdevcmd.resolve(strict=True)}",
            f"/p:PythonExe={sys.executable}",
            f"/p:RegionVMFixtureOutput={output}",
        ]
        if args.regionvm_solver:
            command.append(f"/p:RegionVMSolver={args.regionvm_solver.resolve(strict=True)}")
        result = subprocess.run(command, cwd=repository)
        if result.returncode and not first_error:
            first_error = result.returncode
    return first_error


if __name__ == "__main__":
    sys.exit(main())
