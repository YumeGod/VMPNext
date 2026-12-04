"""Run core, runtime and console tests on disposable copies of their input files."""

import argparse
import os
from pathlib import Path
import shutil
import sys
import tempfile

from regionvm.engineering_evidence import (FIXTURE_MANIFESTS, SHARED_WORKERS_MANIFEST, SHARED_WORKERS_REFERENCE, SOURCE_EXCEPTION_CONTROL,
                                           SOURCE_EXCEPTION_MANIFEST, SOURCE_EXCEPTION_REFERENCE, STANDARD_TEST_SCHEMA, TEST_SDK,
                                           artifact, command, copy_console_license, copy_verified_binary, read_json, sha256,
                                           verified_artifact, write_json)


def fixture_build(args, repository, output):
    return [
        args.regionvm_msbuild.resolve(strict=True),
        repository / "tests" / "regionvm" / "fixtures" / "regionvm-fixtures.proj",
        "/nologo", "/verbosity:minimal", "/nr:false",
        "/p:Configuration=Debug", "/p:Platform=x64",
        f"/p:PlatformToolset={args.regionvm_toolset}",
        f"/p:VmpLibffiDir={args.regionvm_libffi.resolve(strict=True)}",
        f"/p:RegionVMVsDevCmd={args.regionvm_vsdevcmd.resolve(strict=True)}",
        f"/p:PythonExe={sys.executable}", f"/p:RegionVMFixtureOutput={output}",
    ]


def collect_fixtures(output, destination, root):
    manifest_paths = {**FIXTURE_MANIFESTS, "shared_workers": SHARED_WORKERS_MANIFEST, "source_exception": SOURCE_EXCEPTION_MANIFEST}
    primary = {name: artifact(output / path, root) for name, path in manifest_paths.items()}
    records = [artifact(path, output) for path in sorted(output.rglob("*")) if path.is_file()]
    index = output.parent / "fixture-artifacts.json"
    write_json(index, {"schema_version": 1, "artifacts": records})
    shutil.copytree(output, destination)
    shutil.copyfile(index, destination / index.name)
    for record in read_json(destination / index.name)["artifacts"]:
        verified_artifact(record, destination)
    return {"index": artifact(index, root), "manifests": primary, "copied_artifacts": len(records),
            "workspace_directory": destination.name}


def freeze_test_binaries(targets, evidence, execution):
    binary_dir = evidence / "targets"
    binary_dir.mkdir()
    execution.mkdir()
    console_directory = targets["VMProtectCon"].parent
    builds = []
    running = {}
    for name, source in targets.items():
        frozen = copy_verified_binary(source, binary_dir / source.name, sha256(source))
        record = artifact(frozen, evidence)
        builds.append({"project": name, "target_path": record["uri"],
                       "sha256": record["sha256"], "bytes": record["bytes"]})
        running[name] = copy_verified_binary(frozen, execution / source.name, record["sha256"])
    sdk = console_directory / TEST_SDK
    frozen_sdk = copy_verified_binary(sdk, binary_dir / TEST_SDK, sha256(sdk))
    sdk_record = artifact(frozen_sdk, evidence)
    copy_verified_binary(frozen_sdk, execution / TEST_SDK, sdk_record["sha256"])
    copy_console_license(console_directory, execution)
    return builds, sdk_record, running


def run_suites(args, tests_dir, evidence):
    repository = tests_dir.parent
    targets = {
        "VMProtectCon": args.console.resolve(strict=True),
        "unit-tests": args.core_tests.resolve(strict=True),
        "win_runtime.Tests": args.runtime_tests.resolve(strict=True),
    }
    commands = {}
    xml = {}
    fixtures = None
    fixture_error = None
    solver = None
    with tempfile.TemporaryDirectory(prefix="vmprotect-tests-") as directory:
        workspace = Path(directory)
        root = evidence or workspace
        if evidence:
            builds, sdk, targets = freeze_test_binaries(targets, evidence, workspace / "test-tools")
        shutil.copytree(tests_dir / "fixtures", workspace / "test-binaries")
        if args.regionvm_msbuild:
            if evidence:
                fixture_parent = evidence
            else:
                fixture_root = repository / "tmp" / "regionvm"
                fixture_root.mkdir(parents=True, exist_ok=True)
                fixture_parent = Path(tempfile.mkdtemp(prefix="reference-debug-", dir=fixture_root))
            output = fixture_parent / ("fixtures" if evidence else "run")
            build = fixture_build(args, repository, output)
            solver = args.regionvm_solver or repository / ".deps" / "regionvm-z3-5.3.3" / "z3-5.3.3-x64-win" / "bin" / "z3.exe"
            if solver.is_file():
                build.append(f"/p:RegionVMSolver={solver.resolve()}")
            commands["fixture_build"] = command([*build, "/t:Build"], repository, root, "fixture-build.log")
            if commands["fixture_build"]["exit_code"] == 0:
                try:
                    fixtures = collect_fixtures(output, workspace / "regionvm-fixtures", evidence or fixture_parent)
                except (KeyError, OSError, ValueError) as exc:
                    fixture_error = str(exc)

        gtest_env = ({name: value for name, value in os.environ.items() if not name.startswith("GTEST_")}
                     if args.regionvm_msbuild else None)
        for label, project in (("core", "unit-tests"), ("runtime", "win_runtime.Tests")):
            result = root / f"{label}.xml"
            argv = [targets[project]]
            if evidence:
                argv.append(f"--gtest_output=xml:{result}")
            commands[label] = command(argv, workspace, root, f"{label}.log", env=gtest_env)
            if result.is_file():
                xml[label] = artifact(result, root)
        commands["console"] = command(
            [sys.executable, tests_dir / "console" / "test_console.py", targets["VMProtectCon"]],
            workspace, root, "console.log",
        )

        if fixtures:
            target = "/t:ReplayMutations;Proof" if solver.is_file() else "/t:ReplayMutations"
            commands["fixture_replay"] = command([*build, target], repository, root, "fixture-replay.log")
            shared_reference = output / SHARED_WORKERS_REFERENCE
            if evidence and shared_reference.is_file():
                fixtures["shared_workers_reference"] = artifact(shared_reference, root)
            exception_reference = output / SOURCE_EXCEPTION_REFERENCE
            if evidence and exception_reference.is_file():
                fixtures["source_exception_reference"] = artifact(exception_reference, root)
            exception_control = output / SOURCE_EXCEPTION_CONTROL
            if evidence and exception_control.is_file():
                fixtures["source_exception_control"] = artifact(exception_control, root)
            proof = output / "proof" / "proof.json"
            if not solver.is_file():
                proof.parent.mkdir(exist_ok=True)
                write_json(proof, {"status": "not_run", "reason": "pinned-solver-unavailable"})
            if evidence and proof.is_file():
                fixtures["proof"] = artifact(proof, root)
        if evidence:
            write_json(evidence / "standard-test.json", {
                "schema_version": STANDARD_TEST_SCHEMA, "configuration": "Debug", "platform": "x64",
                "targets": builds, "sdk": sdk, "commands": commands, "xml": xml, "fixtures": fixtures,
                "fixture_error": fixture_error,
            })
    for result in commands.values():
        if result["exit_code"] != 0:
            return result["exit_code"] or 1
    if fixture_error:
        print(f"Could not verify the fresh RegionVM fixtures: {fixture_error}", file=sys.stderr)
        return 1
    if evidence and set(xml) != {"core", "runtime"}:
        print("GTest did not produce both XML records.", file=sys.stderr)
        return 1
    return 0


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
    parser.add_argument("--test-evidence-directory", type=Path)
    args = parser.parse_args()
    if args.regionvm_msbuild and not (args.regionvm_vsdevcmd and args.regionvm_libffi and args.regionvm_toolset):
        parser.error("RegionVM native fixtures need VsDevCmd, libffi and the active platform toolset.")
    evidence = args.test_evidence_directory
    if evidence:
        if not args.regionvm_msbuild:
            parser.error("Test evidence requires the Debug x64 RegionVM fixture build.")
        evidence = evidence.resolve()
        try:
            evidence.mkdir(parents=True)
        except OSError as exc:
            parser.error(str(exc))
    return run_suites(args, Path(__file__).resolve().parent, evidence)


if __name__ == "__main__":
    sys.exit(main())
