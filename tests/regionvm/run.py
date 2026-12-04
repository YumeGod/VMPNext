"""Run RegionVM engineering acceptance using the ordinary Debug x64 build."""

import argparse
from contextlib import contextmanager
from fnmatch import fnmatchcase
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
from uuid import uuid4
import xml.etree.ElementTree as ET

from engineering_evidence import (FIXTURE_MANIFESTS, SHARED_WORKERS_MANIFEST, SHARED_WORKERS_REFERENCE, SOURCE_EXCEPTION_CONTROL,
                                  SOURCE_EXCEPTION_MANIFEST, SOURCE_EXCEPTION_REFERENCE, STANDARD_TEST_SCHEMA, TEST_SDK, artifact,
                                  combined_status as status, command, copy_console_license, copy_verified_binary, read_json,
                                  sha256, verified_artifact, write_json)
from engineering_product import product_requests


REPOSITORY = Path(__file__).resolve().parents[2]
SPEC = "docs/regionvm/IMPLEMENTATION_SPEC.md"
IMPLEMENTATION = ("build.ps1", "tests/run_tests.py", "tests/regionvm/run.py",
                  "tests/regionvm/engineering_evidence.py", "tests/regionvm/engineering_product.py",
                  "tests/regionvm/engineering_arithmetic.py")
TARGETS = {
    "VMProtectCon": "VMProtectCon.exe", "unit-tests": "unit-tests.exe",
    "win_runtime.Tests": "win_runtime.Tests.exe",
}
SUITES = {
    "unit": ("RegionVMUnit*.*", "RegionVMUnitPrivateMemory.NativeDirectAndScanMatchBytesAndUseTheProvedPhysicalRange"),
    "product": ("RegionVMProduct*.*", "RegionVMProductPrivateMemory.*"),
}


def suite_records(xml, pattern, allow_unexecuted=False):
    matching = []
    names = set()
    tree = ET.parse(xml)
    if tree.getroot().tag != "testsuites":
        raise ValueError("Expected GTest testsuites XML")
    for suite in tree.findall("testsuite"):
        for case in suite.findall("testcase"):
            name = f"{suite.attrib['name']}.{case.attrib['name']}"
            if name in names:
                raise ValueError(f"Duplicate GTest case: {name}")
            names.add(name)
            if not fnmatchcase(name, pattern):
                continue
            ran = case.get("status") == "run" and case.get("result") not in ("skipped", "suppressed") and case.find("skipped") is None
            failed = case.find("failure") is not None or case.find("error") is not None
            matching.append({"name": name, "executed": ran, "status": "fail" if failed else "pass" if ran else "not_run"})
    if int(tree.getroot().get("tests", "-1")) != len(names):
        raise ValueError("GTest total does not match its collected cases")
    passed = sum(row["status"] == "pass" for row in matching)
    executed = sum(row["executed"] for row in matching)
    expected = executed if allow_unexecuted else len(matching)
    return {"pattern": pattern, "matched": len(matching), "executed": executed,
            "passed": passed, "cases": matching,
            "status": "pass" if expected and expected == passed and not any(row["status"] == "fail" for row in matching) else "fail"}


def run_id(value):
    reserved = r"(?i:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])"
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", value) or value.endswith(".") or re.fullmatch(reserved, value.split(".")[0]):
        raise argparse.ArgumentTypeError("run ID must be one safe directory component")
    return value


def positive_seconds(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("observation seconds must be positive")
    return number


def build(args, target, root, log, directory):
    env = dict(os.environ)
    env["REGIONVM_ACCEPTANCE_PATH"] = str(directory)
    env["REGIONVM_ACCEPTANCE_FFI"] = str(args.libffi_directory)
    env["REGIONVM_ACCEPTANCE_SOLVER"] = str(args.regionvm_solver) if args.regionvm_solver else ""
    destination = "-TestEvidenceDirectory" if target == "Test" else "-DeployDirectory"
    invocation = (f'build.bat -Target {target} -Configuration Debug -LibffiDirectory "%REGIONVM_ACCEPTANCE_FFI%" '
                  f'{destination} "%REGIONVM_ACCEPTANCE_PATH%"')
    if target == "Test" and args.regionvm_solver:
        invocation += ' -RegionVMSolver "%REGIONVM_ACCEPTANCE_SOLVER%"'
    shell = ["cmd.exe", "/d", "/v:off", "/s", "/c"]
    observed = command([*shell, invocation], REPOSITORY, root, log, env=env,
                       command_line=" ".join(shell) + ' "' + invocation + '"')
    observed["build_parameters"] = {"target": target, "configuration": "Debug", "platform": "x64",
                                    "libffi_directory": str(args.libffi_directory), "evidence_or_deploy_directory": str(directory),
                                    "regionvm_solver": str(args.regionvm_solver) if target == "Test" and args.regionvm_solver else None}
    return observed


def standard_evidence(directory):
    standard = read_json(directory / "standard-test.json")
    if (standard.get("schema_version") not in (1, STANDARD_TEST_SCHEMA) or
            (standard.get("configuration"), standard.get("platform")) != ("Debug", "x64")):
        raise ValueError("Unexpected test evidence format or build configuration")
    return standard


def verify_targets(directory, standard):
    if standard.get("schema_version") != STANDARD_TEST_SCHEMA:
        raise ValueError("Standard Test evidence version 1 carries live target paths and has no SDK snapshot")
    paths = {}
    targets = standard["targets"]
    by_name = {row["project"]: row for row in targets}
    if set(by_name) != TARGETS.keys() or len(targets) != len(TARGETS):
        raise ValueError("Missing or duplicate Debug build targets")
    for project, name in TARGETS.items():
        row = by_name[project]
        path = verified_artifact({"uri": row["target_path"], "bytes": row["bytes"], "sha256": row["sha256"]}, directory)
        if path != directory / "targets" / name:
            raise ValueError(f"Build output identity differs for {project}")
        paths[project] = path
    sdk = verified_artifact(standard["sdk"], directory)
    if sdk != directory / "targets" / TEST_SDK:
        raise ValueError("SDK identity does not name the standard Test copy")
    paths[TEST_SDK] = sdk
    return paths


def gtest_checks(directory, standard, phase):
    result = {}
    for label, patterns in (("core", ("*.*",)), ("runtime", ("*.*",)),
                            *((name, SUITES[name]) for name in selected_phases(phase))):
        report_name = label if label == "runtime" else "core"
        try:
            xml = verified_artifact(standard["xml"][report_name], directory)
            rows = [suite_records(xml, pattern, allow_unexecuted=label in ("core", "runtime")) for pattern in patterns]
            result[label] = {"status": status(*(row["status"] for row in rows)), "xml": artifact(xml, directory.parent),
                             "requirements": rows}
        except (ET.ParseError, KeyError, OSError, TypeError, ValueError) as exc:
            result[label] = {"status": "blocked", "reason": str(exc), "requirements": []}
    return result


def fixture_reference(directory, fixture_root, record, expected, manifest):
    path = verified_artifact(record, directory)
    if path != fixture_root / expected:
        raise ValueError("Reference record does not name the expected fixture report")
    manifest_identity = {"file": Path(manifest["uri"]).name, "bytes": manifest["bytes"], "sha256": manifest["sha256"]}
    report = read_json(path)
    if report["manifest"] != manifest_identity:
        raise ValueError("Reference differs from the fresh native manifest")
    return report


def check_source_exception_report(report, control):
    cases = report["cases"]
    if report["passed"] is not True:
        raise ValueError("The C exception replay did not pass")
    if control:
        case, = cases
        difference = case["first_difference"]
        if (report["matches"] is not False or not report["control"] or case["case"] != "normal" or
                report["first_difference_case"] != case["case"] or
                case["status"] != "difference" or difference["field"] != "return" or
                difference["expected"] != case["native"]["return"] or difference["received"] != case["reference"]["return"] or
                difference["expected"] == difference["received"]):
            raise ValueError("The C exception input control lacks its expected return difference")
    else:
        expected = {"normal": "match", "caught": "match", "unsupported-filter": "unmodeled"}
        if (report["matches"] is not True or report["control"] is not None or report["first_difference_case"] is not None or
                len(cases) != len(expected) or {case["case"]: case["status"] for case in cases} != expected):
            raise ValueError("The C exception replay has missing or unexpected case results")


def fixture_checks(directory, standard):
    fixtures = standard["fixtures"]
    if not fixtures:
        raise ValueError(standard.get("fixture_error") or "The standard Test produced no fresh fixture inventory")
    index = verified_artifact(fixtures["index"], directory)
    records = read_json(index)
    if records.get("schema_version") != 1 or len(records["artifacts"]) != fixtures["copied_artifacts"]:
        raise ValueError("Missing or incomplete fixture inventory")
    fixture_root = directory / "fixtures"
    entries = {row["uri"]: row for row in records["artifacts"]}
    if len(entries) != len(records["artifacts"]) or not entries:
        raise ValueError("Empty or duplicate fixture inventory")
    paths = set()
    errors = {}
    for name, row in entries.items():
        try:
            paths.add(verified_artifact(row, fixture_root))
        except (KeyError, OSError, TypeError, ValueError) as exc:
            errors[name] = str(exc)
    manifests = {}
    manifest_records = fixtures.get("manifests", {})
    manifest_paths = dict(FIXTURE_MANIFESTS)
    if SHARED_WORKERS_MANIFEST in entries or "shared_workers" in manifest_records:
        manifest_paths["shared_workers"] = SHARED_WORKERS_MANIFEST
    exception_reports = (("source_exception_reference", SOURCE_EXCEPTION_REFERENCE), ("source_exception_control", SOURCE_EXCEPTION_CONTROL))
    if (SOURCE_EXCEPTION_MANIFEST in entries or "source_exception" in manifest_records or
            any(name in fixtures for name, _ in exception_reports)):
        manifest_paths["source_exception"] = SOURCE_EXCEPTION_MANIFEST
    for key, name in manifest_paths.items():
        try:
            path = verified_artifact(manifest_records[key], directory)
            if path != fixture_root / name or path not in paths:
                raise ValueError(f"Manifest not bound to the fresh inventory: {key}")
            manifests[key] = path
        except (KeyError, OSError, TypeError, ValueError) as exc:
            errors[name] = str(exc)
    replay_passed = standard.get("commands", {}).get("fixture_replay", {}).get("exit_code") == 0
    if "shared_workers" in manifests and replay_passed:
        try:
            report = fixture_reference(directory, fixture_root, fixtures["shared_workers_reference"],
                                       SHARED_WORKERS_REFERENCE, manifest_records["shared_workers"])
            if report["matches"] is not True:
                raise ValueError("The shared worker replay did not pass")
        except (KeyError, OSError, TypeError, ValueError) as exc:
            errors[SHARED_WORKERS_REFERENCE] = str(exc)
    if "source_exception" in manifests:
        references = {}
        for name, expected in exception_reports:
            if not replay_passed and name not in fixtures:
                continue
            try:
                report = fixture_reference(directory, fixture_root, fixtures[name], expected, manifest_records["source_exception"])
                check_source_exception_report(report, expected == SOURCE_EXCEPTION_CONTROL)
                references[expected] = report["reference"]
            except (KeyError, OSError, TypeError, ValueError) as exc:
                errors[expected] = str(exc)
        if len(references) == 2 and references[SOURCE_EXCEPTION_REFERENCE] != references[SOURCE_EXCEPTION_CONTROL]:
            errors[SOURCE_EXCEPTION_CONTROL] = "The C exception replay and input control used different reference executables"
    return manifests, errors


def standard_checks(directory, phase):
    standard = standard_evidence(directory)
    errors = {}
    targets = {}
    manifests = {}
    if standard["schema_version"] == 1:
        target_evidence = {"status": "not_run", "sdk_status": "not_run", "reason": "legacy-test-targets-and-sdk-not-retained"}
    else:
        try:
            targets = verify_targets(directory, standard)
            target_evidence = {"status": "pass", "sdk_status": "pass"}
        except (KeyError, OSError, TypeError, ValueError) as exc:
            errors["targets"] = str(exc)
            target_evidence = {"status": "blocked", "sdk_status": "blocked"}
    try:
        manifests, fixture_errors = fixture_checks(directory, standard)
        if fixture_errors:
            errors["fixture_inventory"] = fixture_errors
    except (KeyError, OSError, TypeError, ValueError) as exc:
        errors["fixtures"] = str(exc)
    checks = gtest_checks(directory, standard, phase)
    stages = {}
    for name in ("fixture_build", "core", "runtime", "console", "fixture_replay"):
        try:
            row = standard["commands"][name]
            verified_artifact(row["log"], directory)
            code = row["exit_code"]
            stages[name] = "blocked" if code is None else "pass" if code == 0 else "fail"
        except (KeyError, OSError, TypeError, ValueError) as exc:
            errors[name] = str(exc)
            stages[name] = "blocked"
    proof = {"status": "not_run"}
    if isinstance(standard.get("fixtures"), dict) and standard["fixtures"].get("proof"):
        try:
            proof_path = verified_artifact(standard["fixtures"]["proof"], directory)
            report = read_json(proof_path)
            proof = {"status": "not_run" if report.get("status") == "not_run" else stages["fixture_replay"],
                     "record": artifact(proof_path, directory.parent), "obligations": report.get("proof"),
                     "qualification": report.get("qualification"), "solver_version": report.get("solver"),
                     "solver_sha256": report.get("solver_sha256")}
        except (KeyError, OSError, TypeError, ValueError) as exc:
            proof = {"status": "blocked", "reason": str(exc)}
    return {"status": status(*stages.values(), *(checks[name]["status"] for name in ("core", "runtime")),
                             "blocked" if errors else "pass"),
            "stages": stages, "errors": errors, "gtest": checks, "formal_replay": proof, "target_evidence": target_evidence,
            "report": artifact(directory / "standard-test.json", directory.parent),
            "targets": standard["targets"], "sdk": standard.get("sdk"), "fixtures": standard["fixtures"]}, targets, manifests


def selected_phases(phase):
    return ("unit", "product") if phase == "all" else (phase,)


def console_smoke(args, root, targets, tests):
    directory = root / "console-deployment"
    deployed = build(args, "Console", root, "build-console.log", directory)
    result = {"build": deployed, "status": "blocked"}
    if deployed["exit_code"] != 0:
        return result
    try:
        paths = [directory / name for name in ("VMProtectCon.exe", TEST_SDK)]
        result["artifacts"] = [artifact(path, root) for path in paths]
        smoke = command(paths[:1], directory, root, "console-deployment-smoke.log")
        usage = (root / smoke["log"]["uri"]).read_bytes()
        witnessed_console = next((row["sha256"] for row in tests["targets"] if row["project"] == "VMProtectCon"), None)
        same_console = bool("VMProtectCon" in targets and
                            result["artifacts"][0]["sha256"] == witnessed_console == sha256(targets["VMProtectCon"]))
        same_sdk = bool(TEST_SDK in targets and
                        result["artifacts"][1]["sha256"] == tests["sdk"]["sha256"] == sha256(targets[TEST_SDK]))
        matches = same_console and same_sdk
        result.update(smoke=smoke, same_binaries_as_test=matches,
                      same_console_as_test=same_console, same_sdk_as_test=same_sdk,
                      status="pass" if matches and smoke["exit_code"] == 1 and b"-rvm-report" in usage else "fail")
    except OSError as exc:
        result["reason"] = str(exc)
    return result


@contextmanager
def product_console(targets, expected_console, expected_sdk):
    with tempfile.TemporaryDirectory(prefix="regionvm-product-tools-") as folder:
        execution = Path(folder)
        console = copy_verified_binary(targets["VMProtectCon"], execution / TARGETS["VMProtectCon"], expected_console)
        sdk = copy_verified_binary(targets[TEST_SDK], execution / TEST_SDK, expected_sdk)
        copy_console_license(REPOSITORY / "bin" / "64" / "Debug", execution)
        yield console, sdk


def security_record(common):
    return {**common, "scope": "independent-security", "status": "not_run",
            "protocol_sha256": None, "corpus_commitment": None, "training_manifest_hash": None,
            "toolchain_hashes": None, "hidden_domain_ids": None, "capabilities": None, "arms": None,
            "allocation": None, "budgets": None, "tasks": [], "matching": None, "exclusion_reasons": [],
            "baseline_controls": None, "channel_calibrations": [], "effect_oracle_coverage": None,
            "point_estimates": None, "confidence_bounds": None, "rmst": None, "raw_refs": [], "decision": None,
            "limitations": ["This engineering run did not run an independent strength assessment."]}


def gate(identifier, result, reason, *records):
    return {"id": identifier, "status": result, "reason": reason, "evidence_refs": [row for row in records if row]}


def replay_arguments(argv):
    replay = [sys.executable, str(Path(__file__).resolve())]
    arguments = iter(argv)
    for item in arguments:
        if item == "--run-id":
            next(arguments)
        elif not item.startswith("--run-id="):
            replay.append(item)
    return replay


def run_identity(root):
    return {"schema_version": 1, "run_id": root.name,
            "git_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=REPOSITORY, text=True).strip(),
            "spec_sha256": sha256(REPOSITORY / SPEC)}


def engineering(args, root, argv):
    common = run_identity(root)
    source = [{"uri": path, "sha256": sha256(REPOSITORY / path)} for path in IMPLEMENTATION]
    standard_dir = root / "standard-test"
    commands = []
    tests = {"status": "blocked", "gtest": {}, "targets": [], "fixtures": None}
    targets, manifests = {}, {}
    requests = {"status": "not_run", "requests": []}
    deployment = {"status": "not_run"}
    product_binaries = None
    if os.name == "nt":
        commands.append(build(args, "Test", root, "build-test.log", standard_dir))
        try:
            tests, targets, manifests = standard_checks(standard_dir, args.phase)
        except (KeyError, OSError, TypeError, ValueError) as exc:
            tests["reason"] = str(exc)
        if commands[0]["exit_code"] != 0 and tests["status"] == "pass":
            tests.update(status="fail", reason="standard-test-exit-mismatch")
        if "product" in selected_phases(args.phase):
            if targets.get("VMProtectCon") and manifests.get("business"):
                expected_console = next(row["sha256"] for row in tests["targets"] if row["project"] == "VMProtectCon")
                expected_sdk = tests["sdk"]["sha256"]
                try:
                    with product_console(targets, expected_console, expected_sdk) as (console, sdk):
                        product_binaries = {"console": artifact(targets["VMProtectCon"], root), "sdk": artifact(targets[TEST_SDK], root)}
                        if (product_binaries["console"]["sha256"], product_binaries["sdk"]["sha256"]) != (expected_console, expected_sdk):
                            raise ValueError("The archived Console or SDK changed while preparing the product run")
                        requests = product_requests(root / "product", console, manifests["business"], args.product_observation_seconds,
                                                    tests.get("errors", {}).get("fixture_inventory", {}))
                        if sha256(console) != expected_console or sha256(sdk) != expected_sdk:
                            requests.update(status="fail", reason="tool-binary-changed-during-product-requests")
                except (OSError, ValueError) as exc:
                    requests = {"status": "blocked", "requests": [], "reason": "product-tools-or-requests-unavailable", "detail": str(exc)}
            else:
                requests = {"status": "blocked", "requests": [], "reason": "fresh Console or public business fixtures unavailable"}
        if args.phase == "all":
            deployment = console_smoke(args, root, targets, tests)
            commands.append(deployment["build"])
            if "smoke" in deployment:
                commands.append(deployment["smoke"])
    else:
        tests["reason"] = "The selected engineering acceptance requires the Windows Debug x64 build."

    suites = {name: tests["gtest"].get(name, {"status": "blocked"}) for name in selected_phases(args.phase)}
    outcomes = [tests["status"], *(row["status"] for row in suites.values())]
    if "product" in suites:
        outcomes.append(requests["status"])
    if args.phase == "all":
        outcomes.append(deployment["status"])
        outcomes.append("pass" if tests.get("formal_replay", {}).get("status") == "pass" else "blocked")
        seed = requests.get("seed_replay", {})
        outcomes.append("pass" if seed.get("random_to_fixed") == seed.get("worker_count_variation") == "pass" else "blocked")
    result = status(*outcomes)
    code = {"pass": 0, "fail": 1, "blocked": 3, "not_run": 3}[result]
    full_rows = requests["requests"]
    positives = [row for row in full_rows if "format" in row and row.get("expected_rejection") is None]
    bad = [row for row in full_rows if row.get("acceptance_status", row["status"]) != "pass"]
    phases = {"standard_test": tests["status"], **{name: row["status"] for name, row in suites.items()}}
    if "product" in suites:
        phases["ordinary_product_requests"] = requests.get("request_status", requests["status"])
        phases["seed_replay"] = requests.get("seed_replay", {}).get("status", "blocked")
        phases.update({row["kind"]: row["status"] for row in requests.get("mechanisms", [])})
    if args.phase == "all":
        phases["console_deployment"] = deployment["status"]
        phases["formal_fixture_replay"] = tests.get("formal_replay", {}).get("status", "not_run")
        phases["random_to_fixed_seed"] = seed.get("random_to_fixed", "not_run")
        phases["worker_count_seed_invariance"] = seed.get("worker_count_variation", "not_run")
    product_report_path = root / "product" / "requests.json"
    product_report = artifact(product_report_path, root) if product_report_path.is_file() else None
    integrated = [phases[name] for name in phases if name in ("ordinary_product_requests", "seed_replay") or
                  name in {row["kind"] for row in requests.get("mechanisms", [])}]
    gates = [
        gate("implementation", result if args.phase == "all" else "blocked",
             "The engineering checks report the measured suite and product requirements.", tests.get("report"), product_report),
        gate("build", "pass" if targets else "blocked", "Debug x64 outputs are checked against the standard build manifest.",
             tests.get("report"), commands[0]["log"] if commands else None),
        gate("function", status(*(row["status"] for row in suites.values())), "Registered GTest XML requirements.",
             *(row.get("xml") for row in suites.values())),
        gate("integration", status(*integrated) if integrated else "not_run",
             "Ordinary CLI, publication, native execution and required mechanism evidence.", product_report),
        gate("regression", tests["status"], "Standard Test suites and fixture replay.", tests.get("report")),
        gate("evidence", "pass" if tests.get("report") and not tests.get("errors") else "blocked",
             "Validated fixture identities, command logs and XML from this run.", tests.get("report"), product_report),
    ]
    replay_argv = replay_arguments(argv)
    evidence = {
        **common, "task_id": "M8.1" if args.phase == "all" else "M6.3",
        "task_state": ("Completed" if result == "pass" and args.phase == "all" else
                       "Blocked" if result in ("blocked", "not_run") else "In Progress"),
        "maturity": "Functional" if result == "pass" and args.phase == "all" else "Bootstrap",
        "status": result, "exit_code": code, "phase": args.phase, "requirements": phases,
        "implementation_paths": source, "config": {"configuration": "Debug", "platform": "x64"},
        "environment": {"os": platform.platform(), "python": sys.version, "checkout": str(REPOSITORY),
                        "host_make_test": "na" if os.name == "nt" else "not_run"},
        "tool_versions": {"python": sys.version, "solver": tests.get("formal_replay", {}).get("solver_version")},
        "commands": commands,
        "build_targets": [{**row, "target_path": (standard_dir.relative_to(root) / row["target_path"]).as_posix()}
                          if not Path(row["target_path"]).is_absolute() else row for row in tests["targets"]],
        "product_binaries": product_binaries,
        "input_pe_sha256": sorted({row["inputs"]["image"]["sha256"] for row in full_rows if row.get("inputs")}) or None,
        "product_pe_sha256": sorted({row["output_after"]["artifact"]["sha256"] for row in full_rows if row.get("outcome") == "published"}) or None,
        "proof": tests.get("formal_replay"), "gates": gates, "replay_argv": replay_argv,
        "unverified": [name for name, value in phases.items() if value != "pass"],
        "first_counterexample_ref": next((row.get("request_coverage", {}).get("evidence") for row in bad
                                          if row["status"] == "fail" and row.get("request_coverage")),
                                         next((row["xml"] for row in suites.values() if row["status"] == "fail"), None)),
        "standard_test": tests, "console_deployment": deployment,
    }
    coverage = {
        **common, "scope": "engineering", "requested_profile": "max" if "product" in suites else None,
        "actual_profile": "max" if positives and requests["status"] == "pass" else None,
        "build_seed": None, "product_pe_sha256": evidence["product_pe_sha256"], "fixture": tests["fixtures"],
        "protected_targets": [row["name"] for row in positives if row.get("outcome") == "published"],
        "regions": [{**item, "case_id": row["name"], "build_run_id": row["request_coverage"]["build_run_id"]}
                    for row in full_rows for item in row.get("request_coverage", {}).get("records", [])],
        "denominator": {
            "requested": len(positives) if "product" in suites and full_rows else None,
            "eligible": None, "selected": None,
            "materialized": sum(row.get("publication_status") == "published" for row in positives) if full_rows else None,
            "executed": sum(row.get("native_execution_status") in ("pass", "fail") for row in positives) if full_rows else None,
        },
        "effect_counts": {"expected": None, "observed": None}, "cases": full_rows,
        "mechanisms": requests.get("mechanisms", []), "unmatched": [row["name"] for row in bad], "exclusions": [],
        "gtest": suites, "seed_replay": requests.get("seed_replay"), "product_status": requests["status"],
        "ordinary_requests_status": requests.get("request_status"),
        "product_registry": requests.get("registry"),
    }
    write_json(root / "evidence.json", evidence)
    write_json(root / "coverage.json", coverage)
    write_json(root / "security-report.json", security_record(common))
    write_json(root / "replay.json", {**common, "scope": "local-replay", "argv": replay_argv,
                                     "observed_argv": [sys.executable, str(Path(__file__).resolve()), *argv]})
    print(f"RegionVM {args.phase}: {result} (exit {code})", flush=True)
    return code


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--phase", choices=("unit", "product", "all", "security"), default="all")
    parser.add_argument("--action", choices=("prepare", "collect", "score"))
    parser.add_argument("--protocol", type=Path)
    parser.add_argument("--protocol-sha256", help="Expected identity of the protocol bytes for a replay.")
    parser.add_argument("--submissions", type=Path)
    parser.add_argument("--submissions-sha256", help="Expected submission manifest SHA-256 when replaying collection.")
    parser.add_argument("--custody-record", type=Path, help="An existing independently protected record of custody hashes.")
    parser.add_argument("--run-id", type=run_id)
    parser.add_argument("--out-root", type=Path, default=REPOSITORY / "tmp" / "regionvm")
    parser.add_argument("--libffi-directory", type=Path)
    parser.add_argument("--regionvm-solver", type=Path, help="Path to the repository-pinned Z3 executable.")
    parser.add_argument("--product-observation-seconds", type=positive_seconds, default=3600)
    argv = list(sys.argv[1:] if argv is None else argv)
    args = parser.parse_args(argv)
    security = args.phase == "security"
    if security:
        if not args.action:
            parser.error("--phase security requires --action")
        if (args.action == "prepare") != (args.protocol is not None):
            parser.error("--action prepare requires --protocol, which is only used by prepare")
        if args.protocol_sha256 is not None and (args.action != "prepare" or
                                                not re.fullmatch(r"[0-9a-f]{64}", args.protocol_sha256)):
            parser.error("--protocol-sha256 requires prepare and a lowercase SHA-256 digest")
        if args.submissions is not None and args.action != "collect":
            parser.error("--submissions is only used by collect")
        if args.custody_record is not None and args.action != "collect":
            parser.error("--custody-record is only used by collect")
        if args.submissions_sha256 is not None and (args.action != "collect" or args.submissions is None or
                                                   not re.fullmatch(r"[0-9a-f]{64}", args.submissions_sha256)):
            parser.error("--submissions-sha256 requires collect, a submissions directory and a lowercase SHA-256 digest")
        if args.action != "prepare":
            if not args.run_id:
                parser.error(f"--action {args.action} requires an existing --run-id")
            if args.action == "collect":
                from security_collect import collect

                root = args.out_root.resolve() / args.run_id
                common = run_identity(root)
                submissions = args.submissions.resolve() if args.submissions is not None else None
                custody = args.custody_record.absolute() if args.custody_record is not None else None
                return collect(root, submissions, REPOSITORY, common, security_record(common), replay_arguments(argv)[:2],
                               args.submissions_sha256, custody)
            print(json.dumps({"phase": "security", "action": args.action, "run_id": args.run_id,
                              "status": "not_run", "reason": "action-not-implemented", "exit_code": 3}))
            return 3
    else:
        if (args.action or args.protocol is not None or args.protocol_sha256 is not None or
                args.submissions is not None or args.submissions_sha256 is not None or args.custody_record is not None):
            parser.error("Protocol and submission options require --phase security")
        explicit_libffi = args.libffi_directory is not None
        args.libffi_directory = (args.libffi_directory or REPOSITORY / ".deps" / "libffi").resolve()
        if explicit_libffi and not all((args.libffi_directory / name).is_file() for name in ("include/ffi.h", "debug/lib/ffi.lib")):
            parser.error("libffi must contain include/ffi.h and debug/lib/ffi.lib")
        if args.regionvm_solver:
            args.regionvm_solver = args.regionvm_solver.resolve()
            if not args.regionvm_solver.is_file():
                parser.error("solver must name an existing executable")
    prefix = "security" if security else "engineering"
    name = args.run_id or f"{prefix}-{uuid4().hex}"
    root = args.out_root.resolve() / name
    try:
        root.mkdir(parents=True)
    except OSError as exc:
        parser.error(f"cannot create new acceptance run directory: {exc}")
    print(f"RegionVM {prefix} run {name} at {root}", flush=True)
    if security:
        from security_prepare import prepare_protocol

        common = run_identity(root)
        return prepare_protocol(args.protocol, root, REPOSITORY, common, security_record(common), replay_arguments(argv),
                                args.protocol_sha256)
    return engineering(args, root, argv)


if __name__ == "__main__":
    raise SystemExit(main())
