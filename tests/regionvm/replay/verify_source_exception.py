"""Compare actual C exception behavior with the ordinary reviewed source replay."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fixtures" / "source-ownership"))
from build_source_exception import MANIFEST, build
from run_fixture import command, identity, require


REFERENCE = "source-exception-reference"
UNSUPPORTED = "unmodeled-source-exception-transfer"


def repro(argv, cwd, stdin):
    return {"argv": list(map(str, argv)), "cwd": str(cwd), "stdin": stdin}


def observation(field, expected, received, rva, image):
    return {"field": field, "expected": expected, "received": received,
            "source": {"rva": rva, "image_sha256": image["sha256"]}}


def compare_events(native, reference, returned, image):
    for index in range(max(len(native["faults"]), len(reference["faults"]))):
        expected = native["faults"][index] if index < len(native["faults"]) else None
        received = reference["faults"][index] if index < len(reference["faults"]) else None
        if expected != received:
            return observation(f"faults[{index}]", expected, received, (expected or received)["rva"], image)
    if native["return"] != reference["return"]:
        return observation("return", native["return"], reference["return"], returned, image)
    return None


def replay_events(row, case, manifest):
    require(row["entry_rva"] == case["input"]["entry_rva"] and row["caller_sha256"] == manifest["caller"]["sha256"],
            "Reference returned a different original input or entry")
    require(len(row["replay_imports"]) == 1 and row["replay_imports"][0]["image_sha256"] == manifest["callee"]["sha256"],
            "Reference did not bind the actual imported DLL")
    call, = (effect for effect in row["effects"] if "callback" in effect)
    require(call["rva"] == manifest["call_site"]["rva"], "Reference did not call through the original IAT site")
    faults = []
    fault = call["callback"].get("fault")
    caught = row.get("caught_faults", [])
    if fault:
        require(len(caught) == 1 and (fault["rva"], call["rva"]) == (caught[0]["rva"], caught[0]["caller_call_rva"]) and
                fault["image_sha256"] == caught[0]["image_sha256"] == manifest["caller"]["sha256"],
                "Reference did not connect the callback fault to its original caller")
        faults.append({"rva": fault["rva"], "code": int(fault["exception_code"], 16)})
    else:
        require(not caught, "Reference reported a caught fault without the original callback fault")
    rax = row["rax"]
    require(int(rax["defined_mask"], 16) & 0xffffffff == 0xffffffff, "Reference C return has undefined bits")
    raw = int(rax["value"], 16) & 0xffffffff
    returned = int.from_bytes(raw.to_bytes(4, "little"), "little", signed=True)
    return {"return": returned, "faults": faults}, call, caught


def run_case(executable, output, work, name, manifest, commands, mutation):
    case = manifest["cases"][name]
    project = output / manifest["projects"][case["project"]]["file"]
    entry = case["input"]["entry_rva"]
    divisor = case["input"]["divisor"]
    source_divisor = 7 if mutation and name == "normal" else divisor
    stdin = f"{entry:x} {source_divisor:x}\n"
    native_stdin = f"{entry:x} {divisor:x}\n"
    reports = work / f"{name}-reports"
    args = [executable, "--reviewed", project, reports, "callback"]
    environment = ({"kind": "reviewed-original-callback", "input_dll": manifest["caller"], "callee_dll": manifest["callee"],
                    "interface_evidence": manifest["interface_evidence"], "original_import_rva": manifest["call_site"]["rva"]}
                   if case["project"] == "reviewed" else {"kind": "original-language-filter"})
    log = work / f"{name}-reference.log"
    record = {"case": name, "native_input": native_stdin, "native": case["native"], "environment": environment,
              "replay": repro(args, output, stdin), "first_difference": None}
    try:
        completed = command(args, output, log, commands, expected_exit=None, stdin=stdin.encode("ascii"))
        record["log"] = {"path": log.relative_to(output).as_posix(), **identity(log)}
        record["exit_code"] = completed.returncode
        evidence, = reports.glob("*/evidence.json")
        core = json.loads(evidence.read_bytes())
        record["core_evidence"] = {"path": evidence.relative_to(output).as_posix(), **identity(evidence)}
        require(core["input_pe_sha256"] == manifest["caller"]["sha256"], "Core reported a different source DLL")
        if completed.returncode == 3 and core["stage"] == "source-analysis" and core["reason"] == UNSUPPORTED:
            diagnostic = core["diagnostic_source"]
            require(not completed.stdout and diagnostic["region_id"] == "c-exception" and diagnostic["source_rva"] is not None,
                    "The unmodeled source filter lacks an exact diagnostic")
            if case["project"] == "filtered":
                require("proved constant execute-handler result" in core["detail"], "The original nonconstant filter was not diagnosed")
            record["source_diagnostic"] = {"stage": core["stage"], "reason": core["reason"], "detail": core["detail"],
                                           "rva": diagnostic["source_rva"]}
            record["status"] = "unmodeled"
            return record
        require(completed.returncode == 0 and not completed.stderr and core["status"] == "analyzed",
                f"Unexpected reviewed tool exit {completed.returncode}: {completed.stderr.decode(errors='replace').strip()}")
        row = json.loads(completed.stdout)
        if case["project"] != "reviewed":
            record["first_difference"] = observation("source_disposition", "unmodeled", "executed", entry, manifest["caller"])
            record["status"] = "difference"
            return record
        reference, call, caught = replay_events(row, case, manifest)
        environment["replay_imports"] = row["replay_imports"]
        environment["callback_arguments"] = call["callback"]["arguments"]
        environment["callback_reply"] = {"result": call["callback"]["result"], "fault": call["callback"].get("fault")}
        if caught:
            record["caught"] = caught
        record["reference"] = reference
        difference = compare_events(case["native"], reference, manifest["return_site"]["rva"], manifest["caller"])
        if difference:
            effects = row["effects"]
            if difference["field"].startswith("faults["):
                effects = effects[:effects.index(call) + 1]
            record["first_difference"] = {**difference, "reference_effect_prefix": effects}
        record["status"] = "difference" if difference else "match"
    except (KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError) as failure:
        record["status"] = "tool-failure"
        record["diagnostic"] = str(failure)
    return record


def replay(output, executable, mutation):
    manifest_file = output / MANIFEST
    manifest = json.loads(manifest_file.read_bytes())
    require(manifest["case_order"] == ["normal", "caught", "unsupported-filter"] and
            set(manifest["cases"]) == set(manifest["case_order"]), "Missing or unexpected C exception cases")
    for artifact in (*manifest["files"], *manifest["projects"].values(), *manifest["interface_evidence"],
                     *(case["native_log"] for case in manifest["cases"].values())):
        require(identity(output / artifact["file"]) == artifact, f"Original C exception artifact changed: {artifact['file']}")
    suffix = "-input-control" if mutation else ""
    work = Path(tempfile.mkdtemp(prefix="reference-runs" + suffix + "-", dir=output))
    commands = []
    names = ("normal",) if mutation else manifest["case_order"]
    cases = [run_case(executable, output, work, name, manifest, commands, mutation) for name in names]
    if mutation:
        passed = len(cases) == 1 and cases[0]["status"] == "difference" and cases[0]["first_difference"]["field"] == "return"
    else:
        passed = all(case["status"] == ("unmodeled" if case["case"] == "unsupported-filter" else "match") for case in cases)
    first = next((case["case"] for case in cases if case["first_difference"]), None)
    reference_identity = identity(executable) if executable.is_file() else None
    report = {"profile": "Debug x64", "manifest": identity(manifest_file), "reference": reference_identity,
              "control": "change-normal-divisor-from-4-to-7" if mutation else None, "cases": cases,
              "commands": commands, "first_difference_case": first, "matches": passed and not mutation, "passed": passed}
    (output / f"{REFERENCE}{suffix}.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("RegionVM original C EH: " + ", ".join(f"{case['case']}={case['status']}" for case in cases))
    return int(not passed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--build", action="store_true")
    mode.add_argument("--replay", type=Path)
    parser.add_argument("--input-control", action="store_true")
    args = parser.parse_args()
    if args.input_control and not args.replay:
        parser.error("--input-control requires --replay")
    if args.build:
        build(args.output.resolve())
        return 0
    return replay(args.output.resolve(), args.replay.resolve(), args.input_control)


if __name__ == "__main__":
    raise SystemExit(main())
