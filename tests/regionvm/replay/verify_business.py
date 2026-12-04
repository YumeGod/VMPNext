"""Replay the independently observed business, control and reviewed external calls from both native PE formats."""

import argparse
import hashlib
import json
import shutil
import subprocess
from pathlib import Path

from verify_call_frames import compare as verify_call_frames


ROUTINES = {"circuit": "FixtureCircuit", "diamond": "FixtureDiamond", "private": "FixturePrivateObject"}
MEMBERS = ["FixtureControl", "FixtureControlAlternate", "FixtureControlHelper", "FixtureControlRecursive",
           "FixtureMini", "FixtureMiniFold", *ROUTINES.values()]
MINI_FAULT = "mini-actual-read-fault"
WORD_MASK = (1 << 64) - 1
BOUNDARY = {
    "mini": ("minimum-loop-and-effects", "FixtureMini", "FixtureMiniFinalize"),
    "batch": ("c07-record-stream", "FixtureProcessBatch", "FixturePostLedger"),
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def frozen_file(directory, identity):
    path = directory / identity["file"]
    if path.stat().st_size != identity["bytes"] or digest(path) != identity["sha256"]:
        raise ValueError(f"The business fixture differs from its frozen manifest: {path.name}")
    return path


def number(value):
    return int(value, 0) if isinstance(value, str) else value


def call_frame_capability(native, build):
    version = native.get("format_version")
    if version not in (1, 2) or version != build.get("format_version", 1):
        raise ValueError("The native business and build format versions do not agree")
    if native.get("profile") != "Debug x64" or native["profile"] != build.get("profile") or native.get("inputs") != {
            name: record["input"] for name, record in build["artifacts"].items()}:
        raise ValueError("The native business artifacts do not match the original Debug x64 build")
    if version == 1:
        if "call_frames" in native or "call_frames" in build or any(
                row["file"] in ("call_frames.asm", "call_frames_driver.cpp", "call_frames_model.py")
                for row in native["frozen_source_inputs"]):
            raise ValueError("Legacy business evidence contains private call frame artifacts")
        return False
    probe, artifacts = native.get("call_frames"), build.get("call_frames")
    if not isinstance(probe, dict) or not {"artifacts", "contract", "oracles", "cases"} <= probe.keys() or not isinstance(artifacts, dict):
        raise ValueError("Business evidence version 2 requires native and build private call frame records")
    if set(artifacts) != {"exe", "dll"} or probe["artifacts"] != artifacts:
        raise ValueError("The native private call frame artifacts differ from the recorded build")
    return True


def request(case):
    mode = case["command"]["argv"][1]
    values = list(map(number, case["args"]))
    if case["id"] == MINI_FAULT:
        a, b, count, cell, *_ = values
        data = cell.to_bytes(4, "little").hex() + "00" * 12
        output = number(case["actual"]["dll"]["returned"]).to_bytes(8, "little").hex() + "00" * 16
        return f"{MINI_FAULT} FixtureMini {a:x} {b:x} {count:x} 6000 mini-na {data} 202 {output}"
    if mode == "control":
        alternate = values.pop(0)
        entry = "FixtureControlAlternate" if alternate else "FixtureControl"
    else:
        entry = ROUTINES[mode]
    values += [0] * (4 - len(values))
    return f"{case['id']} {entry} {' '.join(f'{value:x}' for value in values)} rw+rax-mask {'00'*16} 202 {'00'*24}"


def verify_trace(case, symbols, effects):
    expected = case["expected_details"]
    mode = case["command"]["argv"][1]
    if mode == "control":
        callers = {symbols["FixtureControlCallA"]: "private-site-a", symbols["FixtureControlCallB"]: "private-site-b"}
        entries = [callers[rva] for rva, _, effect, width, *_ in effects if rva in callers and effect == 1 and width == 64]
        recursion_rva = symbols["FixtureControlRecursionCall"]
        recursive_slots = [address for rva, _, effect, width, address, *_ in effects
                           if rva == recursion_rva and effect == 1 and width == 64]
        expected_entries = [edge for edge in expected if edge in callers.values()]
        # Four saved outer registers and three calls lead to the first recursive slot.
        first_outer_slot = 0x8000 - 4 * 8 - 0x28 - 8
        stride = 0x28 + 8
        expected_recursive_slots = [first_outer_slot - level * stride for _ in expected_entries for level in (2, 3)]
        depths_match = recursive_slots == expected_recursive_slots
        return {"source_private_sites": entries, "expected_private_sites": expected_entries,
                "source_recursive_return_slots": recursive_slots, "expected_recursive_return_slots": expected_recursive_slots,
                "matches": entries == expected_entries and depths_match}
    if mode == "private":
        markers = {symbols[f"FixturePrivateStore{bits}"] for bits in (8, 16, 32, 64)}
        stores = [(rva, width, address) for rva, _, effect, width, address, *_ in effects if rva in markers and effect == 1]
        expected_stores = []
        if expected["valid"]:
            width = 8 * expected["width"]
            expected_stores = [(symbols[f"FixturePrivateStore{width}"], width, 0x8000 - 0x28 + expected["offset"])]
        return {"source_stack_stores": stores, "expected_stack_stores": expected_stores, "matches": stores == expected_stores}
    return {"matches": True}


def run_format(kind, args, native, build, selected):
    original = args.manifest.parent.resolve()
    output = args.output.resolve() / kind
    output.mkdir(parents=True, exist_ok=True)
    image_info = build["artifacts"][kind]
    image = output / image_info["input"]["file"]
    map_file = image.with_suffix(".map")
    shutil.copy2(frozen_file(original, image_info["input"]), image)
    shutil.copy2(frozen_file(original, image_info["map"]), map_file)
    completed = subprocess.run([args.replay.resolve(), image, *MEMBERS],
                               input="\n".join(map(request, selected)) + "\n", capture_output=True, text=True, timeout=120)
    (output / "reference-trace.log").write_text(completed.stdout + completed.stderr, encoding="utf-8")
    if completed.returncode:
        raise RuntimeError(f"The {kind} business reference stopped with code {completed.returncode}")
    results = {line.split()[0]: line for line in completed.stdout.splitlines()}
    if len(results) != len(selected):
        raise ValueError(f"The {kind} business reference omitted a case")
    rows = []
    for case in selected:
        record, *trace = results[case["id"]].split(" | ")
        fields = record.split()
        _, status, pc, output_value, _, _, first_slot, first_slot_mask, *_ = fields
        expected = number(case["actual"][kind]["returned"])
        effects = [tuple(int(field, 16) for field in event.split(":")) for event in trace]
        symbols = native["oracles"][kind]["symbols"]
        if case["id"] == MINI_FAULT:
            fault_rva = int(pc, 16)
            fault_site = symbols["FixtureMiniLoad32"]
            actual = case["actual"][kind]
            last = effects[-1]
            matches_fault = (status == "read" and fault_rva == fault_site and actual["exception_code"] == "0xc0000005" and
                             actual["exception_access"] == 0 and actual["calls"] == 0 and
                             last[0] == fault_site and last[2:6] == (0, 32, 0x6000, 1))
            detail = {"source_fault_rva": fault_rva, "original_load_rva": fault_site, "source_access": status,
                      "native_exception": actual["exception_code"], "native_calls": actual["calls"],
                      "matches": matches_fault}
            result = int(first_slot, 16)
            source_mask = int(first_slot_mask, 16)
            matches = matches_fault
        else:
            label, _, mask = fields[-1].partition("=")
            if label != "rax-mask":
                raise ValueError(f"The {kind} business reference omitted the RAX defined mask for {case['id']}")
            result = int(output_value, 16)
            source_mask = int(mask, 16)
            detail = verify_trace(case, symbols, effects)
            matches = status == "none" and detail["matches"]
        rows.append({"case": case["id"], "native": hex(expected), "source": hex(result), "source_trace": detail,
                     "required_defined_mask": hex(WORD_MASK), "source_defined_mask": hex(source_mask),
                     "match": matches and result == expected and (source_mask & WORD_MASK) == WORD_MASK})
    return {"input_sha256": digest(image), "map_sha256": digest(map_file), "cases": rows}


def reviewed_project(args, kind, project_id):
    folder = args.manifest.parent.resolve()
    native = json.loads(args.manifest.read_bytes())
    registry = frozen_file(folder / "ordinary", native["ordinary_project_registry"])
    projects = json.loads(registry.read_bytes())["projects"]
    row = next(row for row in projects if row["format"] == kind and row["id"] == project_id)
    path = folder / row["project"]
    if digest(path) != row["project_sha256"]:
        raise ValueError(f"The reviewed project differs from its frozen manifest: {project_id}")
    return path


def verify_external_trace(case, actual, observed, source_rva):
    trace = observed["reference_calls"]
    mode = case["command"]["argv"][1]
    expected_calls = actual["calls"] if mode == "mini" else sum(
        event >> 28 == 1 for event in actual["events"]
    )
    arguments_match = all(
        len(call) == (6 if mode == "mini" else 7) and call[0] == source_rva and call[1] % 16 == 8 for call in trace
    )
    if mode == "mini" and trace:
        packed_returns = [actual["returned"]]
        if actual["reentries"]:
            packed_returns.append(actual["nested_result"])
        expected_arguments = [
            (((number(packed) >> 32) - 0x23) & 0xFFFFFFFF, (number(packed) & 0xFFFFFFFF) ^ 0xA5)
            for packed in packed_returns
        ]
        arguments_match = arguments_match and [tuple(call[2:4]) for call in trace] == expected_arguments
        arguments_match = arguments_match and all(call[4:] == trace[0][4:] for call in trace)
    if mode == "batch":
        expected_scores = [event & 0xFFFF for event in actual["events"] if event >> 28 == 1]
        arguments_match = arguments_match and [call[4] & 0xFFFF for call in trace] == expected_scores
        arguments_match = arguments_match and all(call[6] & 1 for call in trace)
    return {
        "calls": trace, "expected_calls": expected_calls,
        "callback_activations": observed["reference_callback_activations"],
        "matches": len(trace) == expected_calls and arguments_match and observed["reference_callback_activations"] == actual["reentries"],
    }


def run_reviewed(kind, args, native, selected):
    oracle = native["oracles"][kind]
    rows = []
    for mode, (project_id, symbol, target) in BOUNDARY.items():
        cases = [case for case in selected if case["command"]["argv"][1] == mode]
        if not cases:
            raise ValueError(f"The native business manifest omitted the {mode} cases")
        location = args.output.resolve() / kind / mode
        location.mkdir()
        project = reviewed_project(args, kind, project_id)
        source_rva = next(row["instruction"]["rva"] for row in oracle["original_ledger_import_calls"]
                          if row["target"] == target)
        requests = [f"{case['id']} {oracle['symbols'][symbol]} " + " ".join(str(number(value))
                    for value in case["command"]["argv"][2:]) for case in cases]
        completed = subprocess.run([args.replay.resolve(), "--reviewed", project, location / "reports", "business-" + mode],
                                   input="\n".join(requests) + "\n", capture_output=True, text=True, timeout=120)
        (location / "reference-trace.log").write_text(completed.stdout + completed.stderr, encoding="utf-8")
        if completed.returncode:
            raise RuntimeError(f"The {kind} {mode} reference stopped with code {completed.returncode}: {completed.stderr.strip()}")
        records = list((location / "reports").glob("*/call-binding.json"))
        if len(records) != 1:
            raise ValueError(f"The {kind} {mode} reference did not retain one original binding record")
        contracts = json.loads(records[0].read_bytes())["verified_contracts"]
        if len(contracts) != 1 or contracts[0]["id"] != "business-ledger/" + target or contracts[0]["callback_argument"] != 3 or \
                not contracts[0]["compiler_pdb_sha256"] or not contracts[0]["callback_pdb_sha256"]:
            raise ValueError(f"The {kind} {mode} reference did not bind the reviewed original fourth argument")
        observed = dict(line.split(" ", 1) for line in completed.stdout.splitlines())
        if set(observed) != {case["id"] for case in cases} or len(completed.stdout.splitlines()) != len(cases):
            raise ValueError(f"The {kind} {mode} reference omitted or repeated a case")
        for case in cases:
            actual = {key: value for key, value in case["actual"][kind].items() if key != "thread_id"}
            replay = json.loads(observed[case["id"]])
            trace = verify_external_trace(case, actual, replay, source_rva)
            result = {key: value for key, value in replay.items() if not key.startswith("reference_")}
            rows.append({"case": case["id"], "native": actual, "source": result, "source_trace": trace,
                         "contract": contracts[0], "match": result == actual and trace["matches"]})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    native = json.loads(args.manifest.read_bytes())
    build_path = frozen_file(args.manifest.parent, native["build"])
    build = json.loads(build_path.read_bytes())
    call_frames_available = call_frame_capability(native, build)
    allowed = {*ROUTINES, "control"}
    selected = [case for case in native["cases"] if case["command"]["argv"][1] in allowed or case["id"] == MINI_FAULT]
    boundaries = [case for case in native["cases"] if case not in selected]
    if any(case["command"]["argv"][1] not in BOUNDARY for case in boundaries):
        raise ValueError("The native business manifest has an unrecognized reference case")
    results = {kind: run_format(kind, args, native, build, selected) for kind in ("exe", "dll")}
    for kind, result in results.items():
        result["cases"].extend(run_reviewed(kind, args, native, boundaries))
    rows = [row for image in results.values() for row in image["cases"]]
    frames = verify_call_frames(args.replay, args.output, native, build, args.manifest.parent.resolve()) if call_frames_available else {}
    frame_rows = [row for image in frames.values() for row in image["cases"]]
    frame_status = ("pass" if all(row["match"] for row in frame_rows) else "fail") if call_frames_available else "not_run"
    frames["status"] = frame_status
    if not call_frames_available:
        frames["reason"] = "legacy-business-manifest-without-private-call-frames"
    matches = all(row["match"] for row in rows) and frame_status != "fail"
    report = {"profile": "Debug x64", "native_manifest_sha256": digest(args.manifest),
              "reference_sha256": digest(args.replay), "images": results, "private_call_frames": frames, "matches": matches}
    (args.output / "business-reference.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"RegionVM dual-format native business observations {sum(row['match'] for row in rows)}/{len(rows)}")
    if call_frames_available:
        print(f"RegionVM native/source private call frames {sum(row['match'] for row in frame_rows)}/{len(frame_rows)}")
    else:
        print("RegionVM native/source private call frames not_run (legacy business manifest)")
    return int(not matches)


if __name__ == "__main__":
    raise SystemExit(main())
