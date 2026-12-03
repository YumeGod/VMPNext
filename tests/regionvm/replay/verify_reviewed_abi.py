"""Replay only ABI effects verified by ordinary Core and compare original native observations."""

import argparse
import hashlib
import json
import subprocess
from pathlib import Path


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def invoke(executable, projects, output, project, mode, inputs):
    reports = output / f"{mode}-core"
    reports.mkdir(parents=True, exist_ok=True)
    selection = projects / project
    command = [executable, "--reviewed", selection, reports, mode]
    completed = subprocess.run(command, input="\n".join(f"{value & 0xffffffff:x}" for value in inputs) + "\n",
                               capture_output=True, text=True, timeout=120)
    log = output / f"{mode}-source.log"
    log.write_text(completed.stdout + completed.stderr, encoding="utf-8")
    if completed.returncode:
        raise RuntimeError(f"Reviewed {mode} replay failed with status {completed.returncode}, see {log}")
    observed = [line.split() for line in completed.stdout.splitlines()]
    if len(observed) != len(inputs):
        raise ValueError(f"Reviewed {mode} did not execute all requested samples")
    bindings = sorted(reports.glob("*/call-binding.json"), key=lambda path: path.stat().st_mtime_ns)
    if not bindings:
        raise ValueError(f"Ordinary Core did not record the {mode} ABI bindings")
    binding = bindings[-1]
    plan = json.loads(binding.read_bytes())
    if not plan["callee_signatures_verified"] or len(plan["verified_contracts"]) != 1:
        raise ValueError(f"Ordinary Core did not verify one applicable contract for {mode}")
    receipt = {"case_mode": mode, "project_sha256": digest(selection), "input_sha256": plan["input_sha256"],
               "callee_sha256": plan["verified_contracts"][0]["callee_sha256"],
               "core_binding_ref": binding.relative_to(output).as_posix(), "core_binding_sha256": digest(binding),
               "source_trace_ref": log.name, "source_trace_sha256": digest(log),
               "contract": plan["verified_contracts"][0]["id"]}
    return observed, receipt


def borrow_case(observed, expected):
    values = list(map(lambda text: int(text, 16), observed[:16]))
    _, outer, _, calls, callbacks, depth, fault, _, _, inner, callback_counter, depth_after, frame_a, frame_b, checkpoint_a, checkpoint_b = values
    result = {"outer_bytes": outer.to_bytes(4, "little").hex(), "inner_bytes": inner.to_bytes(4, "little").hex(),
              "callback_count": callback_counter, "depth_after": depth_after}
    expected_order = ["external-enter", "callback-enter", "external-enter", "callback-enter", "callback-exit",
                      "external-exit", "callback-exit", "external-exit"]
    distinct_windows = frame_a + 4 <= frame_b or frame_b + 4 <= frame_a
    matched = (result == expected and not fault and calls == callbacks == 2 and depth == 3 and distinct_windows and
               observed[16:] == expected_order)
    return {"case": "recursive-stack-borrow", "native": expected, "reference": result, "matched": matched,
            "independent_activations": distinct_windows, "source_checkpoint_bytes": [
                checkpoint_a.to_bytes(4, "little").hex(), checkpoint_b.to_bytes(4, "little").hex()],
            "source_events": observed[16:]}


def caller_cases(observed, expected):
    cases = []
    for result, native in zip(observed, expected, strict=True):
        _, returned, cell, calls, callbacks, depth, fault, _, _ = map(lambda text: int(text, 16), result[:9])
        values = {"input": native["input"], "cell_after": cell, "returned": returned, "before": result[9],
                  "after": result[10], "write_range": [4, 8]}
        order = ["external-enter", "callback-enter", "callback-exit", "external-exit"]
        valid = values == native and calls == callbacks == 1 and depth == 2 and not fault and result[11:] == order
        cases.append({"case": f"caller-storage-{native['input']}", "native": native, "reference": values,
                      "matched": valid, "source_events": result[11:]})
    return cases


def fault_case(observed, expected):
    _, _, committed, calls, callbacks, depth, code, rva, address = map(lambda text: int(text, 16), observed[:9])
    values = {"code": hex(code), "written": hex(committed), "fault_rva": rva, "target_of_read_matched_owned_noaccess_page": address == 0x6100}
    native = {field: expected[field] for field in values}
    order = ["external-enter", "external-write", "external-fault"]
    valid = values == native and calls == 1 and not callbacks and depth == 1 and observed[9:] == order
    return {"case": "external-write-before-fault", "native": native, "reference": values, "matched": valid,
            "source_events": observed[9:]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--projects", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_bytes())
    native = manifest["native_abi"]["native_behavior"]
    args.output.mkdir(parents=True, exist_ok=True)
    rows, bindings = [], []
    scenarios = [
        ("borrow-compatible.vmp", "borrow", [0x01020304]),
        ("caller-compatible.vmp", "caller", [case["input"] for case in native["caller_owned"]]),
        ("external-fault.vmp", "fault", [native["fault"]["fault_rva"]]),
        ("caller-compatible.vmp", "unreviewed", [native["caller_owned"][0]["input"]]),
    ]
    for project, mode, inputs in scenarios:
        observed, receipt = invoke(args.replay, args.projects, args.output, project, mode, inputs)
        bindings.append(receipt)
        if (receipt["input_sha256"] != manifest["input"]["caller"]["sha256"] or
                receipt["callee_sha256"] != manifest["input"]["callee"]["sha256"]):
            raise ValueError(f"{mode} source fixture differs from the native ABI manifest")
        if mode == "borrow":
            rows.append(borrow_case(observed[0], native["recursive_stack_borrow"]))
        elif mode == "caller":
            rows.extend(caller_cases(observed, native["caller_owned"]))
        elif mode == "fault":
            rows.append(fault_case(observed[0], native["fault"]))
        else:
            expected = ["unreviewed", "0", native["caller_owned"][0]["before"]]
            rows.append({"case": "withheld-contract-rejected", "reference": observed[0], "matched": observed[0] == expected})
    passed = sum(row["matched"] for row in rows)
    report = {"profile": "Debug x64", "scope": "reviewed-fixture-effects", "native_manifest_sha256": digest(args.manifest),
              "reference_executable_sha256": digest(args.replay), "core_bindings": bindings, "cases": rows,
              "matches": passed == len(rows)}
    (args.output / "reviewed-abi-reference.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"RegionVM reviewed ABI observations {passed}/{len(rows)}")
    return int(passed != len(rows))


if __name__ == "__main__":
    raise SystemExit(main())
