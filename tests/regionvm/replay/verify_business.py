"""Replay the independently observed pure business and control cases from both native PE formats."""

import argparse
import hashlib
import json
import shutil
import subprocess
from pathlib import Path


ROUTINES = {"circuit": "FixtureCircuit", "diamond": "FixtureDiamond", "private": "FixturePrivateObject"}
MEMBERS = ["FixtureControl", "FixtureControlAlternate", "FixtureControlHelper", "FixtureControlRecursive",
           "FixtureMini", "FixtureMiniFold", *ROUTINES.values()]
MINI_FAULT = "mini-actual-read-fault"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def frozen_file(directory, identity):
    path = directory / identity["file"]
    if path.stat().st_size != identity["bytes"] or digest(path) != identity["sha256"]:
        raise ValueError(f"The business fixture differs from its frozen manifest: {path.name}")
    return path


def number(value):
    return int(value, 0) if isinstance(value, str) else value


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
    return f"{case['id']} {entry} {' '.join(f'{value:x}' for value in values)} rw {'00'*16} 202 {'00'*24}"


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
        depths_match = len(recursive_slots) == 2 * len(expected_entries) and all(
            a != b for a, b in zip(recursive_slots[::2], recursive_slots[1::2], strict=True)
        )
        return {"source_private_sites": entries, "expected_private_sites": expected_entries,
                "source_recursive_return_slots": recursive_slots, "matches": entries == expected_entries and depths_match}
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
        _, status, pc, output_value, _, _, first_slot, *_ = record.split()
        result = int(output_value, 16)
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
            matches = matches_fault and result == expected
        else:
            detail = verify_trace(case, symbols, effects)
            matches = status == "none" and result == expected and detail["matches"]
        rows.append({"case": case["id"], "native": hex(expected), "source": hex(result), "source_trace": detail,
                     "match": matches})
    return {"input_sha256": digest(image), "map_sha256": digest(map_file), "cases": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    native = json.loads(args.manifest.read_bytes())
    build_path = frozen_file(args.manifest.parent, native["build"])
    build = json.loads(build_path.read_bytes())
    allowed = {*ROUTINES, "control"}
    selected = [case for case in native["cases"] if case["command"]["argv"][1] in allowed or case["id"] == MINI_FAULT]
    pending = [case["id"] for case in native["cases"] if case not in selected]
    results = {kind: run_format(kind, args, native, build, selected) for kind in ("exe", "dll")}
    rows = [row for image in results.values() for row in image["cases"]]
    matches = all(row["match"] for row in rows)
    report = {"profile": "Debug x64", "native_manifest_sha256": digest(args.manifest),
              "reference_sha256": digest(args.replay), "images": results,
              "untested_import_and_callback_cases": pending, "matches": matches}
    (args.output / "business-reference.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"RegionVM dual-format native business observations {sum(row['match'] for row in rows)}/{len(rows)}")
    return int(not matches)


if __name__ == "__main__":
    raise SystemExit(main())
