"""Compare native private-access addresses and results from the same original PE fixture."""

import argparse
import json
from pathlib import Path
import shutil
import subprocess

from verify_business import digest, frozen_file, number


MODES = ("direct", "scan")


def memory_events(field):
    result = []
    if field == "-":
        return result
    for item in field.split(","):
        kind, pc, offset = item.split(":")
        result.append({"kind": {"R": "read", "W": "write"}[kind],
                       "pc_offset": int(pc), "backing_offset": int(offset)})
    return result


def read_trace(trace):
    plan = None
    thread = None
    effects, fragments, observed, guards, boundaries, projectors, resumes, rejected = {}, {}, {}, [], {}, {}, {}, []
    for line in trace.splitlines():
        case, field, *row = line.split()
        if case == "thread":
            thread = {"id": int(field), "backing": row[0]}
        elif case == "plan":
            entry, frame, capacity = map(int, [field, *row])
            plan = {"entry_rva": entry, "frame_bytes": frame, "capacity_bytes": capacity}
        elif case == "effect":
            effect, width, dynamic, write, fixed = map(int, row)
            effects[int(field)] = {"effect": effect, "bytes": width, "dynamic": bool(dynamic), "write": bool(write),
                                   "fixed_offset": fixed}
        elif case == "guard":
            guards.append(int(field))
        elif case == "boundary":
            block, step, resume_block, resume_step, normal, fault, exit_id = map(int, row)
            boundaries[int(field)] = {"block": block, "step": step, "normal_block": resume_block, "normal_step": resume_step,
                                      "normal_source_edge": normal, "fault_source_edge": fault, "fault_source_exit": exit_id}
        elif case == "fragment":
            rva, size, sha256 = row
            fragments[int(rva), field] = {"source_rva": int(rva), "mode": field, "bytes": int(size), "sha256": sha256}
        elif case == "projector":
            rva, size, sha256, offset_bits, auxiliary_start = row
            projectors[int(rva), field] = {"source_rva": int(rva), "mode": field, "bytes": int(size),
                                           "sha256": None if sha256 == "-" else sha256,
                                           "offset_bits": int(offset_bits), "auxiliary_start": int(auxiliary_start)}
        elif case == "mutations":
            rejected = [field, *row]
        elif case == "resume":
            rva, size, sha256, continuation, phase = row
            resumes[int(rva), field] = {"source_rva": int(rva), "mode": field, "bytes": int(size),
                                       "sha256": sha256, "continuation": int(continuation), "phase": int(phase)}
        elif field == "result":
            mode, result = row
            entry = observed.setdefault((case, mode), {"accesses": []})
            if "returned" in entry:
                raise ValueError("A source case ran twice in one native private access mode")
            entry["returned"] = int(result)
        elif field == "access":
            mode, rva, offset, backing, code, tail, accesses = row
            events = memory_events(accesses)
            observed.setdefault((case, mode), {"accesses": []})["accesses"].append(
                {"source_rva": int(rva), "logical_offset": int(offset),
                 "backing_base": int(backing), "machine_base": int(code), "return_pc_offset": int(tail),
                 "events": events,
                 "read_offsets": [event["backing_offset"] for event in events if event["kind"] == "read"],
                 "write_offsets": [event["backing_offset"] for event in events if event["kind"] == "write"]})
        elif field == "storage":
            mode, stored, defined = row
            observed.setdefault((case, mode), {"accesses": []}).update(storage_le_hex=stored, defined_le_hex=defined)
        else:
            raise ValueError(f"Unexpected private access output: {field}")
    if (not thread or not plan or not effects or not guards or len(fragments) != len(effects) * len(MODES) or
            set(projectors) != set(fragments) or set(resumes) != set(fragments) or
            rejected != ["rewind-source-step", "missing-store-definedness"] or
            set(boundaries) != set(effects) or any(
                edge["block"] != edge["normal_block"] or edge["normal_step"] != edge["step"] + 1 or
                edge["fault_source_edge"] == edge["normal_source_edge"] for edge in boundaries.values()
            )):
        raise ValueError("The native private replay omitted an original effect or machine fragment")
    return thread, plan, effects, fragments, guards, boundaries, projectors, resumes, observed, rejected


def match_accesses(mode, plan, effects, fragments, dynamic_rva, index, source):
    expected_slots = list(range(16 * plan["capacity_bytes"]))
    dynamic = []
    for access in source:
        effect = effects[access["source_rva"]]
        offset = access["logical_offset"]
        if offset != (index if effect["dynamic"] else effect["fixed_offset"]):
            return False
        slots = expected_slots if mode == "scan" else list(range(16 * offset, 16 * (offset + effect["bytes"])))
        reads = slots if mode == "scan" or not effect["write"] else []
        writes = slots if effect["write"] else []
        expected = [("read", item) for item in reads] + [("write", item) for item in writes]
        events = access["events"]
        actual = [(event["kind"], event["backing_offset"]) for event in events]
        tail = access["return_pc_offset"]
        pcs = [event["pc_offset"] for event in events]
        if (actual != expected or not access["backing_base"] or not access["machine_base"] or
                tail != fragments[access["source_rva"], mode]["bytes"] - 1 or
                any(pc < 0 or pc >= tail for pc in pcs) or
                any(second <= first for first, second in zip(pcs, pcs[1:]))):
            return False
        if effect["dynamic"]:
            dynamic.append(access["source_rva"])
    return dynamic == ([] if dynamic_rva is None else [dynamic_rva])


def run_format(kind, args, native, build, cases, backing):
    location = args.output / backing / kind
    location.mkdir(parents=True)
    original = args.manifest.parent
    assets = build["artifacts"][kind]
    image = location / assets["input"]["file"]
    shutil.copyfile(frozen_file(original, assets["input"]), image)
    shutil.copyfile(frozen_file(original, assets["map"]), image.with_suffix(".map"))
    inputs = [f"{case['id']} " + " ".join(str(number(operand)) for operand in case["args"]) for case in cases]
    process = subprocess.run(
        [args.replay.resolve(), "--private-object" if backing == "fixed" else "--private-object-fresh",
         image.resolve(), "FixturePrivateObject"],
        input="\n".join(inputs) + "\n", capture_output=True, text=True, timeout=120,
    )
    (location / "machine-address-trace.log").write_text(process.stdout + process.stderr, encoding="utf-8")
    if process.returncode:
        raise RuntimeError(f"{kind} native private replay failed with code {process.returncode}: {process.stderr}")
    thread, plan, effects, fragments, guards, boundaries, projectors, resumes, observed, rejected = read_trace(process.stdout)
    if thread["backing"] != backing or not thread["id"]:
        raise ValueError(f"{kind} native private replay did not report the requested single-threaded backing experiment")
    oracle = native["oracles"][kind]["symbols"]
    if plan != {"entry_rva": oracle["FixturePrivateObject"], "frame_bytes": 40, "capacity_bytes": 32}:
        raise ValueError(f"{kind} original private frame identity differs")
    if set(observed) != {(case["id"], mode) for case in cases for mode in MODES}:
        raise ValueError(f"{kind} native private replay omitted a case")
    rows = {}
    for case in cases:
        valid = case["expected_details"]["valid"]
        width = number(case["args"][3])
        dynamic_rva = oracle[f"FixturePrivateStore{width * 8}"] if valid else None
        expected = number(case["actual"][kind]["returned"])
        index = number(case["args"][1])
        capacity = plan["capacity_bytes"]
        expected_bytes = case["expected_details"]["expected_local_bytes"] if valid else "00" * capacity
        expected_definition = ("ff" if valid else "00") * capacity
        results = {}
        for mode in MODES:
            observed_row = observed[case["id"], mode]
            matches = (observed_row.get("returned") == expected and
                       observed_row.get("storage_le_hex") == expected_bytes and
                       observed_row.get("defined_le_hex") == expected_definition and
                       bool(observed_row["accesses"]) == valid and
                       match_accesses(mode, plan, effects, fragments, dynamic_rva, index, observed_row["accesses"]))
            results[mode] = {"matches": matches, **observed_row}
        rows[case["id"]] = {"expected_return": expected, "original_logical_length": number(case["args"][0]),
                            "original_index": index, "expected_bytes_le_hex": expected_bytes,
                            "expected_definition_le_hex": expected_definition, **results}

    def indexed_access(case, mode):
        matches = [access for access in rows[case][mode]["accesses"] if effects[access["source_rva"]]["dynamic"]]
        if len(matches) != 1:
            raise ValueError("The two-index fixture needs one original indexed write")
        return matches[0]

    def normalized(access):
        return access["return_pc_offset"], access["events"]

    def absolute(access):
        return access["machine_base"] + access["return_pc_offset"], [
            (event["kind"], access["machine_base"] + event["pc_offset"], access["backing_base"] + event["backing_offset"])
            for event in access["events"]
        ]

    first = "private-dword-index-one"
    second = "private-dword-index-five"
    first_scan, second_scan = indexed_access(first, "scan"), indexed_access(second, "scan")
    same_backing = first_scan["backing_base"] == second_scan["backing_base"]
    same_absolute_events = absolute(first_scan) == absolute(second_scan)
    same_capacity_reads_writes = (rows[first]["original_logical_length"] == rows[second]["original_logical_length"] and
                                  rows[first]["original_index"] != rows[second]["original_index"] and
                                  normalized(first_scan) == normalized(second_scan) and
                                  normalized(indexed_access(first, "direct")) != normalized(indexed_access(second, "direct")))
    dynamic = first_scan
    old = dynamic["events"]
    first_write = next(index for index, event in enumerate(old) if event["kind"] == "write")
    swapped = [old[0], old[first_write], *old[1:first_write], *old[first_write + 1:]]
    substituted = [{**event, "pc_offset": at["pc_offset"]} for event, at in zip(swapped, old, strict=True)]
    reordered_rejected = not match_accesses("scan", plan, effects, fragments, dynamic["source_rva"],
                                           rows[first]["original_index"], [{**dynamic, "events": substituted}])
    verified_widths = sorted({8 * effects[access["source_rva"]]["bytes"]
                              for row in rows.values() if row["scan"]["matches"]
                              for access in row["scan"]["accesses"] if effects[access["source_rva"]]["dynamic"]})
    return {"input_sha256": digest(image), "map_sha256": digest(image.with_suffix(".map")), "plan": plan,
            "effects": effects, "range_guard_rvas": guards, "original_continuations": boundaries,
            "fragments": list(fragments.values()), "input_projections": list(projectors.values()), "cases": rows,
            "normal_resume_fragments": list(resumes.values()),
            "rejected_projection_and_continuation_mutations": rejected,
            "thread": thread, "compared_scan_backing_bases": [first_scan["backing_base"], second_scan["backing_base"]],
            "same_capacity_scan_addresses": same_capacity_reads_writes, "verified_dynamic_widths": verified_widths,
            "reordered_same_address_sets_rejected": reordered_rejected, "same_absolute_scan_events": same_absolute_events,
            "backing_experiment_matched": (same_backing and same_absolute_events if backing == "fixed" else
                                           not same_backing and not same_absolute_events)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    native = json.loads(args.manifest.read_bytes())
    build = json.loads(frozen_file(args.manifest.parent, native["build"]).read_bytes())
    cases = [case for case in native["cases"] if case["command"]["argv"][1] == "private"]
    if not cases:
        raise ValueError("The original business fixture omitted its private memory cases")
    artifacts = {backing: {kind: run_format(kind, args, native, build, cases, backing) for kind in ("exe", "dll")}
                 for backing in ("fixed", "fresh")}
    comparisons = [row[mode]["matches"] for group in artifacts.values() for artifact in group.values()
                   for row in artifact["cases"].values() for mode in MODES]
    matches = all(comparisons) and all(artifact["same_capacity_scan_addresses"] and artifact["reordered_same_address_sets_rejected"] and
                                       artifact["verified_dynamic_widths"] == [8, 16, 32, 64] and artifact["backing_experiment_matched"]
                                       for group in artifacts.values() for artifact in group.values())
    report = {"scope": "original-source-with-native-private-effects", "native_manifest_sha256": digest(args.manifest),
              "replay_sha256": digest(args.replay), "physical_slot_bytes_per_logical_byte": 16,
              "trace_addresses": "machine_base + pc_offset; backing_base + backing_offset",
              "images": artifacts["fixed"], "relocated_activations": artifacts["fresh"], "matches": matches}
    (args.output / "private-object-reference.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"RegionVM native private-access observations {sum(comparisons)}/{len(comparisons)}")
    return int(not matches)


if __name__ == "__main__":
    raise SystemExit(main())
