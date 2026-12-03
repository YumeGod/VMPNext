import argparse
import hashlib
import json
import subprocess
from pathlib import Path

parser = argparse.ArgumentParser(description="Compare the region source reference with the independently observed Debug x64 native fixture")
parser.add_argument("--manifest", type=Path, required=True)
parser.add_argument("--replay", type=Path, required=True)
parser.add_argument("--output", type=Path, required=True)
parser.add_argument("--mutation", choices=["initial-output-byte", "defined-af"])
parser.add_argument("--expect-counterexample", action="store_true")
opts = parser.parse_args()
if opts.expect_counterexample and not opts.mutation:
    parser.error("--expect-counterexample requires one of the reference mutations")
manifest_path = opts.manifest.resolve()
native = manifest_path.parent
output = opts.output.resolve()
output.mkdir(parents=True, exist_ok=True)
manifest_blob = manifest_path.read_bytes()
manifest = json.loads(manifest_blob)
records = manifest["native_effects"]["records"]
BUFFER, OUT = 0x6000, 0x5000
FLAG = {"CF": 0, "PF": 2, "AF": 4, "ZF": 6, "SF": 7, "OF": 11, "DF": 10}
tracked_mask = sum(1 << bit for bit in FLAG.values())

def number(any_value):
    return int(any_value, 0) if isinstance(any_value, str) else any_value

def symbol(case):
    return case.get("symbol") or ("M22Divide" if case["id"].startswith("divide") else "M22Direction")

def line(case):
    member = symbol(case)
    observed = case["observed"]
    bytes_before = observed.get("bytes_before", "00" * 16)
    mode = {"read_only": "ro", "no_access": "na"}.get(case.get("page"), "rw")
    if "inputs" in case:
        args = [*map(number, case["inputs"]), OUT, 0]
    elif "signed_division" in case:
        divisor = number(case["divisor"]) & ((1 << 64) - 1)
        args = [number(case["input_rax"]), number(case["input_rdx"]),
                divisor if case["page"] == "register" else BUFFER + case["operand_offset"], OUT]
    elif "memory_shift" in case:
        args = [BUFFER + case["operand_offset"], number(case["input_rax"]), case["raw_count"], OUT]
    elif member == "M22Direction":
        args = [case["input"], OUT, 0, 0]
    elif member.startswith("M22Store"):
        args = [BUFFER, number(case["value"]), 0, 0]
    elif member.startswith("M22Alias"):
        args = [BUFFER + case["read_offset"], BUFFER + case["write_offset"], number(case["write"]), OUT]
    else:
        bytes_before = number(case["before"]).to_bytes(8, "little").hex() + "00" * 8
        if "input_rax" in case:
            args = [BUFFER, number(case["input_rax"]), number(case["source"]), OUT]
        elif member.startswith("M22CompareExchange"):
            expected, replacement = map(number, case["operands"])
            args = [BUFFER, expected, replacement, OUT]
        else:
            args = [BUFFER, number(case["operands"][0]), OUT, 0]
    slots = observed.get("output_slots")
    first_slots = slots["initial_le_bytes"] if slots else "00" * 24
    if opts.mutation == "initial-output-byte" and case["id"] == "divide-zero":
        first_slots = f"{int(first_slots[:2], 16) ^ 1:02x}" + first_slots[2:]
    if opts.mutation == "defined-af" and case["id"] == "cmov-unselected-inaccessible":
        mode += "+af"
    if "signed_division" in case:
        mode += "+divide-kind"
    return f"{case['id']} {member} {' '.join(f'{v:x}' for v in args)} {mode} {bytes_before} 202 {first_slots}"

members = sorted({symbol(case) for case in records})
replay = opts.replay.resolve()
artifact = native / manifest["input"]["file"]
symbols = native / manifest["map"]["file"]
cmd = [str(replay), str(artifact), *members]
digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
if digest(artifact) != manifest["input"]["sha256"] or digest(symbols) != manifest["map"]["sha256"]:
    raise ValueError("The fixture PE or MAP digest does not match the observation manifest")
probe_inputs = dict((case["id"], line(case)) for case in records)
run = subprocess.run(cmd, input="\n".join(probe_inputs.values()) + "\n", text=True, capture_output=True, timeout=120)
suffix = f"-{opts.mutation}" if opts.mutation else ""
(output / f"reference-trace{suffix}.log").write_text(run.stdout + run.stderr, encoding="utf-8")
if run.returncode:
    raise RuntimeError(f"source test replay exit {run.returncode}: {run.stderr}")
assert len(run.stdout.splitlines()) == len(records)
result = {}
ordered_effects = {}
for row in run.stdout.splitlines():
    line_head, *trace = row.split(" | ")
    case_id, *fields = line_head.split()
    if case_id in result:
        raise ValueError(f"Two reference observations claim {case_id}")
    result[case_id] = fields
    ordered_effects[case_id] = [tuple(int(field, 16) for field in record.split(":")) for record in trace]
differences = []
checked = {}

def check(case, kind, expected, received):
    checked[kind] = checked.get(kind, 0) + 1
    if expected != received:
        differences.append({"case": case["id"], "kind": kind, "expected": expected, "received": received})

for case in records:
    access, *source_fields, bytes_after = result[case["id"]]
    signed_division = "signed_division" in case
    if signed_division:
        rdx, rdx_mask = (int(value, 16) for value in source_fields[-2:])
        source_fields = source_fields[:-2]
    pc, register, flags, defined, slot1, mask1, slot2, mask2, slot3, mask3, _, _, _, _, slot6, mask6, _, _, _, _ = map(
        lambda value: int(value, 16), source_fields
    )
    member = symbol(case)
    observed = case["observed"]
    failure = observed.get("exception_code", "0x0") != "0x0"
    terminal = "none"
    if failure:
        terminal = observed.get("fault_access") or (observed["divide_error"] if signed_division else "divide")
    check(case, "terminal_effect", terminal, access)
    expected_prefix = observed.get("pre_instruction_flags")
    if expected_prefix:
        check(case, "prefix_defined_mask", number(expected_prefix["defined_mask"]), mask6 & tracked_mask)
        check(case, "prefix_undefined_mask", number(expected_prefix["undefined_mask"]), ~mask6 & tracked_mask)
        check(case, "prefix_flag_bits", number(expected_prefix["value"]) & mask6 & tracked_mask, slot6 & mask6 & tracked_mask)
    if failure:
        check(case, "fault_rva", observed["fault_rva"], pc)
        initial = observed["output_slots"]["initial_le_bytes"]
        expected = observed["output_slots"]["final_le_bytes"]
        check(case, "native_fault_preserves_output_bytes", initial, expected)
        source_output = b''.join(value.to_bytes(8, "little") for value in [slot1, slot2, slot3])
        check(case, "source_fault_preserves_output_bytes", expected, source_output.hex())
        flag_state = observed["fault_flags"]
        check(case, "fault_defined_mask", number(flag_state["defined_mask"]), defined & tracked_mask)
        check(case, "fault_undefined_mask", number(flag_state["undefined_mask"]), ~defined & tracked_mask)
        mask = number(flag_state["defined_mask"])
        check(case, "fault_flag_bits", number(flag_state["value"]) & mask, flags & mask)
        if "fault_context_rax" in observed:
            check(case, "fault_context_rax", number(observed["fault_context_rax"]), register)
        if "fault_zf" in case:
            check(case, "fault_context_zf", case["fault_zf"], (flags >> FLAG["ZF"]) & 1)
    elif member == "M22Divide":
        check(case, "divide_results", [number(observed["quotient_slot"]), number(observed["remainder_slot"])], [slot1, slot2])
        check(case, "divide_undefined_flags", 0, defined & 0x8d5)
        final = b''.join(slot.to_bytes(8, "little") for slot in [slot1, slot2, slot3]).hex()
        check(case, "divide_three_output_slots", observed["output_slots"]["final_le_bytes"], final)
    elif member.startswith("M22Alias"):
        check(case, "ordered_alias_reads", [number(observed["first_read"]), number(observed["next_read"])], [slot1, slot2])
    elif member == "M22Direction":
        check(case, "df_before_clear", observed["verified_flags"]["DF"], (slot3 >> FLAG["DF"]) & 1)
        check(case, "df_returned_clear", (number(case["returned_flag_snapshot"]) >> FLAG["DF"]) & 1, (slot2 >> FLAG["DF"]) & 1)
    elif "value" in observed:
        check(case, "register_value", number(observed["value"]), slot1)
        check(case, "register_defined_width", 0xffffffffffffffff, mask1)
        flag_mask = number(observed.get("verified_flag_mask", "0"))
        normal_defined = flag_mask | (1 << FLAG["DF"])
        check(case, "native_defined_flags", number(observed["flag_snapshot"]) & flag_mask, slot3 & flag_mask)
        check(case, "source_defined_flags", flag_mask, mask3 & flag_mask)
        check(case, "source_complete_normal_defined_mask", normal_defined, mask3 & tracked_mask)
        check(case, "source_complete_normal_undefined_mask", ~normal_defined & tracked_mask, ~mask3 & tracked_mask)
        if "output_slots" in observed:
            final = bytes.fromhex(observed["output_slots"]["final_le_bytes"])
            source_prefix = slot1.to_bytes(8, "little") + slot2.to_bytes(8, "little")
            check(case, "normal_output_slots", final[:16].hex(), source_prefix.hex())
            check(case, "normal_output_flags_defined_bits", int.from_bytes(final[16:], "little") & mask3, slot3 & mask3)
        if "lahf_snapshot" in observed:
            lahf_mask = flag_mask & 0xd5
            check(case, "lahf_defined_observation", number(observed["lahf_snapshot"]) & lahf_mask, slot2 & lahf_mask)
            check(case, "lahf_defined_mask", lahf_mask, mask2 & lahf_mask)

    if "bytes_after" in observed:
        check(case, "memory_bytes", observed["bytes_after"], bytes_after)
    if "memory_after" in observed:
        check(case, "memory_bits", number(observed["memory_after"]), int.from_bytes(bytes.fromhex(bytes_after[:16]), "little"))
    transitions = [(effect[-2], effect[-1]) for effect in ordered_effects[case["id"]]]
    check(case, "effect_token_sequence", [(i, i + 1) for i in range(len(transitions))], transitions)
    if signed_division:
        site, = case["effect_sites"]
        rva = manifest["native_effects"]["instruction_sites"][site]["rva"]
        actual = [effect[2:6] for effect in ordered_effects[case["id"]] if effect[0] == rva]
        read_fault = observed.get("fault_access") == "read"
        expected = []
        if case["page"] != "register":
            expected.append((0, case["width"], BUFFER + case["operand_offset"], int(read_fault)))
        if not read_fault:
            expected.append((6, case["width"], 0, int(failure)))
        check(case, "signed_divisor_read_precedes_arithmetic", expected, actual)
        if failure:
            source_exception = {"read": "0xc0000005", "zero-divisor": "0xc0000094", "quotient-overflow": "0xc0000095"}.get(access)
            check(case, "signed_source_exception_kind", observed["exception_code"], source_exception)
            check(case, "signed_fault_context_rdx", number(observed["fault_context_rdx"]), rdx)
            check(case, "signed_fault_context_rdx_defined_mask", 0xffffffffffffffff, rdx_mask)
        else:
            check(case, "signed_full_remainder_register_defined", 0xffffffffffffffff, mask2)
    elif "memory_shift" in case:
        site, = case["effect_sites"]
        rva = manifest["native_effects"]["instruction_sites"][site]["rva"]
        offset = case["operand_offset"]
        address = BUFFER + offset
        accesses = [effect for effect in ordered_effects[case["id"]] if effect[0] == rva]
        positions = [effect[1] for effect in accesses]
        expected = [(0, case["width"], address, int(failure))]
        if not failure:
            expected.append((1, case["width"], address, 0))
            contents = bytes.fromhex(observed["bytes_after"])[offset:offset + 8]
            check(case, "shift_memory_value_read_back_after_store", int.from_bytes(contents, "little"), slot2)
            check(case, "shift_memory_read_back_defined_mask", 0xffffffffffffffff, mask2)
        check(case, "ordered_memory_shift_effects", expected, [effect[2:6] for effect in accesses])
        check(case, "distinct_memory_shift_source_positions", sorted(set(positions)), positions)
        check(case, "native_memory_shift_write_watch", int(not failure), observed["written_pages"])
    elif member.startswith("M22Alias"):
        width = case["width"]
        operations = (0, 1, 0)
        addresses = (BUFFER + case["read_offset"], BUFFER + case["write_offset"], BUFFER + case["read_offset"])
        sites = [manifest["native_effects"]["instruction_sites"][site]["rva"] for site in case["effect_sites"]]
        directory = {site: (kind, width, address) for site, kind, address in zip(sites, operations, addresses, strict=True)}
        effects = [(rva, kind, bits, address) for rva, _, kind, bits, address, *_ in ordered_effects[case["id"]]
                   if rva in directory]
        check(case, "ordered_aliased_memory_effects", [(site, *directory[site]) for site in sites], effects)

report = {"profile": "Debug x64", "source_input_sha256": manifest["input"]["sha256"],
          "source_map_sha256": manifest["map"]["sha256"], "reference_executable_sha256": digest(replay),
          "native_manifest_sha256": hashlib.sha256(manifest_blob).hexdigest(), "mutation": opts.mutation,
          "cases": len(records), "source_case_count": len(result), "source_semantic_checks": checked,
          "differences": differences, "matches": not differences, "first_counterexample_ref": None}
if differences:
    first = differences[0]
    filename = f"first-counterexample{suffix}.json"
    witness = {"observation": first, "input": probe_inputs[first["case"]],
               "effects": ordered_effects[first["case"]]}
    (output / filename).write_text(json.dumps(witness, indent=2) + "\n", encoding="utf-8")
    report["first_counterexample_ref"] = filename
if opts.expect_counterexample:
    case, kind = {"initial-output-byte": ("divide-zero", "source_fault_preserves_output_bytes"),
                  "defined-af": ("cmov-unselected-inaccessible", "fault_defined_mask")}[opts.mutation]
    detected = any(item["case"] == case and item["kind"] == kind for item in differences)
    report["detected_expected_counterexample"] = detected
(output / f"native-reference{suffix}.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
if opts.expect_counterexample:
    print(f"RegionVM reference mutation {opts.mutation} {'detected' if detected else 'missed'}")
    raise SystemExit(int(not detected))
print(f"RegionVM native source observations {len(records)} cases, {sum(checked.values())} checks, {len(differences)} differences")
raise SystemExit(int(bool(differences)))
