"""Cross-check the ordinary CLI's source lift against the native fixture inputs."""

import hashlib
import json
import re


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def effect_expectations(label):
    if label == "M22DivideSite":
        return "integer-divide", 64, False, False
    if label == "M22ExchangeAddEffect":
        return "atomic-add", 32, True, True
    if label == "M22ExchangeEffect":
        return "atomic-exchange", 64, True, True
    if label in ("M22CompareExchangeEffect", "M22CompareExchangeDwordEffect"):
        width = 32 if "Dword" in label else 64
        return "atomic-compare-exchange", width, True, True
    if label == "M22ConditionalReadEffect":
        return "load", 64, True, False
    memory = re.fullmatch(r"M22(Store|Alias)(8|16|32|64)(Effect|Read|Write|ReadAgain)", label)
    if memory:
        load = memory[3].startswith("Read")
        return ("load" if load else "store"), int(memory[2]), load, not load
    return None


def check(native_path, capture_path):
    records = []

    def verify(label, actual, expected):
        records.append({"check": label, "passed": actual == expected, "actual": actual, "expected": expected})

    native = read(native_path)
    capture = read(capture_path)
    case, = capture["results"]
    root = capture_path.parent / case["report_dir"]
    ownership_path, lift_path = (root / name for name in ("source-analysis.json", "source-lift.json"))
    ownership, lift = (read(path) for path in (ownership_path, lift_path))
    regions = lift["regions"]
    region, = [plan for plan in regions if plan["id"] == "effects"]
    owned = {row["rva"]: row for row in ownership["instructions"] if row["region_id"] == "effects"}
    blocks = {row["rva"]: row for row in region["blocks"]}
    effects = {row["id"]: row for row in region["effects"]}
    verify("ordinary tool identity unchanged", capture["console_unchanged"], True)
    verify("ordinary build classified at backend gate",
           (case["exit_code"], case["build"]["reason"], case["build"]["stage"], case["build"]["product_pe_sha256"]),
           (1, "backend-not-ready", "backend", None))
    verify("input and existing output unchanged", case["old_output_unchanged"] and case["inputs_unchanged"], True)
    verify("temporary output cleanup", case["leftover_staging_files"], [])
    verify("reports bound to fixture SHA and build run ID",
           [case["build"]["input_sha256"], ownership["input_sha256"], lift["input_sha256"]],
           [native["input"]["sha256"]] * 3)
    verify("all run IDs match", [ownership["run_id"], lift["run_id"]], [case["build"]["run_id"]] * 2)
    verify("ordinary product lift admitted all owned instructions",
           [ownership["accepted"], lift["complete"], lift["owned_instruction_count"], lift["lifted_instruction_count"]],
           [True, True, len(owned), len(owned)])
    verify("normal source IR contains exactly the owned RVAs", sorted(blocks), sorted(owned))
    verify("fixture lifts require no external ABI", lift["unbound_external_effect_count"], 0)
    sites = native["native_effects"]["instruction_sites"]
    memory_shifts = {case["symbol"] + "Effect": case["width"]
                     for case in native["native_effects"]["records"] if "memory_shift" in case}
    signed_divisions = {case["symbol"] + "Effect": (case["width"], case["page"] != "register")
                        for case in native["native_effects"]["records"] if "signed_division" in case}
    for label, witness in sites.items():
        rva = witness["rva"]
        original = owned.get(rva)
        observed = [original[key] for key in ("file_offset", "bytes")] if original else None
        verify(label + " original byte span", observed, [witness["file_offset"], witness["bytes"]])
        block = blocks.get(rva)
        verify(label + " has normal IR token", bool(block and block["output"]["token"] is not None), True)
        ordinary = effect_expectations(label)
        if label in memory_shifts:
            width = memory_shifts[label]
            expected = [("load", width, True, False, True), ("store", width, False, True, True)]
        elif label in signed_divisions:
            width, memory = signed_divisions[label]
            expected = [("load", width, True, False, False)] if memory else []
            expected.append(("integer-divide", width, False, False, False))
        elif ordinary is not None:
            expected = [(*ordinary, ordinary[-1])]
        else:
            continue
        if block is None:
            continue
        emitted = [effects[effect] for effect in block["effects"]]
        verify(label + " effect-site cardinality", len(emitted), len(expected))
        if len(emitted) != len(expected):
            continue
        for effect, (kind, width, reads, writes, needs_write) in zip(emitted, expected, strict=True):
            name = f"{label} {kind}" if len(expected) > 1 else label
            verify(name + " effect access contract",
                   tuple(effect[field] for field in ("kind", "width", "reads_memory", "writes_memory",
                                                      "requires_write_access", "conditional_byte_replacement", "may_fault")),
                   (kind, width, reads, writes, needs_write, kind == "atomic-compare-exchange", True))
            outcomes = effect["outcomes"]
            verify(name + " normal and fault outcomes", [outcome["kind"] for outcome in outcomes], [0, 1])
            verify(name + " fault outcome does not commit a value", outcomes[-1]["results"], [])
            verify(name + " distinct outcome tokens", len({row["token"] for row in outcomes}), 2)
        if label in memory_shifts:
            load, store = emitted
            verify(label + " same address and program-order writeback",
                   (store["address"], store["input_token"], load["position"] < store["position"],
                    load["ordering"], store["ordering"]),
                   (load["address"], load["outcomes"][0]["token"], True, 0, 0))
        if label in signed_divisions:
            divide = emitted[-1]
            normal, fault = divide["outcomes"]
            verify(label + " has separately guarded normal and arithmetic fault outcomes",
                   normal["condition"] is not None and fault["condition"] is not None and normal["condition"] != fault["condition"], True)
            ids = [normal["condition"], *normal["results"]]
            nodes = [region["values"][value] for value in ids if value is not None]
            verify(label + " signed guard and both results share the original operands",
                   [(node["immediate"], node["operands"]) for node in nodes], [("1", divide["arguments"])] * 3)
            if len(emitted) == 2:
                load = emitted[0]
                verify(label + " checked divisor read precedes arithmetic",
                       (divide["input_token"], load["position"] < divide["position"], [divide["arguments"][-1]]),
                       (load["outcomes"][0]["token"], True, load["outcomes"][0]["results"]))
        if label == "M22ConditionalReadEffect":
            verify("CMOV source read does not use the selection predicate as a load guard",
                   [row["condition"] for row in emitted[0]["outcomes"]], [None, None])
    for width in (8, 16, 32, 64):
        prefix = f"M22Alias{width}"
        rvas = [sites[prefix + name]["rva"] for name in ("Read", "Write", "ReadAgain")]
        for pc, next_pc in zip(rvas, rvas[1:]):
            src = blocks[pc]
            dest = blocks[next_pc]
            links = [edge for edge in region["edges"] if edge["from_block"] == src["id"] and edge["to_block"] == dest["id"]]
            verify(prefix + f" ordered path from {pc:#x}", len(links), 1)
            if len(links) == 1:
                token = dest["input"]["token"]
                pair = [{"edge": links[0]["id"], "value": src["output"]["token"]}]
                incoming = [item for phi in dest["phis"] if phi["id"] == token for item in phi["incoming"]]
                verify(prefix + f" effect token dependency from {pc:#x}", incoming, pair)
    return {"format_version": 1, "scope": "Debug x64 ordinary CLI M2.2 source-lift structure",
            "cli_sha256": capture["console"]["sha256"], "native_manifest_sha256": digest(native_path),
            "capture_sha256": digest(capture_path), "evidence_sha256": {p.name: digest(p) for p in (ownership_path, lift_path)},
            "counts": {"owned_instructions": len(owned), "tracked_instruction_sites": len(sites), "effects": len(effects)},
            "status": "passed" if all(row["passed"] for row in records) else "failed",
            "checks": records, "protected_execution": "not_run"}
