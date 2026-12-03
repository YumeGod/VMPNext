"""Compare ordinary CLI call-binding reports with the independent Win64 oracle."""

import hashlib
import json


REASONS = {
    "caller-compatible": "backend-not-ready",
    "borrow-compatible": "backend-not-ready",
    "malformed-borrow-evidence": "interface-evidence-mismatch",
    "borrow-missing-contract": "unknown-stack-borrow-contract",
    "borrow-retained": "unverified-effect-claim",
    "borrow-outgoing-alias": "stack-outgoing-alias",
    "wrong-width": "unproved-call-argument-width",
    "owned-target-as-external": "external-target-owned-by-region",
    "retained-callback": "unsupported-callback-lifetime",
    "external-fault": "backend-not-ready",
    "wrong-pdb-type": "external-signature-mismatch",
}
WIDTHS = {"i16": 16, "i32": 32, "u32": 32, "ptr": 64, "fnptr": 64}
FRAME_COMPLETE = {"caller-compatible", "borrow-compatible", "borrow-retained", "retained-callback", "external-fault",
                  "malformed-borrow-evidence", "wrong-pdb-type"}
REVIEWED_EFFECTS = {"caller-compatible", "borrow-compatible"}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_case(capture_dir, case, native):
    checks = []

    def equal(label, actual, expected):
        checks.append({"check": label, "actual": actual, "expected": expected, "passed": actual == expected})

    name = case["name"]
    diagnostic = REASONS[name]
    equal("ordinary terminal exit and diagnostic", [case["exit_code"], case.get("build", {}).get("reason")], [1, diagnostic])
    equal("diagnostic appeared on ordinary console", diagnostic in case["diagnostic_tags"], True)
    equal("old output and input identities unchanged", [case["old_output_unchanged"], case["inputs_unchanged"]], [True, True])
    equal("no stale stage or proven product output",
          [case["leftover_staging_files"], case.get("build", {}).get("product_pe_sha256")], [[], None])
    equal("one ordinary report", case["report_count"], 1)
    equal("project digest matches native fixture selection", case["inputs"]["project"]["sha256"], case["project_sha256"])
    if case["report_count"] != 1:
        return checks
    folder = capture_dir / case["report_dir"]
    source = read(folder / "source-analysis.json")
    equal("accepted source ownership before call binding", source["accepted"], True)
    equal("exact same source and project throughout",
          [source["input_sha256"], case["build"]["input_sha256"], case["build"]["project_sha256"]],
          [native["input"]["caller"]["sha256"], native["input"]["caller"]["sha256"], case["project_sha256"]])
    oracle = native["native_abi"]
    by_site = {row["site"]: row for row in [*oracle["iat_calls"], *oracle["direct_calls"]]}
    original = by_site[case["site"]]
    witness = original["instruction"]
    rva = case["source_rva"]
    raw = [
        [row["rva"], row["file_offset"], row["bytes"]] for row in source["instructions"]
        if row["rva"] == rva
    ]
    equal("original call instruction RVA, file offset and bytes",
          raw, [[witness["rva"], witness["file_offset"], witness["bytes"]]])
    binding_file = folder / "call-binding.json"
    stage = "backend" if diagnostic == "backend-not-ready" else "call-binding"
    equal("call-binding and terminal stage reported", [case["build"]["stage"], binding_file.is_file()], [stage, True])
    if not binding_file.is_file():
        return checks
    binding = read(binding_file)
    expected_frame = name in FRAME_COMPLETE
    equal("call report identity", [binding["run_id"], binding["input_sha256"], binding["project_sha256"]],
          [case["build"]["run_id"], native["input"]["caller"]["sha256"], case["project_sha256"]])
    reviewed = name in REVIEWED_EFFECTS
    proved_signature = True if (reviewed or name == "external-fault") else None
    equal("callee signature and effect verification scope",
          [binding["callee_signatures_verified"], binding["effect_claims_verified"]],
          [proved_signature, True if reviewed else None])
    if name in ("borrow-compatible", "borrow-retained", "malformed-borrow-evidence"):
        equal("evidence imports matched before effect claim review", binding["declared_evidence_inputs_matched"],
              name != "malformed-borrow-evidence")
        if name != "malformed-borrow-evidence":
            callee_digests = sorted({row["callee_sha256"] for row in binding["evidence_inputs"]})
            equal("declared evidence verified against exact callee PE", callee_digests, [native["input"]["callee"]["sha256"]])
    if name == "owned-target-as-external":
        equal("selected original target cannot be classified as external", binding["targets_matched"], False)
        edges = [row["classification"] for row in source["edges"] if row["from_rva"] == rva and row["kind"] == "direct-call"
                 and row["target_rva"] == original["target_rva"]]
        equal("source still records app-owned direct call", edges, ["private-call"])
        return checks
    equal("original target matched", binding["targets_matched"], True)
    equal("caller proof completion", binding["caller_frames_complete"], expected_frame)
    calls = [row for row in binding["calls"] if row["instruction_rva"] == rva]
    equal("exact one bound original IAT call", len(calls), 1)
    if len(calls) != 1:
        return checks
    site, = calls
    equal("exact one normalized target at IAT call", len(site["targets"]), 1)
    if len(site["targets"]) != 1:
        return checks
    target, = site["targets"]
    shape = target["shape"]
    equal("original continuation and physical IAT link",
          [site["continuation_rva"], target["transport"], target["iat_rva"], target["iat_file_offset"],
           target["import_dll"].lower(), target["import_name"]],
          [rva + len(bytes.fromhex(witness["bytes"])), "iat-slot", original["iat"]["rva"], original["iat"]["file_offset"],
           native["input"]["callee"]["file"].lower(), original["target"]])
    widths = [WIDTHS[item["Type"]] for item in case["args"]]
    equal("normalized type widths", [row["width"] for row in shape["arguments"]], widths)
    placements = [("integer-register", index, None) if index < 4 else ("stack-slot", None, 32 + 8 * (index - 4))
                  for index in range(len(widths))]
    equal("argument registers and outgoing stack slots",
          [(row["location"], row["register_index"], row["stack_offset"]) for row in shape["arguments"]], placements)
    symbols = oracle["caller_map_symbols"]
    if case["callback"]:
        callback_rva = symbols[case["callback"][1]]
        equal("normalized callback entry", [row["entry_rva"] for row in binding["callbacks"]], [callback_rva])
    if name in ("external-fault", "wrong-pdb-type"):
        pdb = native["pdb"]["callee"]["sha256"]
        matches = binding["evidence_inputs"]
        equal("bound proof references the actual callee PDB bytes",
              [(row["callee_sha256"], row["compiler_pdb_sha256"]) for row in matches],
              [(native["input"]["callee"]["sha256"], pdb)])
    if reviewed or name == "external-fault":
        contracts = binding["verified_contracts"]
        equal("one verified original call contract", len(contracts or []), 1)
        if contracts and len(contracts) == 1:
            recorded, = contracts
            borrowed = name == "borrow-compatible"
            scope = "original-abi-and-effect" if reviewed else "original-abi"
            equal("verified contract scope and original transport",
                  [recorded[field] for field in ("version", "scope", "descriptor_id", "call_rva", "iat_rva",
                                                 "callee_rva", "callee_sha256")],
                  [1, scope, "event", rva, original["iat"]["rva"], original["resolved_export_rva"], native["input"]["callee"]["sha256"]])
            if reviewed:
                equal("reviewed version and synchronous callback",
                      [recorded["id"], recorded["callback_rva"], recorded["synchronous_callback"]],
                      ["stack-borrow-fixture/" + original["target"], callback_rva, True])
            else:
                equal("compiler signature proof does not certify effects or callbacks",
                      [recorded["compiler_pdb_sha256"], recorded["callback_rva"], recorded["synchronous_callback"]],
                      [pdb, None, False])
            equal("one real backing preserves borrowed byte overlap", recorded["requires_single_stack_backing"], borrowed)
            ranges = [{"argument": 0, "offset_from_entry_rsp": -16, "bytes": 4},
                      {"argument": 1, "offset_from_entry_rsp": -14, "bytes": 2}] if borrowed else []
            equal("verified borrowed windows", recorded["borrowed_stack"], ranges)
            lift = read(folder / "source-lift.json")
            hits = [effect for region in lift["regions"] if region["id"] == recorded["source_region"]
                    for effect in region["effects"] if effect["id"] == recorded["source_effect"]]
            equal("verified contract links to the original IAT effect",
                  [[effect["kind"], effect["rva"], effect["native_binding_is_iat"], effect["native_binding_rva"]] for effect in hits],
                  [["unbound-call", rva, True, original["iat"]["rva"]]])
    if expected_frame:
        frames = [row for row in binding["caller_frames"] if row["call_rva"] == rva]
        equal("complete native frame recorded", len(frames), 1)
        if len(frames) == 1:
            frame, = frames
            equal("frame originated from selected native entry", frame["entry_rva"], symbols[case["member"]])
            if name in ("borrow-compatible", "caller-compatible", "borrow-retained"):
                equal("proved original active RSP", frame["rsp_offset_from_entry"], -56)
            if name == "borrow-compatible":
                borrowed = frame["arguments"][:2]
                equal("two p / p+2 offsets, extents, widths and definition RVAs",
                      [[row["object_offset_from_call_rsp"], row["object_extent"], row["machine_write_width"], row["definition_rva"]]
                       for row in borrowed], [[40, 4, 64, symbols["M23AliasBase"]], [42, 2, 64, symbols["M23AliasTail"]]])
                equal("borrowed objects retain their exact overlapping two bytes", frame["original_stack_aliases"],
                      [{"first_argument": 0, "second_argument": 1, "intersection_offset_from_entry_rsp": -14, "intersection_bytes": 2}])
            if name == "caller-compatible":
                args = frame["arguments"]
                equal("i32 register and fifth-argument stores are witnessed",
                      [[args[index]["definition_rva"], args[index]["machine_write_width"]] for index in (0, 4)],
                      [[symbols["M23ScalarWidth"], 32], [symbols["M23FifthArg"], 32]])
                equal("caller pointer passes in its existing register", args[1]["origin"], "incoming-register")
            if case["callback"]:
                index = next(index for index, row in enumerate(case["args"]) if row["Type"] == "fnptr")
                equal("the original argument points at the selected callback",
                      frame["arguments"][index]["callback_entry_rva"], callback_rva)
    return checks


def check(native_path, capture_path):
    native = read(native_path)
    capture = read(capture_path)
    cases = capture["results"]
    variant = native.get("overlay") or native.get("shifted_link")
    expected = REVIEWED_EFFECTS if variant else REASONS.keys()
    if len(cases) != len(expected) or {case["name"] for case in cases} != expected:
        raise ValueError("missing or repeated independent ABI fixture variants")
    results = [{"name": case["name"], "checks": check_case(capture_path.parent, case, native)} for case in cases]
    total = sum(len(row["checks"]) for row in results)
    passed = sum(check["passed"] for row in results for check in row["checks"])
    complete = passed == total and capture["console_unchanged"]
    return {"scope": "M2.3 original caller binding, reviewed effects and strict proof rejection", "cli_sha256": capture["console"]["sha256"],
            "native_manifest_sha256": digest(native_path), "capture_sha256": digest(capture_path), "total_checks": total,
            "passed_checks": passed, "status": "passed" if complete else "failed",
            "fixture_variant": variant, "protected_execution": "not_run", "cases": results}
