"""Read the selected arithmetic plan and its independently replayed publication."""

from collections import Counter, defaultdict
import hashlib
import json

from engineering_evidence import artifact, read_json
from replay_product import identity
from run_fixture import PeBytes


ARITHMETIC_REGION = "multiple-output-circuit"
CARRY_FAMILIES = ("grouped", "ripple")
REPORT_KINDS = {
    "evidence.json": "regionvm-build-result",
    "coverage.json": "regionvm-build-request-coverage",
    "region-rewrite.json": "regionvm-build-region-rewrite",
    "frame-audit.json": "regionvm-build-frame-audit",
    "publication.json": "regionvm-build-publication",
}
SOURCE_REPORT_KINDS = {
    "source-analysis.json": "regionvm-source-ownership",
    "source-lift.json": "regionvm-source-lift",
}
# Numeric tags in the version 1 source-lift report (SourceOp and SourceExitKind).
ARITHMETIC_OPERATIONS = {11: "add", 12: "subtract"}
RETURN_EXIT = 0


def report_documents(folder, captured, run_id, kinds=REPORT_KINDS):
    files = {row["file"]: row for row in captured}
    if not run_id or len(files) != len(captured):
        raise ValueError("Arithmetic evidence has no unique build identity")
    reports = {}
    for name, expected_kind in kinds.items():
        raw = (folder / name).read_bytes()
        observed = {"file": name, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        if observed != files.get(name):
            raise ValueError(f"Arithmetic report differs from its captured identity: {name}")
        report = json.loads(raw)
        if not isinstance(report, dict) or (report.get("schema_version"), report.get("scope"),
                                             report.get("schema_kind"), report.get("run_id")) != (
                1, "build", expected_kind, run_id):
            raise ValueError(f"Arithmetic report scope or run identity differs: {name}")
        reports[name] = report
    return reports


def object_digest(value):
    encoded = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def live_arithmetic(region):
    # These are the source observations used by the product's data-arithmetic count.
    pending = [item["state"]["registers"][0] for item in region["exits"] if item["kind"] == RETURN_EXIT]
    for effect in region["effects"]:
        pending.extend([effect["address"], *effect["arguments"]])
    phi_inputs = {phi["id"]: [item["value"] for item in phi["incoming"]]
                  for block in region["blocks"] for phi in block["phis"]}
    values = region["values"]
    visited = set()
    while pending:
        location = pending.pop()
        if location is None or location in visited:
            continue
        if type(location) is not int or not 0 <= location < len(values):
            raise ValueError("Invalid value referenced by the original arithmetic observations")
        visited.add(location)
        pending.extend(values[location]["operands"])
        pending.extend(phi_inputs.get(location, ()))
    return [(location, values[location]) for location in sorted(visited) if values[location]["operation"] in ARITHMETIC_OPERATIONS]


def correlate_source_windows(analysis, lift, selected, image, input_sha):
    if any(report["input_sha256"] != input_sha for report in (analysis, lift)):
        raise ValueError("Arithmetic source reports identify a different original PE")
    if analysis["accepted"] is not True or lift["complete"] is not True:
        return [], "original-source-analysis-incomplete"
    regions = [region for region in lift["regions"] if region["id"] == ARITHMETIC_REGION]
    if len(regions) != 1 or not any(row["region"] == ARITHMETIC_REGION and row["status"] == "verified-structure"
                                    for row in lift["structural_verification"]):
        return [], "original-arithmetic-region-not-verified"
    region = regions[0]
    live = live_arithmetic(region)
    if not live or len(live) != selected["source_arithmetic_count"]:
        return [], "aggregate-arithmetic-count-does-not-identify-the-selected-sites"
    arithmetic = defaultdict(list)
    for location, value in live:
        arithmetic[value["block"]].append((location, value))
    blocks = {row["id"]: row for row in region["blocks"]}
    if len(blocks) != len(region["blocks"]):
        raise ValueError("Duplicated original source block in arithmetic report")
    instructions = {}
    for row in analysis["instructions"]:
        if row["region_id"] == ARITHMETIC_REGION:
            if row["rva"] in instructions:
                raise ValueError("Ambiguous original instruction in arithmetic report")
            instructions[row["rva"]] = row

    # Each reported source block must resolve to the instruction bytes in the original PE.
    pe = PeBytes(image)
    matched = Counter()
    windows = []
    for window in selected["windows"]:
        block_ids = list(window["blocks"])
        if window.get("predication") is not None:
            block_ids.extend(block for arm in window["predication"]["arms"] for block in arm["blocks"])
        block_ids = list(dict.fromkeys(block_ids))
        if not any(block in arithmetic for block in block_ids):
            continue
        source_blocks = []
        sites = []
        for block_id in block_ids:
            block = blocks[block_id]
            instruction = instructions[block["rva"]]
            size = len(bytes.fromhex(instruction["bytes"]))
            if not size:
                raise ValueError("An arithmetic source block has no original instruction bytes")
            witness = pe.witness(block["rva"], size)
            if any(witness[key] != instruction[key] for key in ("file_offset", "bytes")):
                raise ValueError("Arithmetic source window bytes do not match the original PE")
            source_blocks.append({**witness, "block": block_id, "substep": block["substep"]})
            for location, value in arithmetic.get(block_id, ()):
                if location not in block["values"]:
                    raise ValueError("An arithmetic value is outside its declared original source block")
                matched[location] += 1
                sites.append({"rva": block["rva"], "substep": block["substep"], "position": value["position"],
                              "value": location, "bits": value["bits"], "operation": ARITHMETIC_OPERATIONS[value["operation"]]})
        source_window = {"plan_window": window, "source_blocks": source_blocks, "arithmetic_sites": sites}
        windows.append({**source_window, "source_window_sha256": object_digest(source_window)})
    if matched != Counter(location for location, _ in live):
        return [], "selected-windows-do-not-uniquely-cover-live-source-arithmetic"
    return windows, None


def arithmetic_samples(native, expected_ids, kind, product, observed):
    if observed.get("worker_exit_code") != 0 or observed.get("artifact") != product:
        raise ValueError("No successful native replay of this published file")
    worker = observed["run"]
    if (worker.get("format"), worker.get("mode"), worker.get("artifact")) != (kind, "circuit", product):
        raise ValueError("Native replay was not for this format, arithmetic mode and publication")
    samples = worker["samples"]
    originals = [row for row in native["cases"] if row["command"]["argv"][1] == "circuit"]
    if (not expected_ids or Counter(expected_ids) != Counter(row["id"] for row in originals) or
            Counter(expected_ids) != Counter(row["case"] for row in samples)):
        raise ValueError("Native arithmetic sample identities differ from the registered cases")
    oracle = {row["id"]: row for row in originals}
    results = []
    for sample in samples:
        original = oracle[sample["case"]]
        expected = original["expected"]
        if (set(expected) != {"returned"} or sample.get("actual") != expected or sample.get("expected") != expected or
                original["actual"][kind].get("returned") != expected["returned"] or
                (kind == "exe" and sample.get("exit_code") != 0)):
            raise ValueError(f"Native arithmetic observation differs: {sample['case']}")
        results.append({"case_id": sample["case"], "returned": expected["returned"]})
    return results


def inspect_arithmetic_selection(folder, published, row, manifest, expected_ids, root):
    """Bind the chosen carry circuit to the stage reports, PE bytes and native results."""
    run_id = row["build"]["run_id"]
    reports = report_documents(folder, row["report_files"], run_id)
    evidence, coverage = reports["evidence.json"], reports["coverage.json"]
    rewrite, frame, receipt = reports["region-rewrite.json"], reports["frame-audit.json"], reports["publication.json"]
    native = read_json(manifest)
    kind = row["format"]
    original = native["inputs"][kind]
    image = manifest.with_name(original["file"])
    if identity(image) != original or row["inputs"]["image"]["sha256"] != original["sha256"]:
        raise ValueError("Original input differs from the native arithmetic oracle")
    product = identity(published)
    if published.suffix.lower() != f".{kind}" or product != row["output_after"]["artifact"]:
        raise ValueError("Published arithmetic file changed after capture")
    source_sha = original["sha256"]
    product_sha = product["sha256"]
    if (evidence["backend"] != "regionvm" or (evidence["stage"], evidence["status"]) != ("verification", "verified") or
            evidence["region_rewrite_file"] != "region-rewrite.json" or evidence["publication_file"] != "publication.json" or
            evidence["project_sha256"] != row["inputs"]["project"]["sha256"] or
            (receipt["stage"], receipt["status"]) != ("publication", "published") or
            coverage["actual_profile"] != "max" or frame["max_profile_verified"] is not True):
        raise ValueError("Arithmetic run has no verified publication chain")
    if (any(report["input_pe_sha256"] != source_sha for report in (evidence, rewrite, frame)) or
            evidence["input_sha256"] != source_sha or receipt["product_pe_sha256"] != product_sha or
            any(report["verified_staged_pe_sha256"] != product_sha for report in (evidence, coverage, frame))):
        raise ValueError("Arithmetic input, verified stage and published PE identities do not agree")

    regions = [items["regions"] for items in (rewrite, frame)]
    if any(len(items) != 1 or items[0]["region_id"] != ARITHMETIC_REGION for items in regions):
        raise ValueError("Arithmetic request does not have one matching selected region")
    planned, audited = (items[0] for items in regions)
    ordinal = planned["selected_candidate"]
    matching = [candidate for candidate in planned["candidates"] if candidate["ordinal"] == ordinal]
    if type(ordinal) is not int or len(matching) != 1 or audited["candidate"] != ordinal:
        raise ValueError("Published frame uses a different candidate from the selected arithmetic plan")
    selected = matching[0]
    family = selected["carry_circuit"]
    if (family not in CARRY_FAMILIES or selected["native_result"] != "verified" or
            selected.get("frame_verified") is not True or audited["complete"] is not True or
            not audited["normal_samples"] or not audited["source_stage_count"] or
            audited["source_stage_count"] != len(audited["stages"]) or not audited["machine_spans"]):
        raise ValueError("The selected arithmetic candidate lacks its finite frame witness")
    windows = selected["windows"]
    graph_sha = object_digest(windows)
    if not windows or graph_sha != selected["window_graph_sha256"]:
        raise ValueError("Selected arithmetic window graph differs from its recorded identity")
    records = [item for item in coverage["records"] if item.get("region_id") == ARITHMETIC_REGION]
    if not records or any(item.get("selected_backend") != "regionvm" or item.get("status") != "verified" or
                          not item.get("installed_entry_rva") or not item.get("native_code") for item in records):
        raise ValueError("No verified installed arithmetic entry in this publication")

    samples = arithmetic_samples(native, expected_ids, kind, product, row["protected_execution"])
    source_windows = []
    window_reason = "missing-captured-source-lift-or-ownership-report"
    captured_names = {item["file"] for item in row["report_files"]}
    if SOURCE_REPORT_KINDS.keys() <= captured_names:
        if evidence.get("source_analysis_file") != "source-analysis.json" or evidence.get("source_lift_file") != "source-lift.json":
            raise ValueError("Arithmetic source reports were not linked from the build evidence")
        source = report_documents(folder, row["report_files"], run_id, SOURCE_REPORT_KINDS)
        source_windows, window_reason = correlate_source_windows(source["source-analysis.json"], source["source-lift.json"],
                                                                  selected, image, source_sha)
        reports.update(source)
    report_artifacts = {
        item["file"]: {"uri": (folder / item["file"]).relative_to(root).as_posix(),
                       "bytes": item["bytes"], "sha256": item["sha256"]}
        for item in row["report_files"] if item["file"] in reports
    }
    return {
        "format": kind, "run_id": run_id, "input_pe_sha256": source_sha, "product_pe_sha256": product_sha,
        "verified_staged_pe_sha256": frame["verified_staged_pe_sha256"],
        "region_id": ARITHMETIC_REGION, "selected_candidate": ordinal, "carry_family": family,
        "selected_native_sha256": selected["native_sha256"],
        "local_circuit": selected["local_circuit"], "window_graph_sha256": graph_sha,
        "selected_windows": windows, "installed_entry_rvas": [item["installed_entry_rva"] for item in records],
        "source_arithmetic_windows": source_windows, "source_window_binding_reason": window_reason,
        "recorded_frame_stages": audited["source_stage_count"], "recorded_machine_spans": len(audited["machine_spans"]),
        "native_samples": samples, "executed_consumer_locations": None, "independently_observed_live_output_effects": None,
        "report_artifacts": report_artifacts,
        "native_manifest": artifact(manifest, root),
    }


def summarize_arithmetic_selections(rows):
    observations = []
    by_run = defaultdict(set)
    by_product = defaultdict(set)
    for row in rows:
        if row.get("arithmetic_selection") and row["status"] != "fail":
            selected = row["arithmetic_selection"]
            run = selected["run_id"]
            product = selected["product_pe_sha256"]
            identity_fields = ("format", "input_pe_sha256", "region_id", "selected_candidate", "carry_family",
                               "local_circuit", "window_graph_sha256", "selected_native_sha256")
            bound_windows = tuple(sorted(window["source_window_sha256"] for window in selected["source_arithmetic_windows"]))
            claim = (*[selected[key] for key in identity_fields], bound_windows)
            by_run[run].add((product, claim))
            by_product[product].add(claim)
            observations.append(selected)
    conflicting_runs = {run for run, claims in by_run.items() if len(claims) > 1}
    conflicting_products = {product for product, claims in by_product.items() if len(claims) > 1}
    selections = {}
    source_windows = defaultdict(lambda: defaultdict(set))
    for selected in observations:
        run, product = selected["run_id"], selected["product_pe_sha256"]
        if run in conflicting_runs or product in conflicting_products:
            continue
        selections[(run, product)] = selected
        for window in selected["source_arithmetic_windows"]:
            key = (selected["format"], selected["input_pe_sha256"], selected["region_id"], window["source_window_sha256"])
            source_windows[key][selected["carry_family"]].add(product)

    groups = []
    for (kind, source, region, window), products in sorted(source_windows.items()):
        paired = len({product for items in products.values() for product in items}) > 1 and set(products) == set(CARRY_FAMILIES)
        groups.append({"format": kind, "input_pe_sha256": source, "region_id": region, "source_window_sha256": window,
                       "selected_products_by_family": {family: sorted(items) for family, items in sorted(products.items())},
                       "two_families_selected": paired})
    families = {item["carry_family"] for item in selections.values()}
    return {"observed_carry_families": sorted(families), "missing_carry_families": sorted(set(CARRY_FAMILIES) - families),
            "selection_count": len(selections), "selections": list(selections.values()), "same_source_window_groups": groups,
            "conflicting_run_ids": sorted(conflicting_runs), "conflicting_product_pe_sha256": sorted(conflicting_products),
            "cross_input_equivalence": "not_verified", "cross_format_equivalence": "not_verified",
            "executed_carry_families": None}
