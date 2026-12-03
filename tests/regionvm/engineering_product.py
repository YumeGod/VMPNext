"""Reconcile fresh public RegionVM project requests with ordinary CLI and load evidence."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import sys
import xml.etree.ElementTree as ET

from engineering_evidence import artifact, combined_status, read_json, sha256, write_json


PUBLIC_FIXTURES = Path(__file__).resolve().parent / "fixtures"
sys.path.insert(0, str(PUBLIC_FIXTURES / "source-ownership"))
from make_business_projects import NEGATIVE_CALL_EVIDENCE
from replay_business_product import replay_published
from replay_product import identity, run_case
from run_business_console import MODES, verdict
from engineering_arithmetic import inspect_arithmetic_selection, summarize_arithmetic_selections


REQUIRED_NATIVE_WITNESSES = {
    "whole-region-rewrite": ["two-verified-complete-candidates", "executed-entries-edges-and-private-returns", "external-effects-and-abi"],
    "multiple-output-circuit": ["two-circuit-families", "executed-consumer-locations", "both-live-output-effects"],
    "pure-window-two-arms": ["executed-arm-and-join-pcs", "joined-value-feeds-later-loop", "unselected-arm-has-no-effects"],
    "private-object-scan": ["full-capacity-physical-address-order", "verified-access-widths-and-exact-fault-pc", "same-backing-base-for-both-indices"],
}


def confined(root, name):
    path = (root / name).resolve(strict=True)
    if not path.is_relative_to(root.resolve()):
        raise ValueError(f"Fixture path escapes its directory: {name}")
    return path


def selectors(project):
    protection = ET.parse(project).getroot().find("Protection")
    return [(region.attrib["Id"], ", ".join(f"{name}={member.attrib[name]}"
                                           for name in ("MapAddress", "RVA", "Index") if name in member.attrib))
            for region in protection.findall("./Regions/Region") for member in region.findall("Member")]


def registered_business_case(row, declared):
    registration = row["id"]
    if registration in MODES and not row.get("expected_rejection"):
        business_case = registration
    else:
        variants = {f"c07-record-stream-{variant}": reason for variant, reason in NEGATIVE_CALL_EVIDENCE.items()}
        if registration not in variants or row.get("expected_rejection") != variants[registration]:
            raise ValueError("The registry does not identify a known business project or rejection variant")
        business_case = "c07-record-stream"
    if "business_case" in row and row["business_case"] != business_case:
        raise ValueError("The registered business case disagrees with the project identifier")
    expected = [(business_case, f"MapAddress={member}") for member in row["members"]]
    if not declared or Counter(declared) != Counter(expected):
        raise ValueError("Business project does not match its registered region and member selectors")
    return business_case


def request_coverage(row, output, declared):
    if row["report_count"] != 1:
        raise ValueError("Expected one report for this CLI request")
    folder = confined(output, row["report_dir"])
    coverage_path = confined(folder, "coverage.json")
    evidence_path = confined(folder, "evidence.json")
    evidence = read_json(evidence_path)
    coverage = read_json(coverage_path)
    run_id = row["build"]["run_id"]
    if (not run_id or evidence.get("schema_version") != 1 or evidence.get("scope") != "build" or
            evidence.get("schema_kind") != "regionvm-build-result" or coverage.get("schema_version") != 1 or
            coverage.get("scope") != "build" or coverage.get("schema_kind") != "regionvm-build-request-coverage" or
            run_id != evidence.get("run_id") or run_id != coverage.get("run_id") or run_id != folder.name):
        raise ValueError("Build report does not identify this CLI invocation")
    records = [item for item in coverage["records"] if item.get("region_id") is not None]
    if Counter((item["region_id"], item["input_selector"]) for item in records) != Counter(declared):
        raise ValueError("Coverage differs from the original project declarations")
    count = coverage["denominator"]
    parsed = len(declared)
    if any("parsed" in item for item in records):
        if any(type(item.get("parsed")) is not bool for item in records):
            raise ValueError("Coverage contains invalid member parse states")
        parsed = sum(item["parsed"] for item in records)
    if declared and (count["requested"] != len(declared) or count["parsed"] != parsed):
        raise ValueError("Coverage count differs from the original project declarations")
    if any(count[key] is not None and (type(count[key]) is not int or not 0 <= count[key] <= len(records))
           for key in ("requested", "parsed", "resolved", "frozen", "materialized", "linked", "verified")):
        raise ValueError("Coverage contains an invalid member count")
    return {"build_run_id": run_id, "denominator": coverage["denominator"], "records": records,
            "actual_profile": coverage["actual_profile"], "script_sha256": evidence.get("script_sha256"),
            "evidence": artifact(evidence_path, output.parent),
            "coverage": artifact(coverage_path, output.parent), "configuration_sha256": evidence["configuration_sha256"]}


def observed_request(output, console, image, project, row, timeout, declared, project_entry=False):
    entry = run_case(output, console, image, project.parent, {**row, "project": project.name},
                     project_entry=project_entry, timeout=timeout)
    if entry["observation_timed_out"]:
        return {**entry, "status": "blocked", "reason": "cli-observation-timeout"}
    try:
        entry["request_coverage"] = request_coverage(entry, output, declared)
    except (OSError, KeyError, TypeError, ValueError) as exc:
        return {**entry, "status": "fail" if entry["exit_code"] == 0 else "blocked",
                "reason": "missing-or-invalid-build-coverage", "detail": str(exc)}
    entry["declared_members"] = [{"region_id": region, "input_selector": selector} for region, selector in declared]
    return entry


def ordinary_case(output, console, manifest, row, timeout, project_entry=False, project_override=None):
    fixture = manifest.parent
    image = confined(fixture, row["artifact"])
    project = project_override or confined(fixture, row["project"])
    declared = selectors(project)
    row = {**row, "business_case": registered_business_case(row, declared)}
    native = read_json(manifest)
    native_image = native["inputs"][row["format"]]
    if identity(confined(fixture, native_image["file"])) != native_image or native_image["sha256"] != row["artifact_sha256"]:
        raise ValueError("Project image differs from the native oracle image")
    for file, key in ((image, "artifact_sha256"), (project, "project_sha256"), (image.with_suffix(".map"), "map_sha256")):
        if sha256(file) != row[key]:
            raise ValueError(f"Unexpected fixture identity: {key}")
    request = observed_request(output, console, image, project, row, timeout, declared, project_entry)
    request["registered_project"] = row["project"]
    request["publication_status"] = "not_run" if "status" in request else "not_published"
    request["native_execution_status"] = "not_run"
    if "status" in request:
        return request
    outcome = verdict(request)
    request["outcome"] = outcome
    if row.get("expected_rejection"):
        passed = outcome == "strict-rejection" and row["expected_rejection"] in request["diagnostic_tags"]
        return {**request, "status": "pass" if passed else "fail",
                "reason": row["expected_rejection"] if passed else "expected-rejection-not-observed"}
    if outcome != "published":
        return {**request, "status": "fail", "reason": request.get("build", {}).get("reason") or outcome}
    request["publication_status"] = "published"
    coverage = request["request_coverage"]
    records = coverage["records"]
    installed = (coverage["actual_profile"] == "max" and coverage["denominator"]["verified"] == len(declared) and
                 all(item["status"] == "verified" and item["selected_backend"] == "regionvm" and
                     item["source_rva"] and item["installed_entry_rva"] and item["native_code"] for item in records))
    product = request["output_after"]["artifact"]
    mode = MODES[row["business_case"]]
    load = replay_published(output / request["name"] / product["file"], row["format"], mode, manifest, product)
    request["protected_execution"] = load
    samples = load.get("run", {}).get("samples", [])
    expected_samples = read_json(PUBLIC_FIXTURES / "business" / "cases.json")[mode]
    matched = Counter(item["case"] for item in samples) == Counter(item["id"] for item in expected_samples)
    request["installed_entries_match"] = installed
    request["native_execution_status"] = ("pass" if load["behavior_matches"] and matched else
                                          "fail" if load.get("worker_exit_code") is not None else "blocked")
    if not installed or request["native_execution_status"] == "fail":
        return {**request, "status": "fail", "reason": "published-entry-or-native-execution-mismatch"}
    if request["native_execution_status"] == "blocked":
        return {**request, "status": "blocked", "reason": "fresh-native-execution-evidence-unavailable"}
    if any(item.get("fault_source_mapping") == "unverified" for item in samples):
        return {**request, "status": "blocked", "reason": "native-fault-source-mapping-unverified"}
    if mode == "circuit":
        try:
            request["arithmetic_selection"] = inspect_arithmetic_selection(
                confined(output, request["report_dir"]), output / request["name"] / product["file"],
                request, manifest, [item["id"] for item in expected_samples], output.parent,
            )
        except (OSError, KeyError) as exc:
            request["arithmetic_evidence"] = {"status": "blocked", "detail": str(exc)}
        except (TypeError, ValueError) as exc:
            request["arithmetic_evidence"] = {"status": "fail", "detail": str(exc)}
    return {**request, "status": "pass", "reason": None}


def focused_cases(output, console, manifest, timeout):
    native = read_json(manifest)
    image = confined(manifest.parent, Path("ordinary") / "exe" / native["inputs"]["exe"]["file"])
    if identity(image) != native["inputs"]["exe"]:
        raise ValueError("Focused negative fixture does not match the fresh native Win64 EXE")
    generated = output / "negative-projects"
    generated.mkdir()
    fixture_name = os.path.relpath(image, generated)
    start = f'<Document Version="2"><Protection InputFileName="{fixture_name}" VMBackend="regionvm">'
    region = '<Regions><Region Id="valid"><Member MapAddress="FixtureCircuit"/></Region></Regions>'
    mixed = ('<Regions><Region Id="valid"><Member MapAddress="FixtureCircuit"/></Region>'
             '<Region Id="unresolved"><Member MapAddress="MissingAcceptanceEntry"/></Region></Regions>')
    endings = [
        ("malformed-project", '<Regions><Region Id="broken&undefined;"/>' + '</Regions></Protection></Document>',
         "invalid-project-xml", []),
        ("malformed-script", region + '</Protection><Script><![CDATA[function (]]></Script></Document>',
         "regionvm-script-error", [("valid", "MapAddress=FixtureCircuit")]),
        ("two-requests-unresolved-entry", mixed + '</Protection></Document>', "unresolved-member",
         [("valid", "MapAddress=FixtureCircuit"), ("unresolved", "MapAddress=MissingAcceptanceEntry")]),
    ]
    for name, xml, reason, declared in endings:
        project = generated / (name + ".vmp")
        project.write_text(start + xml, encoding="utf-8")
        row = {"name": name, "expected_rejection": reason}
        try:
            entry = observed_request(output, console, image, project, row, timeout, declared)
        except (KeyError, OSError, TypeError, ValueError) as exc:
            yield {**row, "status": "blocked", "reason": "negative-evidence-unavailable", "detail": str(exc)}
            continue
        if "status" in entry:
            yield entry
            continue
        build = entry["build"]
        no_publication = not entry.get("publication") and build["product_pe_sha256"] is None and not entry["leftover_staging_files"]
        diagnostic = reason in entry["diagnostic_tags"]
        if name == "malformed-script":
            diagnostic = (build["stage"] == "project-script" and
                          entry["request_coverage"]["script_sha256"] == hashlib.sha256(b"function (").hexdigest())
        valid = (entry["exit_code"] == 1 and diagnostic and build["reason"] == reason and
                 entry["old_output_unchanged"] and no_publication and entry["inputs_unchanged"] and
                 build["project_sha256"] == entry["inputs"]["project"]["sha256"])
        if name == "two-requests-unresolved-entry":
            valid &= "MissingAcceptanceEntry" in (build["diagnostic_selector"] or "")
        yield {**entry, "status": "pass" if valid else "fail",
               "reason": reason if valid else "expected-rejection-not-observed"}


def layout_identity(output, row):
    folder = confined(output, row["report_dir"])
    report = read_json(confined(folder, "evidence.json"))
    plan = confined(folder, report["region_rewrite_file"])
    rewrite = read_json(plan)
    if rewrite["run_id"] != row["build"]["run_id"] or rewrite["input_pe_sha256"] != row["artifact_sha256"]:
        raise ValueError("Selected seed plan does not match its publication")
    product = row["output_after"]["artifact"]
    receipt = row["publication"]
    if (product != row["protected_execution"]["artifact"] or
            (receipt.get("stage"), receipt.get("status"), receipt.get("run_id"), receipt.get("product_pe_sha256")) !=
            ("publication", "published", row["build"]["run_id"], product["sha256"])):
        raise ValueError("Seed plan was not loaded from the same published PE")
    regions = []
    for region in rewrite["regions"]:
        candidate = next((item for item in region["candidates"] if item["ordinal"] == region["selected_candidate"]), None)
        if not candidate or candidate["native_result"] != "verified" or not candidate["native_sha256"]:
            raise ValueError("Region has no verified selected candidate")
        regions.append({"id": region["region_id"], "machine_sha256": candidate["native_sha256"],
                        "graph_sha256": candidate["window_graph_sha256"], "native_bytes": candidate["native_bytes"],
                        "transitions": candidate["lowered_transitions"]})
    if not regions:
        raise ValueError("No selected candidate regions")
    canonical = json.dumps(sorted(regions, key=lambda item: item["id"]), sort_keys=True, separators=(",", ":"))
    return {"normalized_sha256": hashlib.sha256(canonical.encode()).hexdigest(), "source": artifact(plan, output.parent),
            "input_pe_sha256": row["artifact_sha256"], "product_pe_sha256": product["sha256"],
            "project_sha256": row["project_sha256"], "map_sha256": row["map_sha256"],
            "configuration_sha256": row["request_coverage"]["configuration_sha256"]}


def seed_checks(output, console, manifest, rows, timeout):
    results = []
    for kind in ("exe", "dll"):
        pair = [row for row in rows if row["name"] in (f"{kind}-c02-control", f"{kind}-c02-control-project-entry")]
        if len(pair) != 2 or any(row.get("native_execution_status") != "pass" or not row.get("installed_entries_match") for row in pair):
            results.append({"format": kind, "status": "blocked", "reason": "needs-two-verified-c02-publications"})
            continue
        row = pair[0]
        try:
            if any(item["format"] != kind or item["public_seed"] != row["public_seed"] for item in pair):
                raise ValueError("Fixed-seed rows use different formats or seeds")
            first, second = (layout_identity(output, item) for item in pair)
            project = ET.parse(confined(manifest.parent, row["registered_project"]))
            protection = project.getroot().find("Protection")
            if protection.attrib["RegionVMSeed"] != row["public_seed"]:
                raise ValueError("Fixed seed differs from its registered public value")
            alternate_seed = "a9" * 32
            protection.set("RegionVMSeed", alternate_seed)
            alternate_path = output / f"{kind}-alternate-seed.vmp"
            project.write(alternate_path, encoding="utf-8", xml_declaration=True)
            alternate = {**row, "name": f"{kind}-c02-control-alternate-seed", "project": row["registered_project"],
                         "project_sha256": sha256(alternate_path),
                         "public_seed": alternate_seed}
            alternate = ordinary_case(output, console, manifest, alternate, timeout, project_override=alternate_path)
            rows.append(alternate)
            if alternate.get("native_execution_status") != "pass" or not alternate.get("installed_entries_match"):
                results.append({"format": kind, "status": alternate["status"], "reason": alternate["reason"],
                                "same_seed": [first, second]})
                continue
            third = layout_identity(output, alternate)
            same_input = all(first[key] == second[key] == third[key] for key in ("input_pe_sha256", "map_sha256"))
            same_configuration = all(first[key] and first[key] == second[key] for key in ("project_sha256", "configuration_sha256"))
            recreated = first["normalized_sha256"] == second["normalized_sha256"]
            changed = first["normalized_sha256"] != third["normalized_sha256"] and first["product_pe_sha256"] != third["product_pe_sha256"]
            reproduced = same_input and same_configuration and recreated and changed
            results.append({"format": kind, "status": "pass" if reproduced else "fail",
                            "reason": None if reproduced else "fixed-or-alternate-seed-plan-mismatch",
                            "same_seed": [first, second], "alternate_seed": third,
                            "same_input": same_input, "same_configuration": same_configuration,
                            "equal_fixed_seed_pe_bytes": first["product_pe_sha256"] == second["product_pe_sha256"]})
        except (ET.ParseError, KeyError, OSError, TypeError, ValueError) as exc:
            results.append({"format": kind, "status": "blocked", "reason": str(exc)})
    return {"status": combined_status(*(row["status"] for row in results)), "formats": results,
            "random_to_fixed": "not_run", "worker_count_variation": "not_run"}


def mechanism_coverage(rows, native):
    cases = read_json(PUBLIC_FIXTURES / "business" / "cases.json")["mechanisms"]
    mechanisms = {name: [name] for name in cases}
    mechanisms["whole-region-rewrite"] = ["c02-control", "c07-record-stream"]
    result = []
    manifest_cases = native.get("required_product_mechanisms")
    for name, projects in mechanisms.items():
        required = {f"{kind}-{project}" for kind in ("exe", "dll") for project in projects}
        published = [row for row in rows if row["name"] in required and row.get("outcome") == "published"]
        successful = [row["name"] for row in published if row.get("native_execution_status") == "pass"]
        compared = {"exe": {}, "dll": {}}
        for row in published:
            for sample in row.get("protected_execution", {}).get("run", {}).get("samples", []):
                if sample["case"] in cases[name]:
                    compared[row["format"]][sample["case"]] = sample["behavior_matches"]
        registered = (manifest_cases or {}).get(name, {})
        agrees = registered.get("native_cases") == cases[name] if manifest_cases is not None else None
        native_samples = [
            {"case_id": case, "format": kind, "status": "pass" if compared[kind].get(case) is True else
             "fail" if compared[kind].get(case) is False else "blocked"}
            for kind in ("exe", "dll") for case in cases[name]
        ]
        # The current business replay verifies outputs and recorded effects. It does
        # not observe machine PC/addresses on the path through these mechanisms.
        witness_checks = [{"id": requirement, "status": "blocked", "reason": "not-observed-in-business-replay"}
                          for requirement in REQUIRED_NATIVE_WITNESSES[name]]
        arithmetic = None
        if name == "multiple-output-circuit":
            arithmetic = summarize_arithmetic_selections(published)
            witness_checks[0]["reason"] = "neither-carry-family-has-a-hash-linked-machine-execution-trace"
            invalid = [row["name"] for row in published if row.get("arithmetic_evidence", {}).get("status") == "fail"]
            conflict = arithmetic["conflicting_run_ids"] or arithmetic["conflicting_product_pe_sha256"]
            paired = any(group["two_families_selected"] for group in arithmetic["same_source_window_groups"])
            carry_status = "fail" if invalid or conflict else "pass" if paired else "blocked"
            witness_checks.insert(0, {
                "id": "two-selected-circuit-families-same-source-window", "status": carry_status, "invalid_requests": invalid,
                "observed_families": arithmetic["observed_carry_families"], "missing_families": arithmetic["missing_carry_families"],
                "reason": None if carry_status == "pass" else "unpaired-or-invalid-source-window-selection",
            })
        checked = combined_status(
            "pass" if agrees else "fail" if agrees is False else "blocked",
            *(row["status"] for row in rows if row["name"] in required and row["status"] == "fail"),
            *(row["status"] for row in native_samples), *(row["status"] for row in witness_checks),
        )
        result.append({"kind": name, "status": checked, "required_native_samples": cases[name],
                       "projects": projects,
                       "fresh_manifest_registration_matches": agrees,
                       "loaded_requests": successful, "missing_publication_or_load": sorted(required - set(successful)),
                       "native_samples": native_samples, "native_witness_checks": witness_checks,
                       "missing_native_witnesses": [row["id"] for row in witness_checks if row["status"] != "pass"],
                       "arithmetic_selection": arithmetic})
    return result


def product_requests(output, console, manifest, timeout, inventory_errors):
    output.mkdir()
    expected = {(kind, name): None for kind in ("exe", "dll") for name in MODES}
    expected.update({(kind, f"c07-record-stream-{suffix}"): reason for kind in ("exe", "dll")
                     for suffix, reason in NEGATIVE_CALL_EVIDENCE.items()})
    try:
        native = read_json(manifest)
        registry = confined(manifest.parent, "ordinary/projects.json")
        if identity(registry) != native["ordinary_project_registry"]:
            raise ValueError("Project registry differs from the fresh native manifest")
        registered = read_json(registry)["projects"]
        choices = {(row["format"], row["id"]): row for row in registered}
        if len(choices) != len(registered):
            raise ValueError("Duplicate product request identifiers")
    except (KeyError, OSError, TypeError, ValueError) as exc:
        return {"requests": [], "status": "blocked", "reason": "product-registry-unavailable", "detail": str(exc)}
    rows = []
    for (kind, project_id), rejection in expected.items():
        name = f"{kind}-{project_id}"
        row = choices.get((kind, project_id))
        if not row:
            rows.append({"name": name, "format": kind, "status": "blocked", "reason": "required-product-request-missing",
                         "expected_rejection": rejection})
            continue
        if row.get("expected_rejection") != rejection:
            rows.append({"name": name, "format": kind, "status": "fail", "reason": "product-expectation-mismatch",
                         "expected_rejection": rejection})
            continue
        def run_requested(project_entry):
            case = {**row, "name": name + ("-project-entry" if project_entry else "")}
            try:
                image_dir = Path(case["artifact"]).parent
                assets = {Path("business") / image_dir / Path(case["artifact"]).name,
                          Path("business") / image_dir / Path(case["artifact"]).with_suffix(".map").name,
                          Path("business") / case["project"],
                          *(Path("business") / item["file"] for item in native["inputs"].values())}
                if case["external_call_contract"]:
                    assets.update(Path(path) for path in inventory_errors if Path(path).parent == Path("business") / image_dir and
                                  Path(path).suffix.lower() in (".json", ".pdb", ".dll"))
                if any(asset.as_posix() in inventory_errors for asset in assets):
                    raise ValueError("One of this request's fixture assets no longer matches the standard Test inventory")
                return ordinary_case(output, console, manifest, case, min(timeout, 90) if rejection else timeout, project_entry)
            except (ET.ParseError, KeyError, OSError, TypeError, ValueError) as exc:
                return {**case, "status": "blocked", "reason": "product-input-or-evidence-invalid", "detail": str(exc)}
        if project_id == "c02-control":
            with ThreadPoolExecutor(max_workers=2) as pool:
                rows.extend(pool.map(run_requested, (False, True)))
        else:
            rows.append(run_requested(False))
    try:
        rows.extend(focused_cases(output, console, manifest, min(timeout, 90)))
    except (KeyError, OSError, TypeError, ValueError) as exc:
        rows.append({"name": "focused-negative-projects", "status": "blocked", "reason": str(exc)})
    extras = sorted(name for _, name in choices.keys() - expected.keys())
    if extras:
        rows.append({"name": "unregistered-product-requests", "status": "fail", "reason": "requests-not-registered",
                     "requests": extras})
    seeds = seed_checks(output, console, manifest, rows, timeout)
    ids = Counter(item["request_coverage"]["build_run_id"] for item in rows if "request_coverage" in item)
    for row in rows:
        if "request_coverage" in row and ids[row["request_coverage"]["build_run_id"]] != 1:
            row.update(status="fail", reason="duplicate-product-build-run-id")
    mechanisms = mechanism_coverage(rows, native)
    request_status = combined_status(*(row["status"] for row in rows))
    for row in rows:
        if row.get("expected_rejection"):
            row["acceptance_status"] = row["status"]
            continue
        project = row.get("business_case")
        applicable = [mechanism["status"] for mechanism in mechanisms if project in mechanism["projects"]]
        if project == "c02-control":
            applicable.append(seeds["status"])
        row["acceptance_status"] = combined_status(row["status"], *applicable)
    result = {"registry": artifact(registry, output.parent), "requests": rows, "seed_replay": seeds,
              "mechanisms": mechanisms, "request_status": request_status,
              "status": combined_status(request_status, seeds["status"], *(row["status"] for row in mechanisms))}
    write_json(output / "requests.json", result)
    return result
