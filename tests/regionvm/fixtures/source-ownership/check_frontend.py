"""Replay public source-ownership inputs through the ordinary console."""

from collections import Counter
import json
from pathlib import Path
import re
import subprocess
import sys
from time import perf_counter_ns


REASONS = {
    "loop-private-call": "backend-not-ready",
    "one-owner-shared-tail": "backend-not-ready",
    "two-owner-shared-tail": "conflicting-region-ownership",
    "outside-interior": "external-edge-into-private-code",
    "middle-first": "member-not-instruction-boundary",
    "middle-last": "member-not-instruction-boundary",
    "unbounded-indirect-call": "unresolved-indirect-target",
    "bounded-indirect-table": "backend-not-ready",
    "data-export-as-code": "non-code-member",
}


class Checks:
    def __init__(self):
        self.rows = []

    def equal(self, name, actual, expected):
        self.rows.append({"check": name, "status": "passed" if actual == expected else "failed",
                          "actual": actual, "expected": expected})

    def match(self, description, rows, **expected):
        keys = tuple(expected)
        actual = [{key: row.get(key) for key in keys} for row in rows
                  if all(row.get(key) == expected[key] for key in keys)]
        self.equal(description, actual, [expected])


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def registration_status(data):
    lines = data.decode("utf-8", errors="replace").splitlines()
    for line in lines[:3]:
        if line.startswith(("Registered to:", "注册给:", "Зарегистрировано на:", "Enregistré à:")):
            return "registered_banner"
        if line.strip() in ("Unregistered Version", "未注册版本", "Незарегистрированная версия",
                            "Version non enregistrée"):
            return "unregistered_banner"
    return "unknown"


def native_imports(image):
    directory, size = image.directories[1]
    names = []
    for offset in range(0, size - 19, 20):
        descriptor = image.unpack("<IIIII", directory + offset)
        if not any(descriptor):
            break
        name_rva = descriptor[3]
        section = image.section(name_rva)
        remaining = section["rva"] + section["raw_size"] - name_rva
        name = image.read(name_rva, remaining).split(b"\x00", 1)[0].decode("ascii")
        names.append(name.lower())
    return names


def check_original_bytes(check, source, image):
    instructions = source["instructions"]
    invalid = []
    for row in instructions:
        try:
            size = len(bytes.fromhex(row["bytes"]))
            witness = image.witness(row["rva"], size)
            executable = image.section(row["rva"], size)["flags"] & 0x20000000
            if size and executable and row["bytes"] == witness["bytes"] and row["file_offset"] == witness["file_offset"]:
                continue
        except ValueError:
            pass
        invalid.append(row)
    check.equal("all reported original instruction bytes and file offsets", invalid, [])
    check.equal("unique decoded RVAs", len({row["rva"] for row in instructions}), len(instructions))
    check.equal("original instruction evidence present", bool(instructions), True)


def check_metadata(check, source, oracle):
    symbols = oracle["map_symbols"]
    roots = source["roots"]
    for name in ("M2Entry", "M2Alternate", "M2RelocatedEntry"):
        export = oracle["exports"][name]
        is_code = export["kind"] == "code"
        check.match(name + " export provenance", roots, rva=export["target_rva"],
                    kind="export" if is_code else "export-data", name=name, is_code=is_code,
                    origin_rva=export["entry"]["rva"], origin_file_offset=export["entry"]["file_offset"])
    check.match("private helper MAP function", roots, rva=symbols["M2PrivateHelper"],
                kind="map-symbol", name="M2PrivateHelper", is_code=True, external_ingress=False)
    slot = oracle["relocated_entry"]["slot"]
    check.match("code address in DIR64 pointer", roots, rva=symbols["M2Entry"], kind="base-relocation",
                origin_rva=slot["rva"], origin_file_offset=slot["file_offset"], external_ingress=True)
    for name in ("M2Entry", "M2Alternate", "M2TlsCallback"):
        guard = next(row["entry"] for row in oracle["guard_cf"]["targets"] if row["target_rva"] == symbols[name])
        check.match(name + " Guard CF provenance", roots, rva=symbols[name], kind="guard-cf",
                    origin_rva=guard["rva"], origin_file_offset=guard["file_offset"], is_code=True)
    tls = oracle["tls"]["fixture_callback_relocation"]["slot"]
    check.match("TLS callback pointer provenance", roots, rva=symbols["M2TlsCallback"], kind="tls-callback",
                origin_rva=tls["rva"], origin_file_offset=tls["file_offset"], external_ingress=True)
    for row in oracle["unwind"].values():
        check.match("runtime function " + hex(row["begin_rva"]), source["function_ranges"],
                    begin_rva=row["begin_rva"], end_rva=row["end_rva"], unwind_rva=row["unwind_rva"],
                    record_rva=row["record"]["rva"])
    unwind = oracle["unwind"][str(symbols["M2Unwind"])]
    info = unwind["unwind_info"]
    size_before_handler = len(bytes.fromhex(info["bytes"])) - 4
    check.match("unwind language-handler provenance", roots, rva=unwind["handler_rva"], kind="unwind-handler",
                origin_rva=info["rva"] + size_before_handler,
                origin_file_offset=info["file_offset"] + size_before_handler, external_ingress=True)


def check_graph(check, case_id, source, oracle):
    symbols = oracle["map_symbols"]
    edges = source["edges"]
    diagnostics = source["diagnostics"]
    witnesses = {edge["site"]: edge for edge in oracle["direct_edges"]}

    def direct(site, **expect):
        row = witnesses[site]
        kind = {"call": "direct-call", "jmp": "direct-jump"}.get(row["operation"], "branch-taken")
        check.match(site, edges, from_rva=row["source"]["rva"], kind=kind, target_rva=row["target_rva"], **expect)

    if case_id == "loop-private-call":
        check_metadata(check, source, oracle)
        owned = [row for row in source["instructions"] if row["region_id"] == "loop"]
        fields = ("rva", "file_offset", "bytes")
        check.equal("exact owned sequence of original instruction spans",
                    [{key: row[key] for key in fields} for row in owned],
                    [{key: row[key] for key in fields} for row in oracle["owned_span_witnesses"]])
        for site in ("M2PrivateCall", "M2AlternateCall"):
            direct(site, classification="private-call", source_region="loop", target_region="loop")
            row = witnesses[site]
            check.match(site + " continuation", edges, from_rva=row["source"]["rva"],
                        target_rva=row["continuation_rva"], kind="call-continuation",
                        classification="private-control", target_region="loop")
        for site in ("M2EntryZeroBranch", "M2EvenBranch", "M2Backedge"):
            direct(site, classification="private-control", target_region="loop")
            row = witnesses[site]
            check.match(site + " not taken", edges, from_rva=row["source"]["rva"], target_rva=row["continuation_rva"],
                        kind="branch-not-taken", classification="private-control", target_region="loop")
        direct("M2OddJoin", classification="private-control", target_region="loop")
        direct("M2Backedge", classification="private-control", target_region="loop", within_cycle=True)
        direct("M2OutsidePublicCall", classification="public-ingress", source_region=None, target_region="loop")
        public = [row for row in source["public_entries"] if row["rva"] == symbols["M2Alternate"]]
        check.equal("outside caller recorded on public entry",
                    len(public) == 1 and public[0]["region_id"] == "loop" and
                    symbols["M2OutsidePublicCall"] in public[0]["outside_predecessors"], True)
    elif case_id == "one-owner-shared-tail":
        direct("M2ShareLeftJump", classification="private-control", source_region="shared", target_region="shared")
        direct("M2ShareRightJump", classification="private-control", source_region="shared", target_region="shared")
        tail = [row for row in source["instructions"] if row["rva"] == symbols["M2SharedTail"]]
        check.equal("one shared tail with all member claims",
                    [(row["region_id"], sorted(row["member_rvas"])) for row in tail],
                    [("shared", sorted(symbols[name] for name in ("M2ShareLeft", "M2ShareRight", "M2SharedTail")))])
    elif case_id == "two-owner-shared-tail":
        direct("M2ShareLeftJump")
        direct("M2ShareRightJump")
        conflicts = [row for row in diagnostics if row["reason"] == REASONS[case_id]]
        check.equal("shared tail conflict with a member provenance",
                    len(conflicts) == 1 and conflicts[0]["source_rva"] == symbols["M2SharedTail"] and
                    conflicts[0]["conflicting_rva"] in (symbols["M2ShareLeft"], symbols["M2ShareRight"]), True)
    elif case_id == "outside-interior":
        direct("M2OutsideJumpSite")
        check.match("rejected external edge site and target", diagnostics, reason=REASONS[case_id],
                    source_rva=symbols["M2Interior"], conflicting_rva=symbols["M2OutsideJumpSite"])
    elif case_id in ("middle-first", "middle-last"):
        middle = oracle["mid_instruction_rva"]
        containing = next(row["rva"] for row in oracle["owned_span_witnesses"]
                          if row["rva"] < middle < row["rva"] + len(bytes.fromhex(row["bytes"])))
        check.match("mid-instruction selector and original boundary", diagnostics, reason=REASONS[case_id],
                    source_rva=middle, conflicting_rva=containing)
    elif case_id == "unbounded-indirect-call":
        witness = oracle["unknown_dispatch"]["source"]
        dispatch = witness["rva"]
        check.match("original indirect call instruction", source["instructions"], rva=dispatch,
                    file_offset=witness["file_offset"], bytes=witness["bytes"])
        check.match("indirect call without known target", edges, from_rva=dispatch, kind="indirect-call", target_rva=None)
        check.match("selected unknown dispatch rejection", diagnostics, source_rva=dispatch, reason=REASONS[case_id])
    elif case_id == "bounded-indirect-table":
        finite = oracle["finite_dispatch"]
        dispatch = finite["jump_bytes"]["rva"]
        slots = finite["slots"]
        targets = [symbols[name] for name in finite["targets"]]
        for key in ("normalize_bytes", "jump_bytes"):
            witness = finite[key]
            check.match("bound dispatch " + key, source["instructions"], rva=witness["rva"],
                        file_offset=witness["file_offset"], bytes=witness["bytes"], region_id="finite")
        check.match("original index limit comparison", source["instructions"], rva=symbols[finite["bound"]],
                    bytes=bytes((0x83, 0xF9, finite["upper_inclusive"])).hex(), region_id="finite")
        direct("M2FiniteOutOfRange", classification="private-control", target_region="finite")
        check.match("proved index, guard, table and ordered targets", source["complete_target_sets"],
                    dispatch_rva=dispatch, guard_rva=symbols["M2FiniteOutOfRange"], index_definition_rva=finite["normalize_bytes"]["rva"],
                    table_rva=slots[0]["slot"]["rva"], slot_size=8, slots_only_proven_local=True, targets=targets)
        observed = sorted((row["table_slot_rva"], row["target_rva"], row["classification"])
                          for row in edges if row["from_rva"] == dispatch and row["kind"] == "indirect-jump"
                          and row["table_slot_rva"] is not None)
        expected = [(slot["slot"]["rva"], target, "private-control") for slot, target in zip(slots, targets)]
        check.equal("indirect edges retain each slot including its duplicate target", observed, expected)


def check_case(selection, oracle, fixture_dir, console, case_dir, identity, image_type):
    case_id = selection["id"]
    case_dir.mkdir()
    paths = {key: fixture_dir / selection[key]["path"] for key in ("input", "project", "map")}
    existing = case_dir / "previous-output.dll"
    existing.write_bytes(paths["input"].read_bytes())
    previous = {"file": identity(existing), "mtime_ns": existing.stat().st_mtime_ns}
    report_root = case_dir / "reports"
    argv = [str(arg) for arg in (console, paths["input"], existing, "-pf", paths["project"], "-rvm-report", report_root)]
    command = {"argv": argv, "cwd": str(case_dir), "exit_code": None, "registration": "unknown", "diagnostic_tags": []}
    check = Checks()
    result = {"id": case_id, "expect": selection["expect"], "contract": selection["contract"], "command": command,
              "previous_output": {"before": previous, "after": None}, "inputs": selection,
              "report_files": [], "observations": {}, "checks": check.rows}
    for key, path in paths.items():
        check.equal(key + " identity before invocation", identity(path)["sha256"], selection[key]["sha256"])
    if any(row["status"] == "failed" for row in check.rows):
        return result
    started = perf_counter_ns()
    try:
        child = subprocess.run(argv, cwd=case_dir, capture_output=True, timeout=90)
        command["exit_code"] = child.returncode
        command["registration"] = registration_status(child.stdout)
        command["diagnostic_tags"] = [match.decode("ascii") for match in
                                      re.findall(rb"\[([a-z][a-z0-9]+(?:-[a-z0-9]+)+)\]", child.stdout + child.stderr)]
    except subprocess.TimeoutExpired:
        command["timeout"] = True
    command["wall_ms"] = (perf_counter_ns() - started) / 1e6
    expected_reason = REASONS[case_id]
    check.equal("normal rejecting CLI exit", command["exit_code"], 1)
    check.equal("expected CLI diagnostic", expected_reason in command["diagnostic_tags"], True)
    after = {"file": identity(existing), "mtime_ns": existing.stat().st_mtime_ns} if existing.is_file() else None
    result["previous_output"]["after"] = after
    check.equal("old output bytes and modification time", after, previous)
    check.equal("staged output cleaned up", sorted(path.name for path in case_dir.glob("*.tmp")), [])
    for key, path in paths.items():
        digest = identity(path)["sha256"] if path.is_file() else None
        check.equal(key + " identity after invocation", digest, selection[key]["sha256"])
    reports = sorted(report_root.glob("*/evidence.json"))
    check.equal("one build evidence report", len(reports), 1)
    if len(reports) != 1:
        return result
    directory = reports[0].parent
    try:
        result["report_files"] = [{"path": str(path.relative_to(case_dir)), **identity(path)}
                                  for path in sorted(directory.glob("*.json"))]
        evidence = read_json(reports[0])
        coverage = read_json(directory / "coverage.json")
        observed = result["observations"]
        fields = ("run_id", "status", "stage", "reason", "diagnostic_selector", "source_analysis_file")
        observed.update({key: evidence.get(key) for key in fields})
        check.equal("ordinary build run IDs agree", [evidence["run_id"], coverage["run_id"]], [directory.name] * 2)
        check.equal("request and source bound to evidence",
                    [evidence["requested"], evidence["project_sha256"], evidence["input_sha256"]],
                    [True, selection["project"]["sha256"], selection["input"]["sha256"]])
        check.equal("build reason", evidence["reason"], expected_reason)
        check.equal("no protected output recorded", evidence["product_pe_sha256"], None)
        accepted = selection["expect"] == "analyze"
        check.equal("build terminal stage and status", [evidence["stage"], evidence["status"]],
                    ["backend", "unsupported"] if accepted else
                    ["selection", "error"] if case_id == "data-export-as-code" else ["source-analysis", "error"])
        expected_analysis = None if case_id == "data-export-as-code" else "source-analysis.json"
        check.equal("source evidence name", evidence["source_analysis_file"], expected_analysis)
        source_file = directory / "source-analysis.json"
        check.equal("source evidence exists", source_file.is_file(), expected_analysis is not None)
        if source_file.is_file():
            source = read_json(source_file)
            observed.update({"accepted": source["accepted"], "source_analysis_complete": source["source_analysis_complete"],
                             "instructions": len(source["instructions"]), "origins": len(source["roots"]),
                             "edges": len(source["edges"]), "unproved_outside_transfers": source["unproved_outside_transfers"],
                             "diagnostics": source["diagnostics"]})
            check.equal("owned-source evidence identity", [source["scope"], source["schema_kind"], source["run_id"],
                        source["input_sha256"], source["map_sha256"]], ["build", "regionvm-source-ownership", directory.name,
                        selection["input"]["sha256"], selection["map"]["sha256"]])
            check.equal("source ownership accepted", source["accepted"], accepted)
            if accepted:
                check.equal("source decoding completed for accepted selection", source["source_analysis_complete"], True)
                outside = sum(edge["classification"] == "unresolved-outside" for edge in source["edges"])
                check.equal("unproved outside transfers separately counted", source["unproved_outside_transfers"], outside)
            check_original_bytes(check, source, image_type(paths["input"]))
            check_graph(check, case_id, source, oracle)
    except (OSError, KeyError, ValueError, StopIteration) as error:
        check.equal("read and compare reports", f"{type(error).__name__}: {error}", "readable")
    return result


def check_console(manifest_path, console, output, identity, image_type):
    manifest = read_json(manifest_path)
    ids = [selection["id"] for selection in manifest["selections"]]
    if Counter(ids) != Counter(REASONS.keys()):
        raise ValueError("source oracle must contain the nine registered selections once each")
    imports = native_imports(image_type(console))
    debug_imports = [name for name in imports if name in ("msvcp140d.dll", "ucrtbased.dll", "vcruntime140d.dll")]
    if "ucrtbased.dll" not in debug_imports:
        raise ValueError("expected the Debug x64 console with debug CRT imports")
    output.mkdir(parents=True)
    console_before = identity(console)
    results = [check_case(selection, manifest["oracle"], manifest_path.parent, console,
                          output / selection["id"], identity, image_type) for selection in manifest["selections"]]
    passed = sum(all(check["status"] == "passed" for check in result["checks"]) for result in results)
    console_after = identity(console)
    complete = passed == len(results) and console_after == console_before
    report = {"format_version": 1, "profile": "Debug x64", "status": "passed" if complete else "failed",
              "scope": "M2.1 source ownership via ordinary CLI", "source_oracle": {"path": str(manifest_path), **identity(manifest_path)},
              "verification_tools": {"python": sys.version.split()[0],
                                     "scripts": [identity(Path(__file__).with_name(name))
                                                 for name in ("run_fixture.py", "check_frontend.py")]},
              "console": {"path": str(console), **console_before, "debug_runtime_imports": debug_imports,
                          "identity_unchanged": console_after == console_before},
              "cases_passed": passed, "cases_total": len(results), "protected_execution": "not_run", "cases": results}
    summary = output / "source-ownership-console.json"
    summary.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"{passed}/{len(results)} source ownership contracts passed")
    print(summary)
    return 0 if complete else 1
