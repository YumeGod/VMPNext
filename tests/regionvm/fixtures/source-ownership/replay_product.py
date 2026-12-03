"""Capture ordinary Debug x64 RegionVM runs without storing license banner text."""

import hashlib
import json
import os
import re
import subprocess
from time import perf_counter_ns
import xml.etree.ElementTree as ET

from check_frontend import registration_status


def identity(path):
    return {"file": path.name, "bytes": path.stat().st_size, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def run_case(output, console, image, projects, row, project_entry=False, timeout=90):
    folder = output / row["name"]
    folder.mkdir()
    project = projects / row["project"]
    existing = folder / ("previous" + image.suffix)
    existing.write_bytes(image.read_bytes())
    before = {"artifact": identity(existing), "mtime_ns": existing.stat().st_mtime_ns}
    inputs = {key: identity(file) for key, file in (("image", image), ("map", image.with_suffix(".map")), ("project", project))}
    inputs_cli = (project, existing) if project_entry else (image, existing, "-pf", project)
    argv = [str(file) for file in (console, *inputs_cli, "-rvm-report", folder / "reports")]
    start = perf_counter_ns()
    actual_exit = None
    tags = []
    registered = "unknown"
    try:
        child = subprocess.run(argv, capture_output=True, cwd=folder, timeout=timeout)
        actual_exit = child.returncode
        tags = [tag.decode("ascii") for tag in re.findall(rb"\[([a-z0-9]+(?:-[a-z0-9]+)+)\]", child.stdout + child.stderr)]
        registered = registration_status(child.stdout)
    except subprocess.TimeoutExpired:
        pass
    wall_ms = (perf_counter_ns() - start) / 1e6
    after = {"artifact": identity(existing), "mtime_ns": existing.stat().st_mtime_ns} if existing.is_file() else None
    result = {**row, "inputs": inputs, "argv": argv, "wall_ms": wall_ms, "exit_code": actual_exit, "registration": registered,
              "observation_timeout_seconds": timeout, "observation_timed_out": actual_exit is None,
              "diagnostic_tags": tags, "old_output_unchanged": before == after, "output_before": before, "output_after": after}
    evidence = list((folder / "reports").glob("*/evidence.json"))
    result["report_count"] = len(evidence)
    result["leftover_staging_files"] = sorted(path.name for path in folder.glob("*.tmp"))
    result["inputs_unchanged"] = all(identity(file) == inputs[key] for key, file in
                                     (("image", image), ("map", image.with_suffix(".map")), ("project", project)))
    if len(evidence) == 1:
        result["report_dir"] = str(evidence[0].parent.relative_to(output))
        result["report_files"] = [identity(path) for path in sorted(evidence[0].parent.glob("*.json"))]
        outcome = json.loads(evidence[0].read_text(encoding="utf-8"))
        result["build"] = {key: outcome.get(key) for key in ("run_id", "reason", "stage", "status", "diagnostic_selector",
                           "input_sha256", "project_sha256", "product_pe_sha256", "verified_staged_pe_sha256")}
        if outcome.get("publication_file") == "publication.json":
            receipt = evidence[0].with_name("publication.json")
            if receipt.is_file():
                result["publication"] = json.loads(receipt.read_text(encoding="utf-8"))
    return result


def lift_project(output, manifest):
    source = json.loads(manifest.read_text(encoding="utf-8"))
    image = manifest.parent / source["input"]["file"]
    originals = source["native_effects"]["records"]
    names = {row["symbol"] for row in originals if "symbol" in row}
    names.update(("M22Divide", "M22Direction"))
    document = ET.Element("Document", Version="2")
    select = ET.SubElement(document, "Protection", InputFileName=os.path.relpath(image, output), VMBackend="regionvm")
    region = ET.SubElement(ET.SubElement(select, "Regions"), "Region", Id="effects")
    for name in sorted(names):
        ET.SubElement(region, "Member", MapAddress=name)
    ET.indent(document)
    project = output / "lift-effects.vmp"
    ET.ElementTree(document).write(project, encoding="utf-8", xml_declaration=True)
    return image, output, [{"name": "effects", "project": project.name, "members": sorted(names)}]


def abi_projects(manifest):
    source = json.loads(manifest.read_text(encoding="utf-8"))
    folder = manifest.parent / "projects"
    projects = json.loads((folder / "projects.json").read_text(encoding="utf-8"))
    return manifest.parent / source["input"]["caller"]["file"], folder, projects["selections"]


def replay(kind, manifest, console, output):
    output.mkdir(parents=True)
    tool = identity(console)
    image, projects, rows = lift_project(output, manifest) if kind == "lift" else abi_projects(manifest)
    results = [run_case(output, console, image, projects, row) for row in rows]
    observed = {"format_version": 1, "profile": "Debug x64", "scope": kind, "console": tool,
                "console_unchanged": identity(console) == tool, "native_manifest": identity(manifest), "results": results,
                "status": "observed", "product_execution": "not_run"}
    target = output / (kind + "-ordinary-console.json")
    target.write_text(json.dumps(observed, indent=2) + "\n", encoding="utf-8")
    print(target)
    return target
