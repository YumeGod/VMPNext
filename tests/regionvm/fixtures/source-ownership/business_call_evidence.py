"""Bind business interface claims to the linked caller and original ledger."""

import hashlib
import json
from pathlib import Path
import shutil
import xml.etree.ElementTree as ET

from run_fixture import PeBytes


SOURCE = Path(__file__).resolve().parent.parent / "business"


def attach_evidence(folder, location, project_xml_root, case_id, format_name, artifacts, oracle, identity):
    protection = project_xml_root.find("Protection")
    call = protection.find("RegionVMInterfaces/CallDescriptor")
    callback = protection.find("RegionVMInterfaces/CallbackDescriptor")
    if call is None or callback is None:
        return
    imported = call.find("Import").attrib
    export_name = imported["Name"]
    original = next(row for row in oracle["original_ledger_import_calls"] if row["target"] == export_name)
    instruction = original["instruction"]
    caller_assets = artifacts[format_name]
    ledger_assets = artifacts["ledger"]
    export = PeBytes(folder / ledger_assets["input"]["file"]).exports()[export_name]
    if export["kind"] != "code":
        raise ValueError(f"The original ledger export is not executable: {export_name}")
    subject = {
        "input_module_sha256": caller_assets["input"]["sha256"],
        "callsites": [{"source_rva": instruction["rva"],
                       "instruction_sha256": hashlib.sha256(bytes.fromhex(instruction["bytes"])).hexdigest()}],
        "callee": {"module": imported["DLL"], "import_name": export_name,
                   "export_rva": export["target_rva"], "path": "../" + ledger_assets["input"]["file"],
                   "sha256": ledger_assets["input"]["sha256"]},
    }
    proof_dir = location / "proof"
    proof_dir.mkdir(exist_ok=True)
    source_refs = []
    for filename in ("ledger.cpp", "business.h"):
        source_file = proof_dir / filename
        shutil.copyfile(SOURCE / filename, source_file)
        source_refs.append({"kind": "source-implementation", "version": 1, "path": filename,
                            "sha256": identity(source_file)["sha256"]})
    oracle_file = proof_dir / (case_id + "-call-observation.json")
    oracle_file.write_text(json.dumps(original, indent=2) + "\n", encoding="utf-8")
    observations = [{"kind": "native-callsite", "version": 1, "path": oracle_file.name,
                     "sha256": identity(oracle_file)["sha256"]}]
    for node in (call, callback):
        descriptor = node.get("Id")
        is_callback = node is callback
        bound = {**subject, "descriptor_id": descriptor}
        claims = []
        refs = [*source_refs, {"kind": "pdb-types", "version": 1, "path": "../" + ledger_assets["pdb"]["file"],
                              "sha256": ledger_assets["pdb"]["sha256"]}]
        if is_callback:
            bound["callback_entry_rva"] = oracle["symbols"][node.get("MapAddress")]
            claims.append({"field": "Lifetime", "value": "call"})
            refs.append({"kind": "caller-pdb-types", "version": 1, "path": "../" + caller_assets["pdb"]["file"],
                         "sha256": caller_assets["pdb"]["sha256"]})
        path = proof_dir / f"{case_id}-{descriptor}.json"
        report = {"schema_version": 1, "subject": bound, "claims": claims,
                  "proof_refs": refs, "fixture_refs": observations}
        path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        ET.SubElement(node, "Evidence", File="proof/" + path.name, SHA256=identity(path)["sha256"])
