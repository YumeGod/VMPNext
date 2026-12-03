"""Generate ordinary projects for both linked copies of the public business fixture."""

import json
from pathlib import Path
import shutil
import xml.etree.ElementTree as ET


SEED = "56" * 32
PROJECTS = {
    "minimum-loop-and-effects": ["FixtureMini", "FixtureMiniFold", "FixtureMiniNested"],
    "c02-control": ["FixtureControl", "FixtureControlAlternate", "FixtureControlHelper", "FixtureControlRecursive"],
    "c07-record-stream": ["FixtureProcessBatch", "FixtureNormalize", "FixtureChecksum"],
    "multiple-output-circuit": ["FixtureCircuit"],
    "pure-window-two-arms": ["FixtureDiamond"],
    "private-object-scan": ["FixturePrivateObject"],
}
BOUNDARIES = {
    "minimum-loop-and-effects": {"target": "FixtureMiniFinalize", "returns": "u64",
                                 "args": ["u32", "u32", "ptr", "fnptr"],
                                 "callback": "FixtureMiniNested", "callback_args": ["ptr"], "callback_returns": "u64"},
    "c07-record-stream": {"target": "FixturePostLedger", "returns": "u32",
                          "args": ["ptr", "ptr", "u32", "fnptr", "u32"],
                          "callback": "FixtureProcessBatch", "callback_args": ["ptr", "ptr", "u32", "ptr"], "callback_returns": "u64"},
}


def set_args(node, arguments):
    for argument in arguments:
        attrs = {"Type": argument}
        if argument == "fnptr":
            attrs["Callback"] = "reenter"
        ET.SubElement(node, "Arg", **attrs)


def project_for(path, artifact, project_id, members, oracle):
    document = ET.Element("Document", Version="2")
    protection = ET.SubElement(document, "Protection", InputFileName=artifact, VMCodeSectionName=".prot",
                               VMBackend="regionvm", RegionVMProfile="max", RegionVMSeed=SEED)
    region = ET.SubElement(ET.SubElement(protection, "Regions"), "Region", Id=project_id)
    for member in members:
        ET.SubElement(region, "Member", MapAddress=member)
    boundary = BOUNDARIES.get(project_id)
    if boundary is not None:
        bound = next(row for row in oracle["original_ledger_import_calls"] if row["target"] == boundary["target"])
        ET.SubElement(region, "CallSite", RVA=hex(bound["instruction"]["rva"]), Descriptor="ledger")
        interfaces = ET.SubElement(protection, "RegionVMInterfaces", Version="1")
        call = ET.SubElement(interfaces, "CallDescriptor", Id="ledger", ABI="win64", Returns=boundary["returns"],
                             VarArgs="false", Memory="unknown", Fault="may", Unwind="may", Reenter="may")
        ET.SubElement(call, "Import", DLL="region-ledger.dll", Name=boundary["target"])
        set_args(call, boundary["args"])
        callback = ET.SubElement(interfaces, "CallbackDescriptor", Id="reenter", Region=project_id,
                                 MapAddress=boundary["callback"], ABI="win64", VarArgs="false",
                                 Returns=boundary["callback_returns"], Lifetime="call")
        set_args(callback, boundary["callback_args"])
    ET.indent(document)
    ET.ElementTree(document).write(path, encoding="utf-8", xml_declaration=True)


def make_projects(folder, artifacts, oracles, identity):
    rows = []
    for format_name in ("exe", "dll"):
        location = folder / "ordinary" / format_name
        location.mkdir(parents=True)
        pe = artifacts[format_name]
        ledger = artifacts["ledger"]
        for asset in (pe["input"], pe["pdb"], ledger["input"], ledger["pdb"]):
            shutil.copyfile(folder / asset["file"], location / asset["file"])
        artifact = pe["input"]["file"]
        associated_map = Path(artifact).with_suffix(".map").name
        shutil.copyfile(folder / pe["map"]["file"], location / associated_map)
        for project_id, members in PROJECTS.items():
            project = location / (project_id + ".vmp")
            project_for(project, artifact, project_id, members, oracles[format_name])
            rows.append({"format": format_name, "id": project_id, "members": members, "public_seed": SEED,
                         "artifact": str((location / artifact).relative_to(folder)),
                         "artifact_sha256": pe["input"]["sha256"], "map_sha256": pe["map"]["sha256"],
                         "project": str(project.relative_to(folder)), "project_sha256": identity(project)["sha256"],
                         "external_call_contract": BOUNDARIES.get(project_id)})
    registry = folder / "ordinary" / "projects.json"
    registry.write_text(json.dumps({"format_version": 1, "projects": rows, "reference_executor": "not_run",
                                    "effect_contract_verification": "not_run", "protected_products": "not_run"},
                                   indent=2) + "\n", encoding="utf-8")
    return registry
