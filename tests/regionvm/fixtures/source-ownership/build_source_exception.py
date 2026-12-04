"""Build and observe the original Win64 C callback and exception filter."""

import hashlib
import json
from pathlib import Path
import shutil
import sys
import xml.etree.ElementTree as ET

from run_fixture import DUMP_LINE, PeBytes, command, dump_fixture, identity, require


SOURCES = Path(__file__).resolve().parents[1] / "source-exception"
MANIFEST = "source-exception-manifest.json"


def linked_sites(caller, disassembly):
    pe = PeBytes(caller)
    exports = pe.exports()
    functions = {name: exports[name]["target_rva"] for name in ("FixtureSync", "CallbackValue", "FixtureFiltered")}
    require(all(exports[name]["kind"] == "code" for name in functions), "Expected original C code exports")
    rows = pe.unwind(set(functions.values()))
    entry = functions["FixtureSync"]
    scope = rows[entry]
    instructions = []
    for line in disassembly.read_text(encoding="oem").splitlines():
        if match := DUMP_LINE.match(line):
            address, code, mnemonic = match.groups()
            rva = int(address, 16) - pe.image_base
            if entry <= rva < scope["end_rva"]:
                instructions.append((rva, bytes.fromhex(code), mnemonic.strip().lower()))
    call, = ((rva, raw) for rva, raw, text in instructions if text.startswith("call") and "[__imp_invoke]" in text)
    returned, = ((rva, raw) for rva, raw, text in instructions if text == "ret")
    for rva, raw in (call, returned):
        require(pe.read(rva, len(raw)) == raw, f"Disassembly differs from the original PE at {rva:#x}")
    return functions, pe.witness(call[0], len(call[1])), pe.witness(returned[0], len(returned[1]))


def project_inputs(output, caller, callee, functions, call_site):
    def selection(*symbols):
        doc = ET.Element("Document", Version="2")
        protection = ET.SubElement(doc, "Protection", InputFileName=caller.name, VMBackend="regionvm")
        region = ET.SubElement(ET.SubElement(protection, "Regions"), "Region", Id="c-exception")
        for symbol in symbols:
            ET.SubElement(region, "Member", MapAddress=symbol)
        return doc, protection

    doc, protection = selection("FixtureSync", "CallbackValue")
    interfaces = ET.SubElement(protection, "RegionVMInterfaces", Version="1")
    outer = ET.SubElement(interfaces, "CallDescriptor", Id="invoke", ABI="win64", VarArgs="false", Returns="i32")
    ET.SubElement(outer, "Import", DLL=callee.name, Name="Invoke")
    ET.SubElement(outer, "Arg", Type="i32")
    ET.SubElement(outer, "Arg", Type="fnptr", Callback="value-callback")
    callback = ET.SubElement(interfaces, "CallbackDescriptor", Id="value-callback", ABI="win64", VarArgs="false", Returns="i32",
                             Lifetime="call", Region="c-exception", MapAddress="CallbackValue")
    ET.SubElement(callback, "Arg", Type="i32")
    target = PeBytes(callee).exports()["Invoke"]
    require(target["kind"] == "code", "Expected the real Invoke code export")
    subject = {
        "input_module_sha256": identity(caller)["sha256"],
        "callsites": [{"source_rva": call_site["rva"],
                       "instruction_sha256": hashlib.sha256(bytes.fromhex(call_site["bytes"])).hexdigest()}],
        "callee": {"module": callee.name, "path": callee.name, "import_name": "Invoke",
                   "export_rva": target["target_rva"], "sha256": identity(callee)["sha256"]},
    }
    evidence = []
    for node, pdb, ref in ((outer, callee.with_suffix(".pdb"), "pdb-types"),
                           (callback, caller.with_suffix(".pdb"), "caller-pdb-types")):
        bound = {**subject, "descriptor_id": node.get("Id")}
        claims = []
        if node is callback:
            bound["callback_entry_rva"] = functions["CallbackValue"]
            claims = [{"field": "Lifetime", "value": "call"}]
        document = {"schema_version": 1, "subject": bound, "claims": claims, "fixture_refs": [],
                    "proof_refs": [{"kind": ref, "version": 1, "path": pdb.name, "sha256": identity(pdb)["sha256"]}]}
        path = output / f"{node.get('Id')}.json"
        path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
        evidence.append(identity(path))
        ET.SubElement(node, "Evidence", File=path.name, SHA256=evidence[-1]["sha256"])
    projects = {}
    for name, document in (("reviewed", doc), ("filtered", selection("FixtureFiltered")[0])):
        path = output / f"{name}.vmp"
        ET.indent(document)
        ET.ElementTree(document).write(path, encoding="utf-8", xml_declaration=True)
        projects[name] = identity(path)
    return projects, evidence


def build(output):
    output.mkdir(parents=True)
    tools = {name: shutil.which(name + ".exe") for name in ("cl", "link", "dumpbin")}
    require(sys.platform == "win32" and all(tools.values()), "Use a Visual Studio x64 Developer Command Prompt")
    commands = []
    source_files = [SOURCES / name for name in ("caller.c", "callee.c", "observe.c")]
    command([tools["cl"], "/nologo", "/std:c17", "/c", "/Bv", "/Od", "/Ob0", "/Z7", "/MDd", "/GS-", "/W4", "/WX",
             *source_files], output, output / "compile.log", commands)
    common = [tools["link"], "/nologo", "/MACHINE:X64", "/DYNAMICBASE", "/NXCOMPAT", "/OPT:NOICF", "/INCREMENTAL:NO", "/DEBUG:FULL"]
    callee, caller, observer = (output / name for name in ("callee.dll", "caller.dll", "observe.exe"))
    for image, libraries in ((callee, []), (caller, ["callee.lib", "vcruntimed.lib"])):
        command([*common, "/DLL", "/NOENTRY", "/MAP", f"/OUT:{image.name}", f"{image.stem}.obj", *libraries],
                output, output / f"{image.stem}-link.log", commands)
    command([*common, "/SUBSYSTEM:CONSOLE", f"/OUT:{observer.name}", "observe.obj", "caller.lib", "kernel32.lib"],
            output, output / "observe-link.log", commands)
    disassembly = dump_fixture(output, tools, commands, caller, "caller-")
    functions, call_site, return_site = linked_sites(caller, disassembly)
    projects, evidence = project_inputs(output, caller, callee, functions, call_site)
    files = [identity(path) for image in (caller, callee) for path in (image, image.with_suffix(".pdb"), image.with_suffix(".map"))]
    cases = {}
    for name, project, symbol, divisor, expected, expected_faults in (
        ("normal", "reviewed", "FixtureSync", 4, 142, 0),
        ("caught", "reviewed", "FixtureSync", 0, 150, 1),
        ("unsupported-filter", "filtered", "FixtureFiltered", 0, 17, 1),
    ):
        log = output / f"{name}-native.log"
        command([observer, symbol, divisor], output, log, commands)
        returned, count, code, fault_rva = log.read_text(encoding="ascii").split()
        faults = [{"rva": int(fault_rva, 16), "code": int(code, 16)}] if int(count) else []
        require(int(returned) == expected and int(count) == expected_faults, f"Unexpected native result in {log}")
        if faults:
            require(PeBytes(caller).read(faults[0]["rva"], 1) and faults[0]["code"] == 0xc0000094,
                    f"Expected a divide at an original caller RVA in {log}")
        cases[name] = {"input": {"entry_rva": functions[symbol], "divisor": divisor}, "project": project,
                       "native": {"return": int(returned), "faults": faults}, "native_log": identity(log)}
    require(files == [identity(output / path["file"]) for path in files], "Original exception inputs changed during observation")
    manifest = {"schema_version": 1, "profile": "Debug x64", "caller": files[0], "callee": files[3], "files": files,
                "observer": identity(observer), "projects": projects, "interface_evidence": evidence,
                "call_site": call_site, "return_site": return_site, "case_order": list(cases), "cases": cases,
                "toolchain": [identity(Path(tool)) for tool in tools.values()],
                "sources": [identity(path) for path in (*source_files, Path(__file__))], "commands": commands}
    (output / MANIFEST).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
