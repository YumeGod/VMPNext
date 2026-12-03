"""Build a Debug x64 EXE, DLL and their actual ledger import."""

import json
from pathlib import Path
from run_fixture import command, identity


FIXTURE_SOURCE = Path(__file__).resolve().parent.parent / "business"


def build(output, tools, toolchain):
    history = []
    for name in ("ledger", "business", "driver"):
        command([tools["cl"], "/nologo", "/c", "/Bv", "/std:c++17", "/Od", "/MTd", "/Z7", "/D_DEBUG", "/EHa",
                 "/guard:cf", "/W4", "/WX", f"/Fo{name}.obj", FIXTURE_SOURCE / (name + ".cpp")],
                output, output / (name + "-cl.log"), history)
    for name in ("mini", "controls"):
        command([tools["ml64"], "/nologo", "/c", "/Zi", f"/Fo{name}.obj", FIXTURE_SOURCE / (name + ".asm")],
                output, output / (name + "-asm.log"), history)
    options = [tools["link"], "/nologo", "/MACHINE:X64", "/DYNAMICBASE", "/HIGHENTROPYVA", "/NXCOMPAT", "/GUARD:CF",
               "/OPT:REF", "/OPT:NOICF", "/INCREMENTAL:NO", "/DEBUG:FULL", "/Brepro", "/PDBALTPATH:%_PDB%", "/MAPINFO:EXPORTS"]
    command([*options, "/DLL", "/OUT:region-ledger.dll", "/MAP:region-ledger.map", "ledger.obj", "kernel32.lib"],
            output, output / "ledger-link.log", history)
    core = ["mini.obj", "controls.obj", "business.obj", "region-ledger.lib", "kernel32.lib"]
    command([*options, "/DLL", "/OUT:region-business.dll", "/MAP:region-business-dll.map",
             f"/DEF:{FIXTURE_SOURCE / 'business.def'}", *core], output, output / "business-dll-link.log", history)
    command([*options, "/SUBSYSTEM:CONSOLE", "/OUT:region-business.exe", "/MAP:region-business-exe.map",
             "/PDB:region-business-exe.pdb", "/EXPORT:FixtureMiniNested", "/EXPORT:FixtureProcessBatch",
             *core, "driver.obj"], output, output / "business-exe-link.log", history)
    files = {}
    for label, artifact, map_name, pdb in (
        ("dll", "region-business.dll", "region-business-dll.map", "region-business.pdb"),
        ("exe", "region-business.exe", "region-business-exe.map", "region-business-exe.pdb"),
        ("ledger", "region-ledger.dll", "region-ledger.map", "region-ledger.pdb"),
    ):
        metadata = f"{label}-pe-metadata.txt"
        disassembly = f"{label}-disassembly.txt"
        command([tools["dumpbin"], "/headers", "/exports", "/imports", "/loadconfig", "/unwindinfo", artifact],
                output, output / metadata, history)
        command([tools["dumpbin"], "/disasm", artifact], output, output / disassembly, history)
        files[label] = {kind: identity(output / name) for kind, name in
                        (("input", artifact), ("map", map_name), ("pdb", pdb), ("metadata", metadata), ("disassembly", disassembly))}
    manifest = output / "business-build.json"
    manifest.write_text(json.dumps({"profile": "Debug x64", "artifacts": files, "commands": history,
                                   "toolchain": toolchain}, indent=2) + "\n", encoding="utf-8")
    print(manifest)
