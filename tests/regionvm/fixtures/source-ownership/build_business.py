"""Build a Debug x64 EXE, DLL and their actual ledger import."""

import json
from pathlib import Path
from run_fixture import command, identity


FIXTURE_SOURCE = Path(__file__).resolve().parent.parent / "business"
BUSINESS_FORMAT_VERSION = 2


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
    call_frames = build_call_frames(output, tools, options, history)
    manifest = output / "business-build.json"
    manifest.write_text(json.dumps({"format_version": BUSINESS_FORMAT_VERSION, "profile": "Debug x64",
                                   "artifacts": files, "commands": history,
                                   "call_frames": call_frames, "toolchain": toolchain}, indent=2) + "\n", encoding="utf-8")
    print(manifest)


def build_call_frames(output, tools, options, history):
    command([tools["ml64"], "/nologo", "/c", "/Zi", "/Focall_frames.obj", FIXTURE_SOURCE / "call_frames.asm"],
            output, output / "call-frames-asm.log", history)
    command([tools["cl"], "/nologo", "/c", "/std:c++17", "/Od", "/MTd", "/Z7", "/W4", "/WX",
             "/Focall_frames_driver.obj", FIXTURE_SOURCE / "call_frames_driver.cpp"],
            output, output / "call-frames-driver-cl.log", history)
    files = {}
    for kind, extra in (("exe", ["/SUBSYSTEM:CONSOLE", "call_frames_driver.obj", "kernel32.lib"]),
                        ("dll", ["/DLL", "/NOENTRY", "/NODEFAULTLIB", "/EXPORT:FixtureCallFrames"])):
        artifact = f"call-frames.{kind}"
        symbols = f"call-frames-{kind}.map"
        disassembly = f"call-frames-{kind}-disassembly.txt"
        command([*options, f"/OUT:{artifact}", f"/MAP:{symbols}", f"/PDB:call-frames-{kind}.pdb",
                 "call_frames.obj", *extra], output, output / f"call-frames-{kind}-link.log", history)
        command([tools["dumpbin"], "/disasm", artifact], output, output / disassembly, history)
        files[kind] = {name: identity(output / file) for name, file in (("input", artifact), ("map", symbols),
                                                                       ("disassembly", disassembly))}
    return files
