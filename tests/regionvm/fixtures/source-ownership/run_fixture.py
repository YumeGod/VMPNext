"""Build the isolated x64 PE and check its source metadata and ordinary behavior."""

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
from time import perf_counter_ns
import xml.etree.ElementTree as ET


HERE = Path(__file__).resolve().parent
DUMP_LINE = re.compile(r"^\s+([\dA-Fa-f]{16}):\s+((?:[\dA-Fa-f]{2} )+)\s*(.*)$")
MAP_LINE = re.compile(r"^\s+([\dA-Fa-f]{4}):([\dA-Fa-f]{8})\s+(M2[\w$]+)\s+([\dA-Fa-f]{16})\s")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(file):
    return {"file": file.name, "bytes": file.stat().st_size, "sha256": hashlib.sha256(file.read_bytes()).hexdigest()}


def command(args, cwd, log, commands, expected_exit=0, *, stdin=None):
    started = perf_counter_ns()
    result = subprocess.run([str(arg) for arg in args], cwd=cwd, input=stdin, capture_output=True, timeout=90)
    log.write_bytes(result.stdout + result.stderr)
    commands.append({"argv": [str(arg) for arg in args], "cwd": str(cwd), "exit_code": result.returncode,
                     "expected_exit": expected_exit, "wall_ms": (perf_counter_ns() - started) / 1e6, "log": identity(log)})
    if expected_exit is not None:
        require(result.returncode == expected_exit, f"unexpected command exit, see {log}")
    return result


class PeBytes:
    def __init__(self, path):
        self.data = path.read_bytes()
        pe, = struct.unpack_from("<I", self.data, 0x3C)
        machine, count, _, _, _, optional_size, _ = struct.unpack_from("<HHIIIHH", self.data, pe + 4)
        optional = pe + 24
        require(self.data[:2] == b"MZ" and self.data[pe:pe + 4] == b"PE\0\0" and machine == 0x8664 and
                self.data[optional:optional + 2] == b"\x0b\x02", "expected AMD64 PE32+")
        self.image_base, = struct.unpack_from("<Q", self.data, optional + 24)
        self.entry_rva, = struct.unpack_from("<I", self.data, optional + 16)
        self.directory_count, = struct.unpack_from("<I", self.data, optional + 108)
        require(optional_size >= 112 + self.directory_count * 8, "incomplete data directories")
        self.directories = [struct.unpack_from("<II", self.data, optional + 112 + i * 8)
                            for i in range(self.directory_count)]
        self.sections = []
        for i in range(count):
            name, length, rva, raw_size, raw_offset, _, _, _, _, flags = struct.unpack_from(
                "<8sIIIIIIHHI", self.data, optional + optional_size + i * 40)
            self.sections.append({"name": name.rstrip(b"\0").decode("ascii"), "rva": rva, "length": length,
                                  "raw_size": raw_size, "raw_offset": raw_offset, "flags": flags})

    def section(self, rva, size=1):
        candidates = [sec for sec in self.sections if sec["rva"] <= rva and
                      rva + size <= sec["rva"] + sec["raw_size"]]
        require(len(candidates) == 1, f"missing or ambiguous file backing at {rva:#x}")
        return candidates[0]

    def read(self, rva, size):
        sec = self.section(rva, size)
        offset = sec["raw_offset"] + rva - sec["rva"]
        require(offset + size <= len(self.data), f"truncated file backing at {rva:#x}")
        return self.data[offset:offset + size]

    def unpack(self, fmt, rva):
        return struct.unpack(fmt, self.read(rva, struct.calcsize(fmt)))

    def witness(self, rva, size):
        sec = self.section(rva, size)
        return {"rva": rva, "file_offset": sec["raw_offset"] + rva - sec["rva"], "section": sec["name"],
                "bytes": self.read(rva, size).hex()}

    def exports(self):
        rva, size = self.directories[0]
        require(size >= 40, "missing exports")
        _, _, _, _, _, base, functions, names, eat, names_rva, ordinals = self.unpack("<IIHHIIIIIII", rva)
        result = {}
        for index in range(names):
            string_rva, = self.unpack("<I", names_rva + 4 * index)
            section = self.section(string_rva)
            text = self.read(string_rva, section["rva"] + section["raw_size"] - string_rva)
            require(b"\0" in text, "unterminated export name")
            name = text.split(b"\0", 1)[0].decode("ascii")
            ordinal, = self.unpack("<H", ordinals + 2 * index)
            require(ordinal < functions, f"invalid function ordinal for {name}")
            slot = eat + 4 * ordinal
            target, = self.unpack("<I", slot)
            require(not rva <= target < rva + size, f"unexpected forwarder {name}")
            kind = "code" if self.section(target)["flags"] & 0x20000000 else "data"
            result[name] = {"target_rva": target, "ordinal": base + ordinal, "kind": kind, "entry": self.witness(slot, 4)}
        return result

    def dir64(self):
        cursor, size = self.directories[5]
        end = cursor + size
        result = {}
        while cursor < end:
            page, length = self.unpack("<II", cursor)
            require(8 <= length <= end - cursor and length % 2 == 0, "invalid relocation block length")
            for offset in range(8, length, 2):
                word, = self.unpack("<H", cursor + offset)
                if word >> 12 == 10:
                    slot = page + (word & 0xFFF)
                    value, = self.unpack("<Q", slot)
                    result[slot] = {"type": "DIR64", "initial_va": value, "slot": self.witness(slot, 8),
                                    "block_rva": cursor, "block_entry": self.witness(cursor + offset, 2)}
            cursor += length
        return result

    def unwind(self, roots):
        start, size = self.directories[3]
        require(start and size % 12 == 0, "invalid exception directory")
        rows = {}
        for record in range(start, start + size, 12):
            begin, end, info = self.unpack("<III", record)
            if begin not in roots:
                continue
            first, _, codes, _ = self.unpack("<BBBB", info)
            flags = first >> 3
            length = 4 + ((codes + 1) & ~1) * 2
            handler = self.unpack("<I", info + length)[0] if flags & 3 else None
            rows[begin] = {"begin_rva": begin, "end_rva": end, "unwind_rva": info, "version": first & 7,
                           "flags": flags, "handler_rva": handler, "record": self.witness(record, 12),
                           "unwind_info": self.witness(info, length + (4 if handler is not None else 0))}
        return rows

    def tls(self):
        rva, size = self.directories[9]
        require(rva and size >= 40, "missing PE32+ TLS directory")
        _, _, _, callbacks, _, _ = self.unpack("<QQQQII", rva)
        start = callbacks - self.image_base
        sec = self.section(start, 8)
        rows = []
        for slot in range(start, sec["rva"] + sec["raw_size"] - 7, 8):
            callback, = self.unpack("<Q", slot)
            if callback == 0:
                return {"directory": self.witness(rva, 40), "slots": rows, "terminator": self.witness(slot, 8)}
            rows.append({"target_rva": callback - self.image_base, "slot": self.witness(slot, 8)})
        raise ValueError("unterminated fixture TLS callbacks")

    def guard_cf(self):
        start, length = self.directories[10]
        require(length >= 148, "load config lacks the Guard CF prefix")
        _, dispatch, table, count, flags = self.unpack("<QQQQI", start + 112)
        stride = 4 + (flags >> 28)
        base = table - self.image_base
        require((flags & 0x500) == 0x500 and count > 0, "expected an enabled Guard CF table")
        self.read(base, count * stride)
        rows = []
        for row in range(base, base + count * stride, stride):
            target, = self.unpack("<I", row)
            rows.append({"target_rva": target, "entry": self.witness(row, stride)})
        return {"directory": self.witness(start, 148), "flags": flags, "stride": stride,
                "dispatch_pointer_rva": dispatch - self.image_base, "targets": rows}


def branch_target(image, rva, operation):
    opcode, = image.unpack("<B", rva)
    if opcode == {"call": 0xE8, "jmp": 0xE9}.get(operation):
        size, displacement = 5, image.unpack("<i", rva + 1)[0]
    elif opcode == {"jmp": 0xEB, "je": 0x74, "jne": 0x75, "ja": 0x77}.get(operation):
        size, displacement = 2, image.unpack("<b", rva + 1)[0]
    elif opcode == 0x0F and image.unpack("<B", rva + 1)[0] == {"je": 0x84, "jne": 0x85, "ja": 0x87}.get(operation):
        size, displacement = 6, image.unpack("<i", rva + 2)[0]
    else:
        raise ValueError(f"unexpected encoding for {operation} at {rva:#x}")
    return rva + size + displacement, size


def linked_oracle(pe, map_file, dump_file, contract):
    image = PeBytes(pe)
    symbol_lines = map_file.read_text(encoding="oem").splitlines()
    map_records = [{"name": m[3], "rva": int(m[4], 16) - image.image_base, "line": index,
                    "section": int(m[1], 16), "section_offset": int(m[2], 16), "text": line}
                   for index, line in enumerate(symbol_lines, start=1) if (m := MAP_LINE.match(line))]
    symbols = {record["name"]: record["rva"] for record in map_records}
    disassembly = {int(m[1], 16) - image.image_base: (bytes.fromhex(m[2]), m[3])
                   for line in dump_file.read_text(encoding="oem").splitlines() if (m := DUMP_LINE.match(line))}
    exports = image.exports()
    for kind in ("code", "data"):
        actual = sorted(name for name, entry in exports.items() if entry["kind"] == kind)
        require(actual == sorted(contract[f"{kind}_exports"]), f"unexpected {kind} exports")
        for name in actual:
            require(exports[name]["target_rva"] == symbols[name], f"export and MAP disagree for {name}")
    for name in contract["non_exported_entries"]:
        require(name in symbols and name not in exports, f"unexpected export state for {name}")

    edges = []
    for edge in contract["direct_edges"]:
        site = symbols[edge["site"]]
        destination, length = branch_target(image, site, edge["operation"])
        require(destination == symbols[edge["target"]], f"wrong edge target at {edge['site']}")
        require(image.read(site, length) == disassembly[site][0], f"disassembler disagrees at {edge['site']}")
        for key in ("fallthrough", "continuation"):
            if key in edge:
                require(site + length == symbols[edge[key]], f"{key} differs at {edge['site']}")
        edges.append({**edge, "source": image.witness(site, length), "target_rva": destination,
                      "continuation_rva": site + length if edge["operation"] != "jmp" else None,
                      "dumpbin": disassembly[site][1]})

    relocations = image.dir64()
    finite = contract["finite_dispatch"]
    normalize, bound, jump, table = (symbols[finite[key]] for key in ("normalize", "bound", "jump", "table"))
    require(image.read(normalize, bound - normalize) in (b"\x8b\xc9", b"\x89\xc9"), "index is not zero extended")
    require(image.read(bound, 3) == bytes((0x83, 0xF9, finite["upper_inclusive"])), "invalid finite upper bound")
    require(image.read(jump, 3) == b"\xff\x24\xca" and image.read(jump - 7, 3) == b"\x48\x8d\x15" and
            jump + image.unpack("<i", jump - 4)[0] == table, "finite jump does not reference the expected table")
    require(not image.section(table, 8 * len(finite["targets"]))["flags"] & 0x80000000, "table is writable")
    slots = [relocations[table + 8 * i] for i in range(len(finite["targets"]))]
    require([slot["initial_va"] - image.image_base for slot in slots] == [symbols[name] for name in finite["targets"]],
            "finite table rows or duplicate target differ")

    tls = image.tls()
    tls_slot = symbols[contract["tls_pointer_slot"]]
    callback = symbols[contract["tls_callback"]]
    require(any(row["slot"]["rva"] == tls_slot and row["target_rva"] == callback for row in tls["slots"]),
            "TLS callback and MAP disagree")
    require(relocations[tls_slot]["initial_va"] == image.image_base + callback, "TLS callback lacks its DIR64 witness")
    tls["fixture_callback_relocation"] = relocations[tls_slot]
    ptr = contract["relocated_entry"]
    relocation = relocations[symbols[ptr["slot"]]]
    require(relocation["initial_va"] == image.image_base + symbols[ptr["target"]], "exported pointer target differs")

    cfg = image.guard_cf()
    guarded = {row["target_rva"] for row in cfg["targets"]}
    require(all(symbols[name] in guarded for name in contract["required_cfg_targets"]), "fixture CFG target missing")
    unwind = image.unwind({symbols[name] for name in contract["unwind_entries"]})
    require(all(symbols[name] in unwind for name in contract["unwind_entries"]), "fixture unwind entry missing")
    require(unwind[symbols["M2Entry"]]["end_rva"] == symbols["M2EntryEnd"], "M2Entry unwind extent differs")
    require(unwind[symbols[contract["language_handler_entry"]]]["handler_rva"] is not None, "missing language handler")
    unknown = contract["unknown_dispatch"]["function"]
    start, end = symbols[unknown], unwind[symbols[unknown]]["end_rva"]
    calls = [(pc, data, asm) for pc, (data, asm) in disassembly.items() if start <= pc < end and data[:2] == b"\xff\x15"]
    require(len(calls) == 1, "expected one guarded register-supplied call")
    pc, data, dispatch_asm = calls[0]
    pointer_rva = pc + len(data) + struct.unpack_from("<i", data, 2)[0]
    require(pointer_rva == cfg["dispatch_pointer_rva"] and image.read(pc, len(data)) == data,
            "unknown callback site does not match CFG dispatch cell")

    ranges = [(symbols["M2Entry"], symbols["M2EntryEnd"]),
              (symbols["M2Alternate"], unwind[symbols["M2Alternate"]]["end_rva"]),
              (symbols["M2PrivateHelper"], symbols["M2PrivateHelperEnd"])]
    owned_spans = []
    for rva, (encoded, asm) in sorted(disassembly.items()):
        if any(begin <= rva < end for begin, end in ranges):
            require(image.read(rva, len(encoded)) == encoded, f"original byte span differs at {rva:#x}")
            owned_spans.append({**image.witness(rva, len(encoded)), "dumpbin": asm})
    middle = symbols["M2Entry"] + 2
    require(middle not in disassembly and any(row["rva"] < middle < row["rva"] + len(row["bytes"]) // 2
                                               for row in owned_spans), "middle selector does not cut an original instruction")
    return {"machine": "AMD64", "image_base": image.image_base, "entry_rva": image.entry_rva,
            "sections": image.sections, "map_symbols": symbols, "map_records": map_records, "exports": exports, "direct_edges": edges,
            "owned_span_witnesses": owned_spans, "unwind": unwind, "guard_cf": cfg, "tls": tls,
            "relocated_entry": relocation, "finite_dispatch": {**finite, "normalize_bytes": image.witness(normalize, bound - normalize),
                                                                 "bound_bytes": image.witness(bound, 3),
                                                                 "jump_bytes": image.witness(jump, 3), "slots": slots},
            "unknown_dispatch": {"source": image.witness(pc, len(data)), "dispatch_pointer_rva": pointer_rva,
                                 "application_targets": None, "dumpbin": dispatch_asm},
            "mid_instruction_rva": middle}


def create_selections(folder, artifact, map_file, contract, oracle):
    middle = folder / "middle-map"
    middle.mkdir()
    shutil.copyfile(artifact, middle / artifact.name)
    lines = map_file.read_bytes().splitlines(keepends=True)
    index = next(i for i, line in enumerate(lines) if b" M2Entry " in line)
    row = MAP_LINE.match(lines[index].decode("ascii"))
    address = oracle["image_base"] + oracle["mid_instruction_rva"]
    offset = int(row[2], 16) + 2
    newline = b"\r\n" if lines[index].endswith(b"\r\n") else b"\n"
    lines.insert(index + 1, f" {row[1]}:{offset:08x}       M2Misaligned               {address:016x} f   synthetic-map".encode() + newline)
    (middle / map_file.name).write_bytes(b"".join(lines))
    records = []
    for case in contract["selections"]:
        target_dir = middle if case.get("map_variant") == "middle" else folder
        project = target_dir / f"{case['id']}.vmp"
        original = HERE / "projects" / project.name
        protection = ET.parse(original).getroot().find("Protection")
        require(protection is not None and protection.get("VMBackend") == "regionvm" and
                protection.get("InputFileName") == artifact.name, f"wrong input in {original.name}")
        declared = {region.get("Id"): [member.get("MapAddress") for member in region.findall("Member")]
                    for region in protection.findall("./Regions/Region")}
        require(declared == case["regions"], f"selection disagrees with the independent contract for {original.name}")
        shutil.copyfile(original, project)
        records.append({**case, "project": {**identity(project), "path": project.relative_to(folder).as_posix()},
                        "map": {**identity(target_dir / map_file.name),
                                "path": (target_dir / map_file.name).relative_to(folder).as_posix()},
                        "input": {**identity(target_dir / artifact.name),
                                  "path": (target_dir / artifact.name).relative_to(folder).as_posix()}})
    return records


def native_behavior(dll, contract):
    loaded = ctypes.WinDLL(str(dll))
    observations = []
    for name, tests in contract["normal_behavior"].items():
        call = getattr(loaded, name)
        call.argtypes = [ctypes.c_int]
        call.restype = ctypes.c_int
        for value, expected in tests:
            actual = call(value)
            require(actual == expected, f"native {name}({value}) returned {actual}, expected {expected}")
            observations.append({"symbol": name, "input": value, "result": actual})
    stamp = loaded.M2ReadTls()
    require(stamp == contract["normal_tls_stamp"], "loader did not run the fixture TLS callback")
    call = contract["normal_indirect_call"]
    callback = ctypes.cast(getattr(loaded, call["target"]), ctypes.c_void_p)
    loaded.M2UnknownDispatch.argtypes = [ctypes.c_void_p, ctypes.c_int]
    indirect = loaded.M2UnknownDispatch(callback, call["input"])
    require(indirect == call["result"], "normal indirect callback result differs")
    pointed = ctypes.c_void_p.in_dll(loaded, "M2RelocatedEntry").value
    expected = ctypes.cast(loaded.M2Entry, ctypes.c_void_p).value
    require(pointed == expected, "runtime relocated pointer differs from loaded export")
    return {"module_base": loaded._handle, "cases": observations, "tls_stamp": stamp,
            "indirect": {**call, "actual": indirect}, "relocated_entry_va": pointed}


def build_debug_dll(output, tool, commands, stem, assembly, cpp, exports, libraries=(), log_prefix=""):
    artifact = output / f"{stem}.dll"
    map_file = output / f"{stem}.map"
    cpp_obj = f"{cpp.stem}.obj"
    objects = [cpp_obj]
    if assembly is not None:
        asm_obj = f"{assembly.stem}.obj"
        command([tool["ml64"], "/nologo", "/c", "/Zi", f"/Fo{asm_obj}", assembly],
                output, output / f"{log_prefix}masm.log", commands)
        objects.insert(0, asm_obj)
    command([tool["cl"], "/nologo", "/c", "/Bv", "/Od", "/MTd", "/Z7", "/D_DEBUG", "/EHa", "/guard:cf", "/W4", "/WX",
             f"/Fo{cpp_obj}", cpp], output, output / f"{log_prefix}cl.log", commands)
    command([tool["link"], "/nologo", "/DLL", "/MACHINE:X64", "/DYNAMICBASE", "/HIGHENTROPYVA", "/NXCOMPAT", "/GUARD:CF",
             "/OPT:REF", "/OPT:NOICF", "/INCREMENTAL:NO", "/DEBUG:FULL", "/Brepro", "/PDBALTPATH:%_PDB%",
             f"/DEF:{exports}", f"/OUT:{artifact.name}", f"/MAP:{map_file.name}", "/MAPINFO:EXPORTS",
             *objects, *libraries, "kernel32.lib"], output, output / f"{log_prefix}link.log", commands)
    return artifact, map_file


def dump_fixture(output, tool, commands, artifact, log_prefix=""):
    disassembly = output / f"{log_prefix}dumpbin-disasm.txt"
    command([tool["dumpbin"], "/headers", "/imports", "/exports", "/loadconfig", "/unwindinfo", "/relocations", artifact.name],
            output, output / f"{log_prefix}dumpbin-metadata.txt", commands)
    command([tool["dumpbin"], "/disasm", artifact.name], output, disassembly, commands)
    return disassembly


def ownership_suite(output, tool, toolchain):
    commands = []
    fixture, map_file = build_debug_dll(output, tool, commands, "source-ownership", HERE / "ownership.asm",
                                         HERE / "metadata.cpp", HERE / "ownership.def")
    disassembly = dump_fixture(output, tool, commands, fixture)
    contract_file = HERE / "contract.json"
    contract = json.loads(contract_file.read_text(encoding="utf-8"))
    initial = identity(fixture)
    oracle = linked_oracle(fixture, map_file, disassembly, contract)
    selections = create_selections(output, fixture, map_file, contract, oracle)
    behavior = native_behavior(fixture, contract)
    require(identity(fixture) == initial, "native fixture bytes changed during inspection")
    report = {"format_version": 1, "fixture_version": contract["version"], "profile": "Debug x64",
              "front_end_status": "not_run", "input": initial, "map": identity(map_file),
              "pdb": identity(output / "source-ownership.pdb"),
              "source_files": [identity(HERE / name) for name in ("ownership.asm", "metadata.cpp", "ownership.def", "contract.json", "run_fixture.py")],
              "toolchain": toolchain,
              "commands": commands, "oracle": oracle, "native_behavior": behavior, "selections": selections}
    manifest = output / "source-ownership-manifest.json"
    manifest.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(manifest)
    return manifest


def effects_suite(output, tool, toolchain):
    from verify_effects import observe_native_effects

    source = HERE.parent / "native-effects"
    assembly, cpp, exports, contract = [source / name for name in ("effects.asm", "handle_divide.cpp", "effects.def", "contract.json")]
    commands = []
    dll, map_file = build_debug_dll(output, tool, commands, "native-effects", assembly, cpp, exports)
    disassembly = dump_fixture(output, tool, commands, dll)
    initial = identity(dll)
    effects = observe_native_effects(dll, map_file, disassembly, contract, PeBytes)
    require(identity(dll) == initial, "fixture bytes changed during native effects sampling")
    report = {"format_version": 1, "profile": "Debug x64", "regionvm_lift_status": "not_run",
              "input": initial, "map": identity(map_file), "pdb": identity(output / "native-effects.pdb"),
              "source_files": [identity(path) for path in (assembly, cpp, exports, contract, HERE / "verify_effects.py", Path(__file__))],
              "toolchain": toolchain, "commands": commands, "native_effects": effects}
    manifest = output / "native-effects-manifest.json"
    manifest.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(manifest)
    return manifest


def stack_borrow_suite(output, tool, toolchain):
    from make_abi_projects import make_projects
    from verify_abi import observe_abi, observe_pdb_types

    source = HERE.parent / "stack-borrow"
    callee_cpp, callee_def, caller_asm, caller_cpp, caller_def, contract = [
        source / name for name in ("callee.cpp", "callee.def", "caller.asm", "caller_probe.cpp", "caller.def", "contract.json")
    ]
    commands = []
    callee, callee_map = build_debug_dll(output, tool, commands, "stack-borrow-fixture", None, callee_cpp, callee_def,
                                         log_prefix="callee-")
    caller, caller_map = build_debug_dll(output, tool, commands, "stack-borrow", caller_asm, caller_cpp, caller_def,
                                         libraries=[callee.with_suffix(".lib").name], log_prefix="caller-")
    callee_disassembly = dump_fixture(output, tool, commands, callee, log_prefix="callee-")
    dump_fixture(output, tool, commands, caller, log_prefix="caller-")
    paths = {"caller": caller, "callee": callee}
    initial = {name: identity(path) for name, path in paths.items()}
    abi = observe_abi(caller, caller_map, callee, callee_disassembly, contract, PeBytes)
    reader_source = source / "read_signatures.cpp"
    abi["compiler_type_evidence"] = observe_pdb_types(output, tool["cl"], reader_source, callee, caller,
                                                       contract, commands, command, identity, PeBytes)
    require(initial == {name: identity(path) for name, path in paths.items()}, "native ABI module bytes changed")
    report = {"format_version": 1, "profile": "Debug x64", "regionvm_abi_status": "not_run",
              "input": initial, "map": {"caller": identity(caller_map), "callee": identity(callee_map)},
              "pdb": {name: identity(path.with_suffix(".pdb")) for name, path in paths.items()},
              "source_files": [identity(path) for path in (callee_cpp, callee_def, caller_asm, caller_cpp, caller_def, contract,
                                                           reader_source, HERE / "verify_abi.py", HERE / "make_abi_projects.py",
                                                           Path(__file__))],
              "toolchain": toolchain, "commands": commands, "native_abi": abi}
    manifest = output / "stack-borrow-manifest.json"
    manifest.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(manifest)
    make_projects(manifest, source)
    overlay = output / "overlay"
    overlay.mkdir()
    for file in (callee, caller_map, callee_map, caller.with_suffix(".pdb"), callee.with_suffix(".pdb")):
        shutil.copyfile(file, overlay / file.name)
    original = caller.read_bytes()
    marker = b"\nRegionVM public Win64 ABI fixture overlay 1\n"
    variant = overlay / caller.name
    variant.write_bytes(original + marker)
    require(variant.read_bytes()[:len(original)] == original, "overlay changed the original linked image")
    overlay_report = {**report, "input": {"caller": identity(variant), "callee": initial["callee"]},
                      "overlay": {"original_manifest": identity(manifest), "original_input": initial["caller"],
                                  "verified_image_prefix": len(original), "appended_bytes": marker.hex(),
                                  "native_behavior": "observed on original module before adding overlay"}}
    overlay_manifest = overlay / manifest.name
    overlay_manifest.write_text(json.dumps(overlay_report, indent=2) + "\n", encoding="utf-8")
    make_projects(overlay_manifest, source, {"borrow-compatible", "caller-compatible"})
    return manifest


def console_suite(name, manifest, console, output, require_products=False, product_observation_seconds=3600):
    if name == "source-ownership":
        from check_frontend import check_console

        return check_console(manifest, console, output, identity, PeBytes)
    if name == "business":
        from run_business_console import observe

        return observe(console, manifest, output, require_products=require_products, product_observation_seconds=product_observation_seconds)
    from replay_product import replay

    if name == "native-effects":
        from check_lift_report import check

        kind, report_name, check_name = "lift", "source-lift-oracle-comparison.json", "check_lift_report.py"
    else:
        from check_abi_report import check

        kind, report_name, check_name = "abi", "call-binding-oracle-comparison.json", "check_abi_report.py"
    capture = replay(kind, manifest, console, output)
    try:
        compared = check(manifest, capture)
    except (OSError, KeyError, ValueError) as error:
        compared = {"status": "failed", "comparison_error": f"{type(error).__name__}: {error}",
                    "protected_execution": "not_run"}
    compared["ordinary_console_capture"] = identity(capture)
    compared["verification_tool"] = identity(HERE / check_name)
    report = output / report_name
    report.write_text(json.dumps(compared, indent=2) + "\n", encoding="utf-8")
    print(report)
    status = 0 if compared["status"] == "passed" else 1
    if name == "stack-borrow":
        overlay_manifest = manifest.parent / "overlay" / manifest.name
        if overlay_manifest.is_file():
            status |= console_suite(name, overlay_manifest, console, output / "overlay")
    return status


def business_suite(output, tool, toolchain):
    from build_business import build
    from verify_business import verify

    build(output, tool, toolchain)
    return verify(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    suites = {"source-ownership": ownership_suite, "native-effects": effects_suite, "stack-borrow": stack_borrow_suite,
              "business": business_suite}
    parser.add_argument("--suite", choices=(*suites, "all"), default="source-ownership")
    parser.add_argument("--console", type=Path, help="Verify the selected fixtures against the ordinary Debug x64 console")
    parser.add_argument("--manifest", type=Path, help="Reuse the native manifest for one suite with --console")
    parser.add_argument("--require-products", action="store_true", help="Require every positive business project to publish and pass native replay")
    parser.add_argument("--product-observation-seconds", type=int, default=3600,
                        help="Observation time limit per positive business build")
    args = parser.parse_args()
    if args.manifest and (not args.console or args.suite == "all"):
        parser.error("--manifest requires --console and one fixture suite")
    if args.require_products and (not args.console or args.suite not in ("business", "all")):
        parser.error("--require-products needs --console with the business or all suite")
    if args.product_observation_seconds <= 0:
        parser.error("--product-observation-seconds must be positive")
    output = args.output.resolve()
    if args.manifest:
        return console_suite(args.suite, args.manifest.resolve(), args.console.resolve(), output / "console",
                             args.require_products, args.product_observation_seconds)
    output.mkdir(parents=True)
    tool = {name: shutil.which(name + ".exe") for name in ("ml64", "cl", "link", "dumpbin")}
    require(os.name == "nt" and all(tool.values()), "use a Visual Studio x64 developer prompt")
    toolchain = {"vc_tools": os.environ.get("VCToolsVersion"), "windows_sdk": os.environ.get("WindowsSDKVersion"),
                 "executables": [identity(Path(path)) for path in tool.values()]}
    status = 0
    for name in suites if args.suite == "all" else (args.suite,):
        directory = output / name if args.suite == "all" else output
        directory.mkdir(exist_ok=True)
        manifest = suites[name](directory, tool, toolchain)
        if args.console:
            status |= console_suite(name, manifest, args.console.resolve(), directory / "console",
                                    args.require_products, args.product_observation_seconds)
    return status


if __name__ == "__main__":
    raise SystemExit(main())
