"""Cross-check a Win64 IAT and ABI fixture with independent native observations."""

import ctypes as ct
import json
import os
from pathlib import Path
import re
import uuid


MAP_LINE = re.compile(r"^\s+[0-9a-f]+:[0-9a-f]+\s+(M23\w+|ReenterStackFixture)\s+([0-9a-f]+)\s", re.IGNORECASE)
DUMP_LINE = re.compile(r"^\s+([0-9a-f]{16}):\s+((?:[0-9a-f]{2} )+)\s*(.*)$", re.IGNORECASE)


class CallerWords(ct.Structure):
    _fields_ = [("left", ct.c_uint32), ("cell", ct.c_int32), ("right", ct.c_uint32)]


class FaultObservation(ct.Structure):
    _fields_ = [("written", ct.c_uint32), ("kind", ct.c_uint32), ("address", ct.c_size_t), ("pc", ct.c_size_t)]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def bind(module, name, restype, *argtypes):
    fn = getattr(module, name)
    fn.argtypes = argtypes
    fn.restype = restype
    return fn


def ascii_at(image, rva):
    section = image.section(rva)
    text = image.read(rva, section["rva"] + section["raw_size"] - rva)
    require(b"\x00" in text, "unterminated PE string")
    return text.split(b"\x00", 1)[0].decode("ascii")


def fixture_imports(image, module):
    directory, size = image.directories[1]
    for offset in range(0, size - 19, 20):
        desc = directory + offset
        lookup, _, _, name_rva, table = image.unpack("<IIIII", desc)
        if not name_rva:
            break
        if ascii_at(image, name_rva).casefold() != module.casefold():
            continue
        lookup = lookup or table
        section = image.section(lookup)
        size = section["rva"] + section["raw_size"] - lookup
        entries = {}
        for offset in range(0, size - 7, 8):
            item, = image.unpack("<Q", lookup + offset)
            if item == 0:
                return image.witness(desc, 20), entries
            require(item & (1 << 63) == 0, "fixture targets must be imported by name")
            name = ascii_at(image, item + 2)
            entries[name] = {"iat": image.witness(table + offset, 8), "lookup": image.witness(lookup + offset, 8)}
        raise ValueError("fixture import lookup lacks terminator")
    raise ValueError("fixture import descriptor not found")


def call_provenance(caller_image, symbols, caller_loaded, callee_image, callee_loaded, contract):
    descriptor, iat = fixture_imports(caller_image, contract["callee_dll"])
    imports = []
    callee_exports = callee_image.exports()
    for row in contract["iat_calls"]:
        rva = symbols[row["site"]]
        target = row["target"]
        require(caller_image.read(rva, 2) == b"\xff\x15", f"{row['site']} is not an IAT call")
        slot = rva + 6 + caller_image.unpack("<i", rva + 2)[0]
        require(slot == iat[target]["iat"]["rva"], f"raw IAT slot differs at {row['site']}")
        actual_va = ct.c_void_p.from_address(caller_loaded._handle + slot).value
        export = callee_exports[target]
        require(actual_va == export["target_rva"] + callee_loaded._handle, f"loaded export differs for {target}")
        imports.append({**row, "instruction": caller_image.witness(rva, 6), "lookup": iat[target]["lookup"],
                        "iat": iat[target]["iat"], "export": export, "resolved_export_rva": actual_va - callee_loaded._handle})
    direct = []
    for item in contract["direct_calls"]:
        pc = symbols[item["site"]]
        require(caller_image.read(pc, 1) == b"\xe8", f"{item['site']} is not a direct call")
        target = pc + 5 + caller_image.unpack("<i", pc + 1)[0]
        require(target == symbols[item["target"]], f"{item['site']} has wrong direct target")
        direct.append({**item, "instruction": caller_image.witness(pc, 5), "target_rva": target})
    return {"import_descriptor": descriptor, "iat_calls": imports, "direct_calls": direct}


def stack_provenance(image, symbols, contract):
    frames = image.unwind({symbols[row["member"]] for row in contract["iat_calls"]} | {symbols["M23StackReenter"]})
    layouts = []
    for row in contract["stack_layouts"]:
        pc = symbols[row["member"]]
        allocation = bytes((0x48, 0x83, 0xec, row["allocation"]))
        require(image.read(pc, len(allocation)) == allocation, f"{row['member']} allocated a different frame")
        require((8 - row["allocation"]) % 16 == 0, "call stack is not aligned")
        sites = {}
        for label, text in row["sites"].items():
            encoded = bytes.fromhex(text)
            site = symbols[label]
            require(image.read(site, len(encoded)) == encoded, f"{label} uses an unexpected stack offset")
            sites[label] = image.witness(site, len(encoded))
        live = [row["home_range"]]
        if "fifth_slot" in row:
            live.append(row["fifth_slot"])
        overlap = any(start < end_other and start_other < end
                      for start, end in row["ranges"] for start_other, end_other in live)
        require(overlap == row["expected_outgoing_alias"], f"{row['member']} outgoing stack range differs")
        layouts.append({**row, "original_allocation": image.witness(pc, len(allocation)), "sites": sites,
                        "outgoing_alias": overlap, "unwind": frames[pc]})
    return {"layouts": layouts, "unwind": frames}


def native_observations(caller, callee, contract):
    stack = bind(caller, "M23ObserveStack", None, *([ct.POINTER(ct.c_uint32)] * 4))
    outer, inner, calls, depth = [ct.c_uint32() for _ in range(4)]
    stack(ct.byref(outer), ct.byref(inner), ct.byref(calls), ct.byref(depth))
    stack_actual = {"outer_bytes": outer.value.to_bytes(4, "little").hex(), "inner_bytes": inner.value.to_bytes(4, "little").hex(),
                    "callback_count": calls.value, "depth_after": depth.value}
    require(stack_actual == contract["stack_result"], f"recursive native frames differ: {stack_actual}")

    call = bind(caller, "M23CallerState", ct.c_int32, ct.c_int32, ct.POINTER(ct.c_int32))
    native_calls = []
    for case in contract["caller_cases"]:
        memory = CallerWords(0x44443333, -88, 0x77776666)
        before = bytes(memory).hex()
        cell = ct.cast(ct.byref(memory, CallerWords.cell.offset), ct.POINTER(ct.c_int32))
        value = call(case["input"], cell)
        require(value == case["returned"] and memory.cell == case["cell_after"] and
                memory.left == 0x44443333 and memory.right == 0x77776666, "caller output, written width or callback result differs")
        native_calls.append({**case, "before": before, "after": bytes(memory).hex(), "write_range": [4, 8]})

    retain = bind(caller, "M23RetainCallback", None)
    invoke = bind(callee, "InvokeRemembered", ct.c_int32, ct.c_int32, ct.POINTER(ct.c_int32))
    clear_callback = bind(callee, "ClearCallback", None)
    delayed = contract["delayed_callback"]
    word = ct.c_int32(delayed["cell"])
    retain()
    returned = invoke(delayed["input"], ct.byref(word))
    clear_callback()
    empty = invoke(delayed["input"], ct.byref(word))
    require(returned == delayed["returned"] and empty == delayed["returned_after_clear"], "fixture callback retention differs")

    save = bind(callee, "RememberBorrow", None, ct.c_void_p, ct.c_void_p, ct.c_void_p)
    recall = bind(callee, "RecallBorrow", ct.c_void_p)
    clear_borrowed = bind(callee, "ClearBorrow", None)
    owned_memory = ct.create_string_buffer(b"data")
    save(ct.byref(owned_memory), ct.byref(owned_memory, 2), None)
    pointer_retained = recall() == ct.addressof(owned_memory)
    clear_borrowed()
    require(pointer_retained and recall() is None, "actual pointer escape left outside the fixture contract")

    local = bind(caller, "M23LocalCall", ct.c_int32, ct.c_int32)
    results = [[value, local(value)] for value, _ in contract["local_cases"]]
    require(results == contract["local_cases"], "domain-owned helper returned wrong value")
    return {"recursive_stack_borrow": stack_actual, "caller_owned": native_calls, "local_helper": results,
            "delayed_same_thread_callback": {**delayed, "returned": returned, "returned_after_clear": empty},
            "longer_lived_caller_pointer_retained_then_cleared": pointer_retained}


def fault_observation(caller, callee, image, disassembly, expected):
    call = bind(caller, "M23ObserveFault", ct.c_bool, ct.POINTER(FaultObservation))
    result = FaultObservation()
    require(call(ct.byref(result)), "native fault wrapper did not handle the tested read fault")
    require(result.kind == int(expected["code"], 0) and result.written == int(expected["written_before_fault"], 0),
            "native fault code or already-visible effect differs")
    rva = result.pc - callee._handle
    instruction = next((m for line in disassembly.read_text(encoding="oem").splitlines()
                        if (m := DUMP_LINE.match(line)) and int(m[1], 16) == image.image_base + rva), None)
    require(instruction is not None and rva >= image.exports()[expected["callee"]]["target_rva"],
            "read-fault PC not found in callee disassembly")
    bytes_at_fault = bytes.fromhex(instruction[2])
    require(image.read(rva, len(bytes_at_fault)) == bytes_at_fault and "[" in instruction[3], "fault did not match a machine read")
    return {"code": hex(result.kind), "written": hex(result.written), "fault_rva": rva,
            "fault_instruction": {**image.witness(rva, len(bytes_at_fault)), "disassembly": instruction[3]},
            "target_of_read_matched_owned_noaccess_page": bool(result.address)}


def observe_abi(caller, caller_map, callee, disassembly, contract_path, image_type):
    contract = json.loads(contract_path.read_text(encoding="utf-8"))
    caller_image = image_type(caller)
    callee_image = image_type(callee)
    symbols = {m[1]: int(m[2], 16) - caller_image.image_base for line in caller_map.read_text(encoding="oem").splitlines()
               if (m := MAP_LINE.match(line))}
    native_callee = ct.WinDLL(str(callee))
    native_caller = ct.WinDLL(str(caller))
    calls = call_provenance(caller_image, symbols, native_caller, callee_image, native_callee, contract)
    stack = stack_provenance(caller_image, symbols, contract)
    behavior = native_observations(native_caller, native_callee, contract)
    behavior["fault"] = fault_observation(native_caller, native_callee, callee_image, disassembly, contract["fault"])
    return {"fixture_version": contract["version"], "caller_map_symbols": symbols, **calls, "stack": stack,
            "native_behavior": behavior, "compile_only_variants": contract["compile_only_variants"],
            "caller_loaded_base": hex(native_caller._handle), "callee_loaded_base": hex(native_callee._handle)}


def codeview_record(image):
    directory, size = image.directories[6]
    require(size % 28 == 0, "unexpected PE debug directory size")
    candidates = []
    for entry in range(directory, directory + size, 28):
        _, _, _, _, kind, length, data, raw_offset = image.unpack("<IIHHIIII", entry)
        if kind != 2 or length <= 24:
            continue
        record = image.read(data, length)
        if record[:4] != b"RSDS":
            continue
        witness = image.witness(data, length)
        require(raw_offset == witness["file_offset"] and record.endswith(b"\x00"), "invalid RSDS file backing")
        candidates.append({"guid": str(uuid.UUID(bytes_le=record[4:20])), "age": int.from_bytes(record[20:24], "little"),
                           "pdb_path": record[24:-1].decode("utf-8"),
                           "original": witness, "directory_row": image.witness(entry, 28)})
    require(len(candidates) == 1, "expected one RSDS debug record")
    return candidates[0]


def native_signature(type_record):
    kind = type_record["kind"]
    if kind == "function":
        require(type_record["calling_convention"] == 0, "callback does not have the compiler's ordinary C convention")
        arguments = ",".join(native_signature(argument) for argument in type_record["arguments"])
        return f"{native_signature(type_record['return'])}({arguments})"
    if kind == "pointer":
        require(type_record["bits"] == 64, "fixture caller expects a Win64 pointer")
        return f"ptr<{native_signature(type_record['pointee'])}>"
    if kind == "void":
        return kind
    require(kind in ("signed", "unsigned", "float"), f"unexpected compiler type {kind}")
    prefix = {"signed": "i", "unsigned": "u", "float": "f"}[kind]
    return f"{prefix}{type_record['bits']}"


def observe_pdb_types(output, cl, source, callee, caller, contract_file, commands, command, identity, image_type):
    install = os.environ.get("VSINSTALLDIR")
    sdk = Path(install) / "DIA SDK" if install else None
    dia = sdk / "bin" / "amd64" / "msdia140.dll" if sdk else None
    if not dia or not dia.is_file() or not (sdk / "include" / "dia2.h").is_file():
        return {"status": "not_available", "reason": "Visual Studio DIA SDK is unavailable"}

    reader = output / "read_signatures.exe"
    command([cl, "/nologo", "/std:c++17", "/Od", "/MTd", "/Z7", "/W4", "/WX", "/EHsc",
             "/I" + str(sdk / "include"), "/Foread_signatures.obj", "/Fe" + reader.name, source, "ole32.lib",
             "/link", "/DEBUG:FULL", "/MACHINE:X64", "/Brepro", "/PDBALTPATH:%_PDB%"],
            output, output / "pdb-reader-build.log", commands)
    contract = json.loads(contract_file.read_text(encoding="utf-8"))["compiler_types"]
    require(all(re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) for name in contract), "expected C export identifiers")
    image = image_type(callee)
    exports = image.exports()
    record = codeview_record(image)
    pdb = callee.with_suffix(".pdb")
    require(record["pdb_path"] == pdb.name, "linked RSDS record does not identify the original callee PDB")
    signature = ["{" + record["guid"] + "}", record["age"], *contract]
    log = output / "callee-compiler-types.json"
    command([reader, dia, pdb, *signature], output, log, commands)
    other_pdb = caller.with_suffix(".pdb")
    rejected = output / "pdb-wrong-module.log"
    command([reader, dia, other_pdb, *signature], output, rejected, commands, expected_exit=1)
    require("DIA validate PDB GUID and age HRESULT" in rejected.read_text(encoding="utf-8"),
            "wrong-PDB control did not stop at signature validation")
    types = json.loads(log.read_text(encoding="utf-8"))
    observed = {row["name"]: native_signature(row["type"]) for row in types}
    require(observed == contract, f"compiler types differ from declared Win64 fixture functions: {observed}")
    require(all(row["rva"] == exports[row["name"]]["target_rva"] for row in types), "PDB function does not match exact export RVA")
    return {"status": "observed", "physical_export_types": observed, "symbols": types,
            "callee_image": identity(callee), "callee_pdb": identity(pdb), "debug_directory": record,
            "reader": identity(reader), "dia": identity(dia), "wrong_pdb_rejected": identity(rejected),
            "callee_behavior_certification": "not_run"}
