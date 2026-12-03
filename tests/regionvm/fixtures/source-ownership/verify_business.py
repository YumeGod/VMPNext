"""Compare fixed native EXE and DLL business samples with independent expected results."""

from concurrent.futures import ThreadPoolExecutor
import ctypes as ct
import json
from pathlib import Path
import re
import subprocess
from threading import Barrier
from time import perf_counter_ns

from business_model import (RECORD_SENTINEL, SENTINEL, batch_model, circuit_model, control_model, diamond_model, mini_model, private_model)
from build_business import BUSINESS_FORMAT_VERSION, FIXTURE_SOURCE
from call_frames_model import (CALL_NAMES, RESUME_NAMES, RET_NAMES, expected as expected_call_frame,
                               observed as observed_call_frame, samples as call_frame_samples)
from make_business_projects import make_projects

from run_fixture import PeBytes, identity, require
from verify_abi import fixture_imports


MAP = re.compile(r"^\s+[0-9a-f]+:[0-9a-f]+\s+(Fixture\w+)\s+([0-9a-f]{16})\s", re.IGNORECASE)
DISASM = re.compile(r"^\s+([0-9a-f]{16}):\s+((?:[0-9a-f]{2} )+)\s*(.*)$", re.IGNORECASE)
DISASM_BYTES_CONTINUED = re.compile(r"^\s{10,}([0-9a-f]{2}(?: [0-9a-f]{2})*)\s*$", re.IGNORECASE)
MARKERS = (
    "FixtureMiniLoop", "FixtureMiniPure", "FixtureMiniLoad32", "FixtureMiniMerge", "FixtureMiniInternalCall",
    "FixtureMiniBackedge", "FixtureMiniExternalCall", "FixtureControlLoop", "FixtureControlDiamond", "FixtureControlMerge",
    "FixtureControlSwap", "FixtureControlBackedge", "FixtureControlCallA", "FixtureControlCallB", "FixtureControlRecursionCall",
    "FixtureCircuitCarry", "FixtureCircuitBranch", "FixtureDiamondEven", "FixtureDiamondOdd", "FixtureDiamondMerge",
    "FixtureDiamondBackedge", "FixturePrivateStore8", "FixturePrivateStore16", "FixturePrivateStore32", "FixturePrivateStore64",
)


class Record(ct.Structure):
    _fields_ = [("key", ct.c_uint32), ("amount", ct.c_uint32), ("flags", ct.c_uint32)]


class Ledger(ct.Structure):
    _fields_ = [("events", ct.c_uint32 * 16), ("event_count", ct.c_uint32), ("reentries", ct.c_uint32),
                ("depth", ct.c_uint32), ("nested_result", ct.c_uint64)]


class MiniContext(ct.Structure):
    _fields_ = [("calls", ct.c_uint32), ("reentries", ct.c_uint32), ("depth", ct.c_uint32), ("reenter", ct.c_uint32),
                ("nested_result", ct.c_uint64)]


class MiniObservation(ct.Structure):
    _fields_ = [("returned", ct.c_uint64), ("context", MiniContext), ("fault_code", ct.c_uint32),
                ("exception_access", ct.c_uint32), ("exception_pc", ct.c_size_t), ("thread_id", ct.c_uint32)]


def type_argv(method, restype, *argtypes):
    method.restype = restype
    method.argtypes = argtypes
    return method


def read_disassembly(path, image_base):
    entries = {}
    previous = None
    for line in path.read_text(encoding="oem").splitlines():
        row = DISASM.match(line)
        if row:
            previous = int(row[1], 16) - image_base
            entries[previous] = (bytes.fromhex(row[2]), row[3])
            continue
        tail = DISASM_BYTES_CONTINUED.match(line)
        if previous is not None and tail:
            raw, mnemonic = entries[previous]
            raw += bytes.fromhex(tail[1])
            require(len(raw) <= 15, f"invalid continued x64 instruction at {previous:#x}")
            entries[previous] = (raw, mnemonic)
        else:
            previous = None
    return entries


def map_oracle(folder, info):
    paths = {name: folder / record["file"] for name, record in info.items()}
    pe = PeBytes(paths["input"])
    symbols = {m[1]: int(m[2], 16) - pe.image_base for line in paths["map"].read_text(encoding="oem").splitlines()
               if (m := MAP.match(line))}
    disassembly = read_disassembly(paths["disassembly"], pe.image_base)
    _, imports = fixture_imports(pe, "region-ledger.dll")

    def instruction(rva):
        raw, text = disassembly[rva]
        require(0 < len(raw) <= 15 and pe.read(rva, len(raw)) == raw, f"disassembler and PE disagree at {rva:#x}")
        return {**pe.witness(rva, len(raw)), "mnemonic_report": text}

    witnesses = {name: instruction(symbols[name]) for name in MARKERS}
    direct = []
    for origin, destination in (("FixtureMiniInternalCall", "FixtureMiniFold"), ("FixtureControlCallA", "FixtureControlHelper"),
                                ("FixtureControlCallB", "FixtureControlHelper"), ("FixtureControlRecursionCall", "FixtureControlRecursive")):
        rva = symbols[origin]
        raw = pe.read(rva, 5)
        require(raw[0] == 0xE8 and rva + 5 + int.from_bytes(raw[1:], "little", signed=True) == symbols[destination],
                f"wrong machine call target at {origin}")
        direct.append({"instruction": instruction(rva), "target": destination, "target_rva": symbols[destination], "continuation_rva": rva + 5})

    batch_entry = symbols["FixtureProcessBatch"]
    ranges = pe.unwind({batch_entry, symbols["FixtureMini"], symbols["FixtureControl"]})
    batch = ranges[batch_entry]
    ledger_calls = []
    for rva, (raw, text) in disassembly.items():
        if not batch["begin_rva"] <= rva < batch["end_rva"] or not text.startswith("call"):
            continue
        if len(raw) == 5 and raw[0] == 0xE8:
            destination = rva + 5 + int.from_bytes(raw[1:], "little", signed=True)
            direct.append({"instruction": instruction(rva), "target_rva": destination, "continuation_rva": rva + 5})
        if len(raw) == 6 and raw[:2] == b"\xff\x15":
            slot = rva + 6 + int.from_bytes(raw[2:], "little", signed=True)
            if slot == imports["FixturePostLedger"]["iat"]["rva"]:
                ledger_calls.append(rva)
    require(len(ledger_calls) == 1, "the record-processing function must call the actual ledger import once")
    callers = {row["target_rva"] for row in direct if batch["begin_rva"] <= row["instruction"]["rva"] < batch["end_rva"]}
    require({symbols["FixtureNormalize"], symbols["FixtureChecksum"]}.issubset(callers), "missing either private C07 call")
    exports = pe.exports()
    require(all(name not in exports for name in ("FixtureNormalize", "FixtureChecksum")), "private record helpers are publicly exported")
    iat_calls = []
    for rva, name in ((symbols["FixtureMiniExternalCall"], "FixtureMiniFinalize"), (ledger_calls[0], "FixturePostLedger")):
        raw = pe.read(rva, 6)
        slot = imports[name]["iat"]["rva"]
        require(raw[:2] == b"\xff\x15" and rva + 6 + int.from_bytes(raw[2:], "little", signed=True) == slot,
                f"call does not reach {name}'s physical import slot")
        iat_calls.append({"target": name, "instruction": instruction(rva), "iat": imports[name]["iat"], "continuation_rva": rva + 6})
    call = ledger_calls[0]
    frame_changes = [rva for rva, (_, text) in disassembly.items() if batch_entry <= rva < batch["end_rva"] and
                     re.match(r"^(?:add|sub|mov|lea|and)\s+rsp,", text)]
    require(len(frame_changes) == 2, "expected one original stack allocation and one final release")
    prologue, epilogue = frame_changes
    require(pe.read(prologue, 4) == b"\x48\x83\xec\x68" and pe.read(epilogue, 4) == b"\x48\x83\xc4\x68",
            "original stack allocation and release differ")
    definitions = ((0, -8, "rcx"), (1, -13, "rdx"), (2, -18, "r8d"), (3, -25, "r9"), (4, -29, "dword ptr [rsp+20h]"))
    arguments = []
    for index, displacement, storage in definitions:
        write = instruction(call + displacement)
        require(storage + "," in write["mnemonic_report"], f"original argument {index} write differs")
        arguments.append({"index": index, "storage": storage, "definition": write})
    next_paths = [instruction(call - gap) for gap in (59, 52)]
    require(all("qword ptr [rsp+48h]," in row["mnemonic_report"] for row in next_paths),
            "original next-pointer merge slot differs")
    frame = {"entry_allocation": instruction(prologue), "exit_release": instruction(epilogue),
             "unchanged_frame_from_entry_bytes": -104, "callee_home_space_from_call_rsp": [0, 32],
             "fifth_argument_slot_from_call_rsp": [32, 40], "arguments": arguments,
             "next_record_pointer_definitions_before_merge": next_paths}
    return {"symbols": symbols, "original_instruction_witnesses": witnesses, "original_private_and_direct_calls": direct,
            "original_ledger_import_calls": iat_calls, "ledger_frame_witnesses": frame,
            "unwind": ranges, "preferred_image_base": pe.image_base}


class NativeDll:
    def __init__(self, path):
        self.library = ct.WinDLL(str(path))
        pick = lambda name, restype, *args: type_argv(getattr(self.library, name), restype, *args)
        self.mini = pick("FixtureProbeMini", ct.c_bool, *([ct.c_uint32] * 4), ct.c_bool, ct.c_bool, ct.POINTER(MiniObservation))
        self.batch = pick("FixtureProcessBatch", ct.c_uint64, ct.POINTER(Record), ct.POINTER(Record), ct.c_uint32, ct.POINTER(Ledger))
        self.control = pick("FixtureControl", ct.c_uint64, *([ct.c_uint32] * 4))
        self.alternate = pick("FixtureControlAlternate", ct.c_uint64, *([ct.c_uint32] * 4))
        self.circuit = pick("FixtureCircuit", ct.c_uint64, *([ct.c_uint32] * 3))
        self.diamond = pick("FixtureDiamond", ct.c_uint64, *([ct.c_uint32] * 3))
        self.private = pick("FixturePrivateObject", ct.c_uint64, ct.c_uint32, ct.c_uint32, ct.c_uint64, ct.c_uint32)

    def mini_case(self, args):
        result = MiniObservation()
        result.returned = SENTINEL
        require(self.mini(*args, ct.byref(result)), "could not allocate or release a fixture page")
        context = result.context
        return {"returned": hex(result.returned), "calls": context.calls, "reentries": context.reentries, "depth_after": context.depth,
                "nested_result": hex(context.nested_result), "exception_code": hex(result.fault_code),
                "exception_access": result.exception_access, "thread_id": result.thread_id,
                "fault_rva": result.exception_pc - self.library._handle if result.exception_pc else 0}

    def batch_case(self, rows, alias):
        array_type = Record * len(rows)
        incoming = array_type(*(Record(*row) for row in rows))
        outgoing = incoming if alias else array_type(*(Record(*RECORD_SENTINEL) for _ in rows))
        ledger = Ledger()
        result = self.batch(incoming, outgoing, len(rows), ct.byref(ledger))

        def records(memory):
            return [[row.key, row.amount, row.flags] for row in memory]

        return {"returned": hex(result), "input": records(incoming), "output": records(outgoing),
                "events": list(ledger.events[:ledger.event_count]), "reentries": ledger.reentries,
                "depth_after": ledger.depth, "nested_result": hex(ledger.nested_result)}


def invocation(exe, mode, args, folder):
    argv = [str(exe), mode, *map(str, args)]
    start = perf_counter_ns()
    completed = subprocess.run(argv, cwd=folder, capture_output=True, timeout=30)
    wall_ms = (perf_counter_ns() - start) / 1e6
    require(completed.returncode == 0, f"{mode} EXE exited {completed.returncode:#x}: {completed.stderr.decode(errors='replace')}")
    return json.loads(completed.stdout), {"argv": argv, "exit_code": completed.returncode, "wall_ms": wall_ms}


def formats(record):
    return b"".join(word.to_bytes(4, "little") for row in record for word in row).hex()


def measure(folder, artifacts, contract, oracles):
    dll = NativeDll(folder / artifacts["dll"]["input"]["file"])
    exe = folder / artifacts["exe"]["input"]["file"]
    rows = []
    for case in contract["mini"]:
        args = case["args"]
        predicted, path = mini_model(args)
        dll_output = dll.mini_case(args)
        exe_output, cmd = invocation(exe, "mini", args, folder)
        for kind, actual in (("dll", dll_output), ("exe", exe_output)):
            actual_values = {key: actual[key] for key in predicted}
            require(actual_values == predicted, f"{case['id']} {kind} result differs: {actual_values}")
            fault_address = oracles[kind]["symbols"]["FixtureMiniLoad32"] if predicted["exception_code"] != "0x0" else 0
            require(actual["fault_rva"] == fault_address, f"{case['id']} {kind} fault PC differs")
        rows.append({**case, "expected": predicted, "expected_logical_path": path,
                     "actual": {"exe": exe_output, "dll": dll_output}, "command": cmd})

    for case in contract["batch"]:
        records = case["records"]
        alias = case["alias"]
        predicted = batch_model(records, alias)
        args = [int(alias), len(records), *(value for row in records for value in row)]
        exe_output, cmd = invocation(exe, "batch", args, folder)
        dll_output = dll.batch_case(records, alias)
        require(exe_output == dll_output == predicted, f"{case['id']} business results differ: {exe_output} / {dll_output}")
        rows.append({**case, "expected": predicted, "actual": {"exe": exe_output, "dll": dll_output}, "command": cmd,
                     "byte_observation": {"input_after": formats(dll_output["input"]), "output_after": formats(dll_output["output"])}})

    cases = {"control": (control_model, lambda alt, *args: (dll.alternate if alt else dll.control)(*args)),
             "circuit": (circuit_model, dll.circuit), "diamond": (diamond_model, dll.diamond), "private": (private_model, dll.private)}
    for mode, (model, call) in cases.items():
        for case in contract[mode]:
            args = [int(value, 0) if isinstance(value, str) else value for value in case["args"]]
            expected_return, expectation = model(args)
            predicted = {"returned": hex(expected_return)}
            exe_output, cmd = invocation(exe, mode, case["args"], folder)
            dll_output = {"returned": hex(call(*args))}
            require(exe_output == dll_output == predicted, f"{case['id']} result differs: {exe_output} / {dll_output}")
            rows.append({**case, "expected": predicted, "expected_details": expectation,
                         "actual": {"exe": exe_output, "dll": dll_output}, "command": cmd})

    chosen = [next(row for row in rows if row["id"] == case) for case in contract["mini_concurrent"]]
    return rows, measure_concurrency(dll, chosen)


def measure_concurrency(dll, chosen):
    barrier = Barrier(len(chosen))

    def concurrent(case):
        expected = case["expected"]
        barrier.wait(timeout=10)
        started = perf_counter_ns()
        ids = set()
        sample = None
        for _ in range(64):
            sample = dll.mini_case(case["args"])
            require({key: sample[key] for key in expected} == expected and sample["fault_rva"] == 0, "concurrent native result differs")
            ids.add(sample["thread_id"])
        elapsed = perf_counter_ns()
        require(len(ids) == 1, "one native fixture worker changed threads")
        return {"case": case["id"], "thread_id": ids.pop(), "samples": 64, "start_ns": started, "end_ns": elapsed, "last_result": sample}

    with ThreadPoolExecutor(max_workers=len(chosen)) as pool:
        threads = list(pool.map(concurrent, chosen))
    require(len({row["thread_id"] for row in threads}) == len(chosen), "fixture workers must run on distinct native threads")
    overlap = min(row["end_ns"] for row in threads) - max(row["start_ns"] for row in threads)
    require(overlap > 0, "fixture worker intervals did not overlap")
    return {"workers": threads, "overlap_ms": overlap / 1e6}


def call_frame_oracle(folder, artifact):
    pe = PeBytes(folder / artifact["input"]["file"])
    symbols = {row[1]: int(row[2], 16) - pe.image_base
               for line in (folder / artifact["map"]["file"]).read_text(encoding="oem").splitlines() if (row := MAP.match(line))}
    disassembly = read_disassembly(folder / artifact["disassembly"]["file"], pe.image_base)
    calls = []
    for tag, (name, resume) in enumerate(zip(CALL_NAMES, RESUME_NAMES, strict=True), 1):
        rva = symbols[name]
        raw = pe.read(rva, 5)
        require(raw == disassembly[rva][0] and raw[0] == 0xe8 and
                rva + 5 + int.from_bytes(raw[1:], "little", signed=True) == symbols["FixtureCallFramesWorker"] and
                rva + 5 == symbols[resume], f"private call or resume does not match the PE at {name}")
        marker = b"\x41\xbb" + tag.to_bytes(4, "little")
        require(pe.read(symbols[resume], len(marker)) == disassembly[symbols[resume]][0] == marker,
                f"private call resume tag does not match the PE at {resume}")
        calls.append({"instruction": pe.witness(rva, 5), "target_rva": symbols["FixtureCallFramesWorker"],
                      "continuation_rva": symbols[resume], "resume_instruction": pe.witness(symbols[resume], len(marker)), "tag": tag})
    for name in RET_NAMES:
        require(pe.read(symbols[name], 1) == disassembly[symbols[name]][0] == b"\xc3", f"Missing real RET at {name}")
    return {"symbols": symbols, "preferred_image_base": pe.image_base, "calls": calls}


def measure_call_frames(folder, artifacts, contract):
    dll = ct.WinDLL(str(folder / artifacts["dll"]["input"]["file"]))
    invoke = type_argv(dll.FixtureCallFrames, ct.c_uint32, ct.c_uint32, ct.c_uint32, ct.POINTER(ct.c_uint64), ct.c_uint32)
    exe = folder / artifacts["exe"]["input"]["file"]
    oracles = {kind: call_frame_oracle(folder, artifacts[kind]) for kind in ("exe", "dll")}
    rows = []
    for case_id, seed, depth, selector in call_frame_samples(contract):
        native_exe, command = invocation(exe, "call-frames", [seed, depth, selector], folder)
        slots = (ct.c_uint64 * 8)()
        value = invoke(seed, depth, slots, selector)
        actual = {"exe": native_exe, "dll": {"returned": value, "image_base": dll._handle, "slots": list(slots)}}
        expected = {}
        for kind, raw in actual.items():
            symbols = oracles[kind]["symbols"]
            expected[kind] = expected_call_frame(seed, depth, selector, symbols)
            view = observed_call_frame(raw, selector, symbols, native=True)
            require(view == expected[kind], f"{case_id} {kind} private call frame differs: {view}")
        rows.append({"id": case_id, "seed": seed, "depth": depth, "selector": selector, "expected": expected,
                     "native": actual, "exe_command": command})
    require(rows and len({row["id"] for row in rows}) == len(rows), "missing or repeated private call frame cases")
    return {"artifacts": artifacts, "contract": contract, "oracles": oracles, "cases": rows}


def verify(folder):
    build = json.loads((folder / "business-build.json").read_text(encoding="utf-8"))
    contract_file = FIXTURE_SOURCE / "cases.json"
    contract = json.loads(contract_file.read_text(encoding="utf-8"))
    artifacts = build["artifacts"]
    before = {key: identity(folder / row["input"]["file"]) for key, row in artifacts.items()}
    oracles = {name: map_oracle(folder, artifacts[name]) for name in ("exe", "dll")}
    samples, threads = measure(folder, artifacts, contract, oracles)
    call_frames = measure_call_frames(folder, build["call_frames"], contract["call_frames"])
    required = {item for items in contract["mechanisms"].values() for item in items}
    actual = {row["id"] for row in samples}
    require(len(actual) == len(samples) and required.issubset(actual), "named public fixture cases missing or repeated")
    require(before == {key: identity(folder / row["input"]["file"]) for key, row in artifacts.items()}, "native binary was changed")
    projects = make_projects(folder, artifacts, oracles, identity)
    native_sources = ("business.h", "business.cpp", "business.def", "ledger.cpp", "mini.asm", "controls.asm", "call_frames.asm",
                      "call_frames_driver.cpp", "driver.cpp", "cases.json")
    drivers = ("build_business.py", "business_model.py", "call_frames_model.py", "verify_business.py", "make_business_projects.py",
               "business_call_evidence.py")
    manifest = {"format_version": BUSINESS_FORMAT_VERSION, "profile": build["profile"], "fixture_version": contract["version"],
                "native_exe_and_dll": "passed", "source_ir_reference_execution": "not_run", "generation_container": "not_run",
                "protected_product": "not_run", "original_native_dynamic_pc_trace": "not_run",
                "inputs": before, "build": identity(folder / "business-build.json"),
                "ordinary_project_registry": identity(projects),
                "frozen_source_inputs": [identity(FIXTURE_SOURCE / name) for name in native_sources] +
                                        [identity(Path(__file__).with_name(name)) for name in drivers],
                "oracles": oracles,
                "call_frames": call_frames,
                "case_count": len(samples), "cases": samples, "concurrency": threads,
                "required_product_mechanisms": {name: {"native_cases": choices, "protected_execution": "not_run"}
                                                for name, choices in contract["mechanisms"].items()}}
    target = folder / "native-business-manifest.json"
    target.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"{len(samples)}/{len(samples)} cases passed through both native formats")
    count = len(call_frames["cases"]) * 2
    print(f"RegionVM native private call frames {count}/{count}")
    print(target)
    return target
