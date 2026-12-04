"""Build and compare two native Win64 workers over the same counter and publication flag."""

import argparse
from dataclasses import dataclass
import json
import shutil
import sys
from pathlib import Path


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
SOURCES = FIXTURES / "shared-workers"
sys.path.insert(0, str(FIXTURES / "source-ownership"))
from run_fixture import DUMP_LINE, PeBytes, build_debug_dll, command, dump_fixture, identity, require


STEM = "shared-workers"
WORKERS = ("PublishWork", "AcquireWork")
SHARED = 0x6000


@dataclass(frozen=True)
class Site:
    worker: int
    opcode: str
    effect: str
    cell: int
    arguments: tuple[int, ...]


SITES = {
    "publish-count": Site(0, "lock xadd", "atomic-add", 0, (1,)),
    "publish-ready": Site(0, "xchg", "atomic-exchange", 1, (1,)),
    "acquire-ready": Site(1, "lock cmpxchg", "atomic-compare-exchange", 1, (0, 0)),
    "acquire-count": Site(1, "lock xadd", "atomic-add", 0, (10,)),
}
ORDERS = {
    "publish": ("publish-count", "publish-ready", "acquire-ready", "acquire-count"),
    "acquire": ("acquire-ready", "acquire-count", "publish-count", "publish-ready"),
    "interleaved": ("publish-count", "acquire-ready", "publish-ready", "acquire-count"),
}


def locate_sites(dll, disassembly):
    pe = PeBytes(dll)
    exports = pe.exports()
    instructions = {}
    for line in disassembly.read_text(encoding="oem").splitlines():
        if match := DUMP_LINE.match(line):
            address, raw, mnemonic = match.groups()
            instructions[int(address, 16) - pe.image_base] = (bytes.fromhex(raw), " ".join(mnemonic.lower().split()))
    entries = []
    sites = {}
    for worker, name in enumerate(WORKERS):
        entry = exports[name]
        rva = entry["target_rva"]
        require(entry["kind"] == "code", f"{name} does not export code")
        entries.append({"name": name, **entry})
        expected = [(label, site.opcode) for label, site in SITES.items() if site.worker == worker]
        found = []
        while rva in instructions:
            raw, mnemonic = instructions[rva]
            if mnemonic == "ret":
                break
            if mnemonic.startswith(("lock ", "xchg ")):
                fields = mnemonic.split("dword ptr ")
                require(len(fields) == 2 and "[" in fields[1], f"Unexpected atomic operand at RVA {rva:#x}")
                opcode = " ".join(mnemonic.split()[:2]) if mnemonic.startswith("lock ") else "xchg"
                witness = pe.witness(rva, len(raw))
                require(witness["bytes"] == raw.hex(), f"Disassembly differs from the PE at RVA {rva:#x}")
                found.append((opcode, witness))
            rva += len(raw)
        require(rva in instructions and instructions[rva][1] == "ret" and
                [opcode for opcode, _ in found] == [opcode for _, opcode in expected],
                f"{name} did not compile to the expected ordered native atomics and RET")
        for (label, _), (opcode, witness) in zip(expected, found):
            sites[label] = {"worker": worker, "opcode": opcode, **witness}
    return entries, sites


def observe(output):
    output.mkdir(parents=True)
    tools = {name: shutil.which(name + ".exe") for name in ("cl", "link", "dumpbin")}
    require(sys.platform == "win32" and all(tools.values()), "Use a Visual Studio x64 Developer Command Prompt")
    commands = []
    workers, exports, native = (SOURCES / name for name in ("workers.c", "workers.def", "native.c"))
    dll, map_file = build_debug_dll(output, tools, commands, STEM, None, workers, exports)
    disassembly = dump_fixture(output, tools, commands, dll)
    entries, sites = locate_sites(dll, disassembly)
    command([tools["cl"], "/nologo", "/c", "/Od", "/MTd", "/Z7", "/W4", "/WX", "/Fonative.obj", native],
            output, output / "native-cl.log", commands)
    driver = output / f"{STEM}-native.exe"
    command([tools["link"], "/nologo", "/MACHINE:X64", "/SUBSYSTEM:CONSOLE", "/INCREMENTAL:NO", "/DEBUG:FULL",
             f"/OUT:{driver.name}", "native.obj", f"{STEM}.lib", "kernel32.lib"],
            output, output / "native-link.log", commands)
    artifacts = [identity(path) for path in (dll, map_file, output / f"{STEM}.pdb", disassembly,
                                             driver, driver.with_suffix(".pdb"))]
    observations = {}
    for order, expected in (("publish", [0, 0x100000001]), ("acquire", [0xa00000000, 0])):
        log = output / f"{order}-native.log"
        command([driver, order], output, log, commands)
        count, ready, publisher, acquirer, publisher_id, acquirer_id = log.read_text(encoding="ascii").split()
        worker_results = [int(publisher, 16), int(acquirer, 16)]
        shared = [int(count), int(ready)]
        thread_ids = [int(publisher_id), int(acquirer_id)]
        require(worker_results == expected and shared == [11, 1] and all(thread_ids) and len(set(thread_ids)) == 2,
                f"{order} native worker results or thread IDs differ, see {log}")
        observations[order] = {"order": ORDERS[order], "worker_results": worker_results, "shared": shared,
                               "windows_thread_ids": thread_ids, "log": identity(log)}
    require(identity(dll) == artifacts[0], "Native DLL bytes changed during observation")
    manifest = {"format_version": 1, "profile": "Debug x64", "input": artifacts[0], "artifacts": artifacts,
                "sources": [identity(path) for path in (workers, SOURCES / "workers.h", exports, native, Path(__file__))],
                "toolchain": [identity(Path(tool)) for tool in tools.values()], "commands": commands,
                "entries": entries, "sites": sites, "native": observations}
    (output / f"{STEM}-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def value(bits, number):
    return {"bits": bits, "value": hex(number), "defined_mask": hex((1 << bits) - 1)}


def check_trace(order, result, manifest, worker_results, final_shared):
    entries = [entry["target_rva"] for entry in manifest["entries"]]
    workers = result["workers"]
    expected_bytes = b"".join(cell.to_bytes(4, "little") for cell in final_shared)
    require(result["input_sha256"] == manifest["input"]["sha256"] and
            [worker["entry_rva"] for worker in workers] == entries and
            len({worker["stack"] for worker in workers}) == 2 and
            [worker["rax"] for worker in workers] == [value(64, number) for number in worker_results] and
            result["shared_bytes"] == [value(8, byte) for byte in expected_bytes],
            f"{order}: source input, private stacks, worker returns or shared bytes differ")
    trace = result["shared_effects"]
    labels = ORDERS[order]
    require(len(trace) == len(labels), f"{order}: unexpected number of shared operations")
    shared = [0, 0]
    for sequence, (label, event) in enumerate(zip(labels, trace)):
        site = SITES[label]
        rva = manifest["sites"][label]["rva"]
        old = shared[site.cell]
        # The original routine returns its old count in the high word and old ready flag in the low word.
        packed = worker_results[site.worker]
        observed = packed >> 32 if site.cell == 0 else packed & 0xffffffff
        if site.effect == "atomic-add":
            shared[site.cell] += site.arguments[0]
        elif site.effect == "atomic-exchange":
            shared[site.cell] = site.arguments[0]
        elif old == site.arguments[0]:
            shared[site.cell] = site.arguments[1]
        expected = {"sequence": sequence, "worker": site.worker, "rva": rva, "kind": site.effect, "width": 32,
                    "order": 1, "outcome": 0, "address": SHARED + site.cell * 4,
                    "arguments": [value(32, item) for item in site.arguments], "results": [value(32, observed)],
                    "after": value(32, shared[site.cell])}
        require(old == observed and all(event[key] == item for key, item in expected.items()),
                f"{order}: {label} differs at RVA {rva:#x}, expected {expected}, observed {event}")
    require(shared == final_shared, f"{order}: shared operation commits do not account for the final memory")


def replay(output, executable):
    manifest_file = output / f"{STEM}-manifest.json"
    report_file = output / f"{STEM}-reference.json"
    report_file.unlink(missing_ok=True)
    manifest = json.loads(manifest_file.read_bytes())
    require(set(manifest["native"]) == {"publish", "acquire"}, "Expected both native worker orders")
    native_logs = [observation["log"] for observation in manifest["native"].values()]
    for artifact in (*manifest["artifacts"], *native_logs):
        require(identity(output / artifact["file"]) == artifact, f"Frozen worker fixture changed: {artifact['file']}")
    args = [executable, "--scheduled-pair", output / manifest["input"]["file"]]
    for entry in manifest["entries"]:
        args.extend(("--symbol-rva", entry["name"], hex(entry["target_rva"])))
    commands = []
    cases = {}
    for order, labels in ORDERS.items():
        native = manifest["native"].get(order)
        if native:
            require(tuple(native["order"]) == labels, f"{order} native schedule differs from the reference request")
        schedule = [f"{SITES[label].worker}@{manifest['sites'][label]['rva']:x}" for label in labels]
        lines = [" ".join(("00" * 8, *schedule)), *(f"{name} {SHARED:x} 0 0 0" for name in WORKERS)]
        input_file = output / f"{order}-reference-input.txt"
        input_file.write_bytes(("\n".join(lines) + "\n").encode("ascii"))
        log = output / f"{order}-reference.log"
        payload = input_file.read_bytes()
        command(args, output, log, commands, stdin=payload)
        result = json.loads(log.read_bytes())
        if native:
            check_trace(order, result, manifest, native["worker_results"], native["shared"])
        else:
            check_trace(order, result, manifest, [0, 0x100000000], [11, 1])
            repeated = output / f"{order}-reference-repeat.log"
            command(args, output, repeated, commands, stdin=payload)
            require(result == json.loads(repeated.read_bytes()), "Reference-only interleaving is not repeatable")
        cases[order] = {"native_observation": native, "reference_input": identity(input_file), "reference": result}
    report = {"profile": "Debug x64", "manifest": identity(manifest_file), "reference_executable": identity(executable),
              "cases": cases, "commands": commands, "matches": True}
    report_file.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print("RegionVM shared workers: two native orders matched and reference-only interleaving repeated")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--build", action="store_true")
    mode.add_argument("--replay", type=Path)
    args = parser.parse_args()
    if args.build:
        observe(args.output.resolve())
    else:
        replay(args.output.resolve(), args.replay.resolve())


if __name__ == "__main__":
    main()
