"""Compare partial REP MOVSB and STOSB commits with original Win64 page faults."""

import argparse
import ctypes as ct
import dataclasses
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
sys.path.insert(0, str(FIXTURES / "source-ownership"))
from run_fixture import PeBytes, build_debug_dll, dump_fixture, identity, require


@dataclasses.dataclass(frozen=True)
class Case:
    name: str
    routine: str
    mode: str
    source: int
    destination: int
    count: int
    direction: int
    access: str
    final_bytes: str


CASES = (
    Case("forward-read", "M3RepMove", "rep-read", 0x6000, 0x5000, 5, 0, "read", "1122eeeeeeeeeeee"),
    Case("forward-write", "M3RepMove", "rep-write", 0x6000, 0x5000, 5, 0, "write", "1122eeeeeeeeeeee"),
    Case("backward-read", "M3RepMove", "rep-backward", 0x6004, 0x5004, 5, 1, "read", "eeeeee4455eeeeee"),
    Case("zero-count-read", "M3RepMove", "rep-read", 0x6002, 0x5000, 0, 0, "none", "eeeeeeeeeeeeeeee"),
    Case("forward-fill", "M3RepFill", "rep-write", 0x7a, 0x5000, 5, 0, "write", "7a7aeeeeeeeeeeee"),
    Case("zero-count-write", "M3RepFill", "rep-write", 0x7a, 0x5002, 0, 0, "none", "eeeeeeeeeeeeeeee"),
)


class FaultObservation(ct.Structure):
    _fields_ = [
        ("instruction", ct.c_uint64), ("count", ct.c_uint64), ("access", ct.c_uint64), ("fault_flags", ct.c_uint64),
        ("source_advance", ct.c_int64), ("destination_advance", ct.c_int64), ("fault_position", ct.c_uint64),
        ("exception", ct.c_uint64), ("bytes", ct.c_uint8 * 8),
    ]


def observe(output):
    output.mkdir(parents=True)
    tools = {name: shutil.which(name + ".exe") for name in ("ml64", "cl", "link", "dumpbin")}
    require(os.name == "nt" and all(tools.values()), "Use a Visual Studio x64 Developer Command Prompt")
    commands = []
    assembly, cpp, exports = [FIXTURES / "repeat-move" / name for name in ("repeat_move.asm", "observe.cc", "repeat_move.def")]
    executable, map_file = build_debug_dll(output, tools, commands, "repeat-move", assembly, cpp, exports)
    dump_fixture(output, tools, commands, executable)
    input_identity = identity(executable)
    pe = PeBytes(executable)
    sites = {}
    for symbol, value in re.findall(r"(?m)^\s+[0-9a-f]{4}:[0-9a-f]+\s+(M3Rep(?:Move|Fill)Site)\s+([0-9a-f]+)",
                                    map_file.read_text(encoding="oem")):
        sites[symbol] = pe.witness(int(value, 16) - pe.image_base, 2)
    require(sites["M3RepMoveSite"]["bytes"] == "f3a4" and sites["M3RepFillSite"]["bytes"] == "f3aa",
            "The real REP instructions differ from the source fixtures")
    native = ct.WinDLL(str(executable))
    routine = native.M3RepObserve
    routine.argtypes, routine.restype = (ct.c_uint, ct.POINTER(FaultObservation)), ct.c_int
    samples = {}
    for index, case in enumerate(CASES):
        record = FaultObservation()
        require(routine(index, ct.byref(record)) == 0, f"{case.name} failed to set up its protected memory pages")
        committed = bytes(record.bytes).hex()
        require(committed == case.final_bytes, f"{case.name} committed unexpected native byte values")
        if case.access == "none":
            require(not record.exception, f"{case.name} unexpectedly accessed a protected page")
            values = {"access": "none", "fault_rva": None, "remaining": None, "source_advance": None,
                      "destination_advance": None, "df": None, "bytes": committed}
        else:
            access = "write" if record.access == 1 else "read"
            rva = record.instruction - native._handle
            advance = -2 if case.direction else 2
            require(record.exception == 0xc0000005 and record.fault_position and access == case.access and
                    rva == sites[case.routine + "Site"]["rva"] and record.count == 3 and record.destination_advance == advance,
                    f"{case.name} recorded an unexpected native fault position or partial commit")
            source_advance = record.source_advance if case.routine == "M3RepMove" else None
            require((source_advance is None or source_advance == advance) and
                    (record.fault_flags >> 10) & 1 == case.direction,
                    f"{case.name} observed unexpected native direction and source state")
            values = {"access": access, "fault_rva": rva, "remaining": record.count, "source_advance": source_advance,
                      "destination_advance": record.destination_advance, "df": (record.fault_flags >> 10) & 1, "bytes": committed}
        samples[case.name] = values
    require(identity(executable) == input_identity, "The native input changed during sampling")
    manifest = {"profile": "Debug x64", "input": input_identity, "map": identity(map_file),
                "pdb": identity(output / "repeat-move.pdb"), "commands": commands,
                "toolchain": [identity(Path(tool)) for tool in tools.values()],
                "sources": [identity(path) for path in (assembly, cpp, exports, Path(__file__))],
                "sites": sites, "native": samples}
    (output / "repeat-move-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


def replay(output, executable):
    manifest_file = output / "repeat-move-manifest.json"
    manifest = json.loads(manifest_file.read_bytes())
    dll = output / manifest["input"]["file"]
    for artifact in (manifest["input"], manifest["map"]):
        require(identity(output / artifact["file"]) == artifact, "The frozen REP fixture input has changed")
    arguments = [f"{case.name} {case.routine} {case.source:x} {case.destination:x} {case.count:x} {case.direction:x}"
                 f" {case.mode} 11223344556677880000000000000000 202 {'ee'*8+'00'*16}" for case in CASES]
    result = subprocess.run([executable, dll, "M3RepMove", "M3RepFill"], input="\n".join(arguments) + "\n",
                            capture_output=True, text=True, timeout=90)
    (output / "reference-trace.log").write_text(result.stdout + result.stderr, encoding="utf-8")
    require(result.returncode == 0, f"Source reference runner exited with {result.returncode}")
    records = {row.split()[0]: row for row in result.stdout.splitlines()}
    require(len(records) == len(CASES), "The source reference omitted a REP sample")
    rows = []
    for case in CASES:
        line, *trace = records[case.name].split(" | ")
        _, access, pc, _, flags, defined, *positions, _ = line.split()
        count, source, destination = map(lambda value: int(value, 16), positions[-3:])
        fault = access != "none"
        received = {"access": access, "fault_rva": int(pc, 16) if fault else None, "remaining": count if fault else None,
                    "source_advance": source - case.source if fault and case.routine == "M3RepMove" else None,
                    "destination_advance": destination - case.destination if fault else None,
                    "df": (int(flags, 16) >> 10) & 1 if fault else None,
                    "bytes": int(positions[0], 16).to_bytes(8, "little").hex()}
        site = manifest["sites"][case.routine + "Site"]["rva"]
        events = [list(map(lambda field: int(field, 16), event.split(":"))) for event in trace]
        operations = [(event[2], event[5]) for event in events if event[0] == site]
        expected_ops = []
        if case.count:
            expected_ops = [(1, 0)] * 2 if case.routine == "M3RepFill" else [(0, 0), (1, 0)] * 2
            if case.access == "read":
                expected_ops.append((0, 1))
            else:
                if case.routine == "M3RepMove":
                    expected_ops.append((0, 0))
                expected_ops.append((1, 1))
        require(not fault or int(defined, 16) & (1 << 10), f"Undefined source direction for {case.name}")
        rows.append({"case": case.name, "source": received, "native": manifest["native"][case.name], "trace": operations,
                     "match": received == manifest["native"][case.name] and operations == expected_ops})
    matches = all(row["match"] for row in rows)
    report = {"profile": "Debug x64", "input": manifest["input"], "map": manifest["map"], "manifest": identity(manifest_file),
              "reference": identity(executable), "cases": rows, "matches": matches}
    (output / "repeat-move-reference.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"RegionVM native REP observations {sum(row['match'] for row in rows)}/{len(rows)}")
    return int(not matches)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--build", action="store_true")
    mode.add_argument("--replay", type=Path)
    args = parser.parse_args()
    if args.build:
        observe(args.output.resolve())
        return 0
    return replay(args.output.resolve(), args.replay.resolve())


if __name__ == "__main__":
    raise SystemExit(main())
