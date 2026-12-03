"""Run one business PE in a fresh process and compare the frozen native samples."""

import argparse
import ctypes as ct
import json
from pathlib import Path
import shutil
import subprocess
import sys
from time import perf_counter_ns

from replay_product import identity
from verify_business import NativeDll, PeBytes, formats, measure_concurrency


def call_dll(dll, mode, sample):
    if mode == "mini":
        return dll.mini_case(sample["args"])
    if mode == "batch":
        return dll.batch_case(sample["records"], sample["alias"])
    args = [int(value, 0) if isinstance(value, str) else value for value in sample["args"]]
    if mode == "control":
        alternate = args.pop(0)
        call = dll.alternate if alternate else dll.control
    else:
        call = {"circuit": dll.circuit, "diamond": dll.diamond, "private": dll.private}[mode]
    return {"returned": hex(call(*args))}


def compare_sample(image, kind, mode, sample, actual):
    expected = sample["expected"]
    baseline = sample["actual"][kind]
    observed = {key: actual.get(key) for key in expected}
    row = {"case": sample["id"], "expected": expected, "actual": observed,
           "behavior_matches": observed == expected == {key: baseline[key] for key in expected}}
    if mode == "batch" and observed["input"] is not None and observed["output"] is not None:
        observed_bytes = {"input_after": formats(observed["input"]), "output_after": formats(observed["output"])}
        row["observed_bytes"] = observed_bytes
        row["behavior_matches"] &= observed_bytes == sample["byte_observation"]
    if mode == "mini":
        fault_rva = actual.get("fault_rva")
        wanted_fault = bool(baseline["fault_rva"])
        fault = None
        if type(fault_rva) is int and fault_rva > 0:
            try:
                if image.section(fault_rva)["flags"] & 0x20000000:
                    fault = image.witness(fault_rva, 1)
            except ValueError:
                pass
        row["fault_rva"] = fault_rva
        row["fault_pe_witness"] = fault
        row["fault_source_mapping"] = "unverified" if wanted_fault else None
        row["behavior_matches"] &= fault is not None if wanted_fault else fault_rva == 0
    return row


def run_samples(artifact, kind, mode, native):
    # Inherit this setting for the public executable, including its deliberate SEH sample.
    ct.windll.kernel32.SetErrorMode(0x8003)
    dll = NativeDll(artifact) if kind == "dll" else None
    selected = [sample for sample in native["cases"] if sample["command"]["argv"][1] == mode]
    if not selected or len({sample["id"] for sample in selected}) != len(selected):
        raise ValueError("The frozen business mode must have distinct samples")
    image = PeBytes(artifact)
    rows = []
    for sample in selected:
        start = perf_counter_ns()
        try:
            if dll is None:
                argv = [str(artifact), *sample["command"]["argv"][1:]]
                child = subprocess.run(argv, cwd=artifact.parent, capture_output=True, timeout=30,
                                       creationflags=subprocess.CREATE_NO_WINDOW)
                row = {"case": sample["id"], "behavior_matches": False}
                if child.returncode == 0:
                    row = compare_sample(image, kind, mode, sample, json.loads(child.stdout))
                row.update(argv=argv, exit_code=child.returncode)
            else:
                row = compare_sample(image, kind, mode, sample, call_dll(dll, mode, sample))
        except (OSError, TypeError, ValueError, OverflowError, subprocess.TimeoutExpired) as exc:
            row = {"case": sample["id"], "error": type(exc).__name__, "behavior_matches": False}
        row["wall_ms"] = (perf_counter_ns() - start) / 1e6
        rows.append(row)
    concurrency = None
    if dll is not None and mode == "mini":
        wanted = {row["case"] for row in native["concurrency"]["workers"]}
        chosen = [row for row in selected if row["id"] in wanted]
        if len(chosen) < 2 or len(chosen) != len(wanted):
            raise ValueError("The frozen concurrency suite must name distinct Mini workers")
        concurrency = measure_concurrency(dll, chosen)
    return {"artifact": identity(artifact), "format": kind, "mode": mode, "samples": rows, "concurrency": concurrency,
            "behavior_matches": len(rows) == len(selected) and all(row["behavior_matches"] for row in rows)}


def replay_published(artifact, kind, mode, manifest, published_identity):
    native = json.loads(manifest.read_text(encoding="utf-8"))
    ledger = native["inputs"]["ledger"]
    original_ledger = manifest.parent / ledger["file"]
    dependency = artifact.parent / ledger["file"]
    argv = [sys.executable, str(Path(__file__).resolve()), str(artifact), kind, mode, str(manifest)]
    result = {"worker_argv": argv, "worker_exit_code": None, "behavior_matches": False, "artifact": published_identity}
    try:
        if identity(artifact) != published_identity or identity(original_ledger) != ledger:
            raise ValueError("The publication or its dependency differs from the frozen identity")
        shutil.copyfile(original_ledger, dependency)
        if identity(dependency) != ledger:
            raise ValueError("The original ledger could not be reproduced beside the published PE")
        child = subprocess.run(argv, cwd=artifact.parent, capture_output=True, timeout=240,
                               creationflags=subprocess.CREATE_NO_WINDOW)
        result["worker_exit_code"] = child.returncode
        if child.returncode == 0:
            report = json.loads(child.stdout)
            result["run"] = report
            result["behavior_matches"] = (report["behavior_matches"] and report["artifact"] == published_identity == identity(artifact)
                                          and identity(dependency) == identity(original_ledger) == ledger)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        result["error"] = type(exc).__name__
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("artifact", type=Path)
    parser.add_argument("format", choices=("exe", "dll"))
    parser.add_argument("mode", choices=("mini", "batch", "control", "circuit", "diamond", "private"))
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    native = json.loads(args.manifest.read_text(encoding="utf-8"))
    print(json.dumps(run_samples(args.artifact.resolve(), args.format, args.mode, native)))


if __name__ == "__main__":
    main()
