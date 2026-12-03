"""Compare the source executor's actual private-call and loop paths with native observations."""

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path


def identity(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def line(case_id, symbol, args, mode="rw", initial="00" * 16):
    return f"{case_id} {symbol} {' '.join(f'{arg:x}' for arg in args)} {mode} {initial} 202 {'00'*24}"


def replay(exe, pe, entries, requests, output):
    completed = subprocess.run([exe, pe, *entries], input="\n".join(requests) + "\n", text=True,
                               capture_output=True, timeout=120)
    output.write_text(completed.stdout + completed.stderr, encoding="utf-8")
    if completed.returncode:
        raise RuntimeError(f"Reference replay failed with exit {completed.returncode}")
    records = {}
    for row in completed.stdout.splitlines():
        head, *effects = row.split(" | ")
        name, status, pc, rax, flags, mask, *slots, memory = head.split()
        if status != "none" or name in records:
            raise ValueError(f"Unexpected execution status or duplicate observation: {name}")
        records[name] = {"rax": int(rax, 16), "slots": [int(slot, 16) for slot in slots[::2]], "effects": effects}
    return records


def ownership(args, manifest):
    data = json.loads(manifest.read_bytes())
    pe = manifest.parent / data["input"]["file"]
    if identity(pe) != data["input"]["sha256"] or identity(manifest.parent / data["map"]["file"]) != data["map"]["sha256"]:
        raise ValueError("The ownership fixture differs from the frozen native observations")
    entries = ["M2Entry", "M2Alternate", "M2PrivateHelper"]
    native = [case for case in data["native_behavior"]["cases"] if case["symbol"] in entries[:2]]
    keys = [f"{case['symbol']}-{case['input']}" for case in native]
    requests = [line(key, case["symbol"], (case["input"], 0, 0, 0))
                for key, case in zip(keys, native, strict=True)]
    reference = replay(args.replay, pe, entries, requests, args.output / "ownership-reference-trace.log")
    rows = []
    for key, case in zip(keys, native, strict=True):
        expected = case["result"]
        observed = reference[key]["rax"] & 0xffffffff
        rows.append({"case": key, "native": expected, "source": observed, "match": expected == observed})
    return {"input_sha256": identity(pe), "map_sha256": data["map"]["sha256"], "native_manifest_sha256": identity(manifest), "cases": rows}


def business(args):
    pe = args.business_image
    native_cases = json.loads(args.business_cases.read_bytes())["cases"]
    selected = [case for case in native_cases if case["exit_code"] == 0 and
                (case["argv"][0] in ("shipping", "stock") or
                 (case["argv"][0] == "frame" and (case["argv"][1] == "0" or len(case["argv"]) == 2)))]
    requests = []
    for case in selected:
        command, *values = case["argv"]
        numbers = list(map(int, values))
        if command == "shipping":
            requests.append(line(case["id"], "shipping_charge", (*numbers, 0)))
        elif command == "stock":
            changes = b"".join(change.to_bytes(4, "little", signed=True) for change in numbers[2:]).ljust(32, b"\0")
            requests.append(line(case["id"], "stock_batch", (numbers[0], numbers[1], 0x6000, len(numbers) - 2),
                                 "stock", changes.hex()))
        else:
            payload = bytes(numbers[1:]).ljust(16, b"\0")
            requests.append(line(case["id"], "write_frame", (0x5000, 0x6000, len(numbers) - 1, 0), initial=payload.hex()))
    reference = replay(args.replay, pe, ("shipping_charge", "stock_batch", "post_stock_change", "write_frame"),
                       requests, args.output / "business-reference-trace.log")
    rows = []
    for case in selected:
        native = subprocess.run([pe, *case["argv"]], text=True, capture_output=True, check=True, timeout=30)
        state = reference[case["id"]]
        level = state["rax"] & 0xffffffff
        kind = case["argv"][0]
        if kind == "frame":
            data = b"".join(slot.to_bytes(8, "little") for slot in state["slots"])[:len(case["argv"]) - 1]
            observed = "frame " + " ".join(f"{byte:02x}" for byte in data)
        else:
            observed = f"{kind} {level}"
        if kind == "stock":
            for event in state["slots"][:len(case["argv"]) - 3]:
                observed += f" {'+' if (event >> 32) & 1 else '!'}{event & 0xffffffff}"
        observed += "\n"
        expected_guard = case.get("guard_reads")
        recorded_guard = None
        stderr_matches = not native.stderr
        if expected_guard is not None:
            guard = re.fullmatch(r"observation (\d+) [0-9a-f]+ 0 0\n", native.stderr)
            recorded_guard = int(guard[1]) if guard else None
            no_source_reads = not any(effect.split(":")[4] == "6000" for effect in state["effects"])
            stderr_matches = guard is not None and recorded_guard == expected_guard and no_source_reads
        rows.append({"case": case["id"], "native": native.stdout, "source": observed, "native_guard_events": recorded_guard,
                     "match": native.stdout == observed == case["stdout"] and stderr_matches})
    return {"input_sha256": identity(pe), "map_sha256": identity(pe.with_suffix(".map")), "cases": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ownership", type=Path, required=True)
    parser.add_argument("--replay", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--business-image", type=Path)
    parser.add_argument("--business-cases", type=Path)
    args = parser.parse_args()
    if bool(args.business_image) != bool(args.business_cases):
        parser.error("--business-image and --business-cases belong together")
    args.output.mkdir(parents=True, exist_ok=True)
    results = {"profile": "Debug x64", "reference_sha256": identity(args.replay),
               "ownership_control": ownership(args, args.ownership)}
    if args.business_image:
        results["business_control"] = business(args)
    rows = [row for suite in results.values() if isinstance(suite, dict) for row in suite["cases"]]
    results["matches"] = all(row["match"] for row in rows)
    (args.output / "control-reference.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"RegionVM native control observations {sum(row['match'] for row in rows)}/{len(rows)}")
    return int(not results["matches"])


if __name__ == "__main__":
    raise SystemExit(main())
