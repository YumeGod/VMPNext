"""Compare CPU and source private-call slots, continuations and frame values."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
sys.path.insert(0, str(FIXTURES / "source-ownership"))
from call_frames_model import (CALL_NAMES, FRAME_BYTES, RET_NAMES, ROOT_OBSERVATION, SLOT_BYTES, SOURCE_STACK,
                               expected, observed, samples)


MASK64 = (1 << 64) - 1
MEMBERS = ("FixtureCallFrames", "FixtureCallFramesWorker")


def model_cases(native):
    source = FIXTURES / "business" / "cases.json"
    helper = FIXTURES / "source-ownership" / "call_frames_model.py"
    identities = {row["file"]: row["sha256"] for row in native["frozen_source_inputs"]}
    for path in (source, helper):
        if hashlib.sha256(path.read_bytes()).hexdigest() != identities.get(path.name):
            raise ValueError(f"Private call frame contract differs from the native fixture: {path.name}")
    contract = json.loads(source.read_bytes())["call_frames"]
    recorded = native["call_frames"]
    canary = [(row["id"], row["seed"], row["depth"], row["selector"]) for row in recorded["cases"]]
    if not canary or contract != recorded["contract"] or canary != list(samples(contract)):
        raise ValueError("Private call frame cases or their coverage differ from the frozen contract")
    return recorded["cases"]


def input_for(case):
    return (f"{case['id']} FixtureCallFrames {case['seed']:x} {case['depth']:x} 5000 {case['selector']:x}"
            f" rw {'00' * 16} 202 {'00' * 24}\n")


def trace_for(case, effects, symbols):
    sites = {symbols[name] for name in CALL_NAMES}
    returns = {symbols[name] for name in RET_NAMES}
    dynamic = [(effect[0], effect[2], effect[3], effect[4], effect[5]) for effect in effects
               if (effect[0] in sites and effect[2] == 1) or (effect[0] in returns and effect[2] == 0)]
    depth, selector = case["depth"], case["selector"]
    remaining = selector & 0xff
    inspected = 0 if remaining == ROOT_OBSERVATION else depth - remaining + 1
    slots = [SOURCE_STACK - level * (FRAME_BYTES + SLOT_BYTES) for level in range(depth + 2)]
    calls = [CALL_NAMES[selector >> 8], *([CALL_NAMES[2]] * depth)]
    expected_calls = [(symbols[name], 1, 64, slot, 0) for name, slot in zip(calls, slots[1:], strict=True)]
    return_names = [RET_NAMES[0 if level == inspected else 1] if level == 0 else RET_NAMES[2 if level == inspected else 3]
                    for level in reversed(range(len(slots)))]
    expected_returns = [(symbols[name], 0, 64, slot, 0) for name, slot in zip(return_names, reversed(slots), strict=True)]
    return {"observed": dynamic, "expected": expected_calls + expected_returns,
            "matches": dynamic == expected_calls + expected_returns}


def compare(replay, output, native, build, fixture_directory):
    cases = model_cases(native)
    results = {}
    for kind in ("exe", "dll"):
        folder = output / kind / "call-frames"
        folder.mkdir()
        artifact = build["call_frames"][kind]
        image = folder / artifact["input"]["file"]
        for name, target in (("input", image), ("map", image.with_suffix(".map"))):
            identity = artifact[name]
            data = (fixture_directory / identity["file"]).read_bytes()
            if len(data) != identity["bytes"] or hashlib.sha256(data).hexdigest() != identity["sha256"]:
                raise ValueError(f"The private call frame probe differs from its native {kind} {name} identity")
            target.write_bytes(data)
        command = [str(replay.resolve()), str(image), *MEMBERS]
        inputs = "".join(map(input_for, cases)).encode("ascii")
        (folder / "replay.stdin").write_bytes(inputs)
        run = subprocess.run(command, input=inputs, capture_output=True, timeout=120)
        (folder / "replay.stdout").write_bytes(run.stdout)
        (folder / "replay.stderr").write_bytes(run.stderr)
        if run.returncode or run.stderr:
            raise ValueError(f"The {kind} private call replay failed: {run.stderr.decode(errors='replace').strip()}")
        lines = run.stdout.decode("ascii").splitlines()
        if len(lines) != len(cases):
            raise ValueError(f"The {kind} private call replay omitted or repeated a case")
        rows = []
        oracle = native["call_frames"]["oracles"][kind]
        symbols, image_base = oracle["symbols"], oracle["preferred_image_base"]
        for case, line in zip(cases, lines, strict=True):
            head, *trail = line.split(" | ")
            case_id, status, _, value, _, _, *remaining = head.split()
            if case_id != case["id"] or status != "none":
                raise ValueError(f"Unexpected {kind} private call result: {head}")
            slots = [int(word, 16) for word in remaining[:16:2]]
            masks = [int(word, 16) for word in remaining[1:16:2]]
            seed, depth, selector = (case[name] for name in ("seed", "depth", "selector"))
            model = expected(seed, depth, selector, symbols)
            cpu = observed(case["native"][kind], selector, symbols, native=True)
            source = observed({"returned": int(value, 16), "image_base": image_base, "slots": slots}, selector, symbols, native=False)
            trace = trace_for(case, [tuple(int(part, 16) for part in effect.split(":")) for effect in trail], symbols)
            matched = cpu == model == source == case["expected"][kind] and masks == [MASK64] * 8 and trace["matches"]
            rows.append({"case": case_id, "expected": model, "native": cpu, "source": source,
                         "slot_defined_masks": masks, "stack_effects": trace, "match": matched})
        results[kind] = {"argv": command, "exit_code": run.returncode, "cases": rows}
    return results
