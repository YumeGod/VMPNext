"""Compare real checked Win64 pure-window executions with the fixed native Diamond cases."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import shutil
import subprocess

from verify_business import digest, frozen_file, number


MODE_ORDINALS = {"disabled": 0, "enabled": 4}
FORMATS = ("exe", "dll")
NO_SOURCE_ARM = 2**32 - 1
REQUIRED_CASES = ("pure-window-even", "pure-window-odd", "pure-window-feeds-loop")
FIXTURE_CASES = Path(__file__).resolve().parents[1] / "fixtures" / "business" / "cases.json"


def enrolled_cases(native):
    declared = native.get("required_product_mechanisms", {}).get("pure-window-two-arms", {}).get("native_cases")
    if not isinstance(declared, list) or len(declared) != len(REQUIRED_CASES) or any(declared.count(case) != 1 for case in REQUIRED_CASES):
        raise ValueError("The manifest must enroll each registered pure-window case exactly once")
    registered = json.loads(FIXTURE_CASES.read_text(encoding="utf-8"))
    original_args = {case["id"]: tuple(map(number, case["args"])) for case in registered["diamond"]}
    selected = {}
    for case in native["cases"]:
        case_id = case["id"]
        if case_id in REQUIRED_CASES:
            if case_id in selected:
                raise ValueError(f"The native manifest repeats pure-window case {case_id}")
            selected[case_id] = case
    for case_id in REQUIRED_CASES:
        if case_id not in selected:
            raise ValueError(f"The native manifest omits the original pure-window case {case_id}")
        if tuple(map(number, selected[case_id]["args"])) != original_args[case_id]:
            raise ValueError(f"The native manifest changes the registered pure-window inputs for {case_id}")
    return [selected[case] for case in REQUIRED_CASES]


def parse_trace(path):
    data = {"arms": {}, "computations": {}, "executions": []}
    for line in path.read_text(encoding="utf-8").splitlines():
        name, *fields = line.split()
        if name == "code":
            size, state, base, sha = fields
            data["code"] = {"bytes": int(size), "state_bytes": int(state), "mapping_base": int(base), "sha256": sha}
            continue
        values = list(map(int, fields))
        if name == "plan":
            ordinal, decision, join, phis = values
            data.update(candidate=ordinal, source_decision=decision, source_join=join, source_phis=phis)
        elif name == "arm":
            index, *blocks = values
            data["arms"][index] = blocks
        elif name == "computations":
            layout, first, second = values
            data["computations"][layout] = [first, second]
        elif name == "result":
            result, iterations = values
            data["executions"].append({"returned": result, "iterations": iterations, "cpu": [], "phi_values": []})
        elif name == "cpu":
            layout, source, pc, stage, *selection = values
            item = {"layout": layout, "source_rva": source, "pc": pc, "stage": stage}
            if selection:
                item["source_edge"], item["logical_arm"] = selection
            data["executions"][-1]["cpu"].append(item)
        elif name == "join":
            rva, a, b = values
            data["executions"][-1]["phi_values"].append({"source_rva": rva, "ecx": a, "edx": b})
        else:
            raise ValueError(f"Unrecognized trace record {name}")
    return data


def independent_execution(args, join):
    a, b, iterations = map(number, args)
    mask = 2**32 - 1
    paths, joins = [], []
    for remaining in range(iterations, 0, -1):
        arm = a & 1
        paths.append(arm)
        if arm == 0:
            a = ((a + 3) ^ ((b * 4) & mask)) & mask
        else:
            b = ((b + 7) ^ ((a * 2) & mask)) & mask
        joins.append({"source_rva": join, "ecx": a, "edx": b})
        a = (a + 3 * remaining) & mask
        b ^= a
    return paths, joins, (a << 32) | b


def transitions(execution, code):
    steps = []
    for event in execution["cpu"]:
        if not code["mapping_base"] <= event["pc"] < code["mapping_base"] + code["bytes"]:
            raise ValueError("A traced machine PC lies outside the actual executable mapping")
        if event["stage"] == 0:
            steps.append([event])
        elif not steps or event["layout"] != steps[-1][0]["layout"]:
            raise ValueError("A machine arm or publication is not attached to its entered layout")
        else:
            steps[-1].append(event)
    if not steps or any(group[-1]["stage"] != 4 or "logical_arm" not in group[-1] or
                        len({event["pc"] for event in group}) != len(group)
                        for group in steps):
        raise ValueError("A traced transition did not finish exactly once")
    return steps


def check_case(case, kind, mode, data, actual):
    join = data["source_join"]
    paths, expected_joins, expected_return = independent_execution(case["args"], join)
    if case["expected_details"] != [("even", "odd")[arm] for arm in paths]:
        raise ValueError(f"{case['id']} disagrees with the registered source decision")
    if (actual["returned"] != expected_return or expected_return != number(case["actual"][kind]["returned"]) or
            actual["iterations"] != len(paths) or actual["phi_values"] != expected_joins):
        raise ValueError(f"{kind} {mode} {case['id']} differs from the original or its per-iteration phi values")
    steps = transitions(actual, data["code"])
    choices = [index for index, step in enumerate(steps) if step[-1]["logical_arm"] != NO_SOURCE_ARM]
    observed_arms = [steps[index][-1]["logical_arm"] for index in choices]
    if observed_arms != paths:
        raise ValueError(f"{kind} {mode} {case['id']} published the wrong original choice")
    for index, arm in zip(choices, paths, strict=True):
        group = steps[index]
        layout = group[0]["layout"]
        stages = [event["stage"] for event in group]
        if mode == "enabled":
            if (stages[0] != 0 or sorted(stages[1:3]) != [1, 2] or stages[3:] != [3, 4] or
                    min(data["computations"][layout]) <= 0 or index + 1 == len(steps) or steps[index + 1][0]["source_rva"] != join):
                raise ValueError("Both proved physical arm computations must precede the only state publication and join")
        else:
            later = [step[0]["source_rva"] for step in steps[index + 1:]]
            if join not in later:
                raise ValueError("The disabled candidate omitted the original merge")
            path = later[:later.index(join)]
            if stages != [0, 4] or not path or path[0] != data["arms"][arm][0] or set(path).intersection(data["arms"][1 - arm]):
                raise ValueError("The disabled candidate must enter the only original selected arm before the same join")
    return observed_arms


def check_coverage(executions, kind, mode):
    by_case = {row["case"]: row["selected_arms"] for row in executions}
    if (set(by_case) != set(REQUIRED_CASES) or len(executions) != len(REQUIRED_CASES) or
            by_case["pure-window-even"] != [0] or by_case["pure-window-odd"] != [1] or
            len(by_case["pure-window-feeds-loop"]) < 2):
        raise ValueError(f"{kind} {mode} lacks an actual even, odd or multi-iteration pure-window witness")
    return {case: {"iterations": len(arms), "selected_arms": arms} for case, arms in by_case.items()}


def replay_mode(args, image, kind, mode, cases, symbols, output):
    trace = output / f"{mode}.log"
    errors = output / f"{mode}.stderr.log"
    started = [str(args.replay), f"--predication-{mode}", str(image), "FixtureDiamond"]
    values = "".join(" ".join(str(number(value)) for value in case["args"]) + "\n" for case in cases)
    with trace.open("w", encoding="utf-8") as log, errors.open("w", encoding="utf-8") as stderr:
        completed = subprocess.run(started, input=values, stdout=log, stderr=stderr, text=True, check=False)
    if completed.returncode:
        raise ValueError(f"{kind} {mode} machine replay exited {completed.returncode}: {errors}")
    data = parse_trace(trace)
    if (data.get("candidate") != MODE_ORDINALS[mode] or not data.get("code") or data["source_join"] != symbols["FixtureDiamondMerge"] or
            set(data["arms"]) != {0, 1} or data["source_phis"] == 0 or len(data["executions"]) != len(cases) or
            bool(data["computations"]) != (mode == "enabled")):
        raise ValueError(f"{kind} {mode} does not cover the enrolled original pure diamond")
    for arm, label in enumerate(("Even", "Odd")):
        if len(data["arms"][arm]) < 2 or data["arms"][arm][0] != symbols[f"FixtureDiamond{label}"]:
            raise ValueError(f"{kind} {mode} omitted original multi-instruction arm {label}")
    for case, actual in zip(cases, data["executions"], strict=True):
        actual["selected_arms"] = check_case(case, kind, mode, data, actual)
        actual["case"] = case["id"]
    data["coverage"] = check_coverage(data["executions"], kind, mode)
    data["log_sha256"] = digest(trace)
    data["trace_file"] = str(trace.relative_to(args.output)).replace("\\", "/")
    return data


def replay_format(args, native, build, cases, kind):
    artifacts = build["artifacts"][kind]
    output = args.output / kind
    output.mkdir()
    image = output / artifacts["input"]["file"]
    shutil.copyfile(frozen_file(args.manifest.parent, artifacts["input"]), image)
    shutil.copyfile(frozen_file(args.manifest.parent, artifacts["map"]), image.with_suffix(".map"))
    modes = {mode: replay_mode(args, image, kind, mode, cases, native["oracles"][kind]["symbols"], output)
             for mode in MODE_ORDINALS}
    if any(modes["enabled"][field] != modes["disabled"][field] for field in ("source_decision", "source_join", "source_phis", "arms")):
        raise ValueError(f"{kind} opening and disabling predication did not use the same original graph")
    return {"input_sha256": digest(image), "map_sha256": digest(image.with_suffix(".map")), "modes": modes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--replay", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    args.output = args.output.resolve()
    args.replay = args.replay.resolve()
    args.manifest = args.manifest.resolve()
    native = json.loads(args.manifest.read_text(encoding="utf-8"))
    cases = enrolled_cases(native)
    build_path = frozen_file(args.manifest.parent, native["build"])
    build = json.loads(build_path.read_text(encoding="utf-8"))
    args.output.mkdir(parents=True)
    report = {"profile": "Debug x64", "scope": "mapped-win64-development-replay", "ordinary_pe_gate": "not_run",
              "native_manifest_sha256": digest(args.manifest), "replay_sha256": digest(args.replay), "formats": {}}
    with ThreadPoolExecutor(max_workers=2) as pool:
        runs = {kind: pool.submit(replay_format, args, native, build, cases, kind) for kind in FORMATS}
        report["formats"] = {kind: run.result() for kind, run in runs.items()}
    report["expected"] = len(REQUIRED_CASES) * len(MODE_ORDINALS) * len(FORMATS)
    report["passed"] = sum(len(mode["coverage"]) for binary in report["formats"].values() for mode in binary["modes"].values())
    if report["passed"] != report["expected"]:
        raise ValueError("The checked machine witnesses do not cover the enrolled matrix")
    (args.output / "native-predication-replay.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Native predication executions passed {report['passed']}/{report['expected']}")


if __name__ == "__main__":
    main()
