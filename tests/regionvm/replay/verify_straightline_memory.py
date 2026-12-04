"""Check the straight-line source verifier using a Debug archive for the eight M22 memory routines."""

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path


VERIFIER = Path(__file__).resolve().parents[3] / "tools" / "regionvm" / "verify_straightline_source.py"
WIDTHS = (8, 16, 32, 64)


def run(args, name, expected_code, faults=True, reports=None):
    output = args.output / name
    command = [sys.executable, VERIFIER, "--image", args.image, "--map", args.map,
               "--reports", reports or args.reports, "--solver", args.solver, "--output", output]
    if faults:
        command.append("--memory-faults")
    result = subprocess.run(command, text=True, capture_output=True, timeout=60)
    assert result.returncode == expected_code, (name, result.returncode, result.stdout, result.stderr)
    proof = json.loads((output / "proof.json").read_bytes())
    entries = {entry["entry_names"][0]: entry for entry in proof["entries"]}
    return output, entries


def check_query(solver, output, proof, model=False):
    key = "model_query" if model else "query"
    path = output / proof[key]
    program = path.read_bytes()
    assert hashlib.sha256(program).hexdigest() == proof[f"{key}_sha256"]
    result = subprocess.run([solver, "-smt2", path], capture_output=True, text=True, check=True, timeout=25)
    lines = result.stdout.splitlines()
    assert not result.stderr and lines[:2] == proof["solver_result"], (path, lines)
    return program.decode("ascii")


def check_with_constraints(solver, path, program, assumptions, comparisons, expected):
    definitions, _ = program.split("(check-sat)\n", 1)
    path.write_text(definitions + assumptions + "(check-sat)\n" + comparisons + "(check-sat)\n",
                    encoding="ascii", newline="\n")
    result = subprocess.run([solver, "-smt2", path], capture_output=True, text=True, check=True, timeout=25)
    assert not result.stderr and result.stdout.splitlines() == expected, (path, result.stdout)


def alias_graph(args, proof):
    lift = json.loads((args.reports / "source-lift.json").read_bytes())
    region, = (region for region in lift["regions"] if region["id"] == proof["region"])
    by_rva = {block["rva"]: block for block in region["blocks"]}
    blocks = [by_rva[rva] for rva in proof["instruction_rvas"]]
    assert all(len(block["effects"]) == 1 for block in blocks)
    effects = [region["effects"][block["effects"][0]] for block in blocks]
    assert [effect["kind"] for effect in effects] == ["load", "store", "load", "store", "store", "load"]
    return lift, region, blocks, effects


def save_archive(args, name, lift):
    reports = args.output / "archives" / name
    reports.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(args.reports / "source-analysis.json", reports / "source-analysis.json")
    (reports / "source-lift.json").write_text(json.dumps(lift), encoding="utf-8")
    return reports


def failed_exit(region, effect):
    outcome, = (outcome for outcome in effect["outcomes"] if outcome["kind"] == 1)
    return region["exits"][region["edges"][outcome["edge"]]["to_exit"]]


def check_positive(args):
    output, entries = run(args, "positive", 0)
    assert set(entries) == {f"M22{form}{width}" for form in ("Alias", "Store") for width in WIDTHS}
    for width in WIDTHS:
        for form, widths, directions in (
            ("Alias", [width, width, width, 64, 64, 64], ["read", "write", "read", "write", "write", "read"]),
            ("Store", [width, 64], ["write", "read"]),
        ):
            entry = entries[f"M22{form}{width}"]
            assert entry["normal_status"] == entry["memory_faults"]["status"] == "proved"
            check_query(args.solver, output, entry)
            outcomes = entry["memory_faults"]["outcomes"]
            for ordinal, (outcome, rva, bits, direction) in enumerate(
                zip(outcomes, entry["instruction_rvas"], widths, directions, strict=True), 1
            ):
                assert outcome["status"] == "proved"
                assert outcome["first_failed_access"] == ordinal
                expected_fault = {"rva": rva, "request_rva": rva, "width": bits, "access": direction}
                assert outcome["original_fault"] == outcome["lifted_fault"] == expected_fault
                check_query(args.solver, output, outcome)
    return entries["M22Alias64"]


def check_stale_read(args, positive):
    lift, region, blocks, effects = alias_graph(args, positive)
    read_again, successor = blocks[2:4]
    stale, replaced = read_again["input"]["registers"][0], read_again["output"]["registers"][10]
    assert effects[2]["outcomes"][0]["results"] == [replaced]
    read_again["output"]["registers"][10] = stale
    edge, = (region["edges"][eid] for eid in read_again["outgoing"] if region["edges"][eid]["role"] == 1)
    port = successor["input"]["registers"][10]
    phi, = (phi for phi in successor["phis"] if phi["id"] == port)
    incoming, = (row for row in phi["incoming"] if row["edge"] == edge["id"])
    assert incoming["value"] == replaced
    incoming["value"] = stale

    reports = save_archive(args, "stale-read", lift)
    output, entries = run(args, "stale-read", 1, reports=reports)
    altered = entries["M22Alias64"]
    assert altered["normal_status"] == "counterexample" and altered["first_difference"] == "write_2_value"
    assert "native_initial_load_2_byte_7" in altered["model_values"]
    assert "ssa_initial_load_2_byte_7" in altered["model_values"]
    program = check_query(args.solver, output, altered, model=True)
    for case, write_address, expected in (("partial-overlap", 4097, "sat"), ("disjoint", 4112, "unsat")):
        base = {"rcx": 4096, "rdx": write_address, "r9": 8192, "rsp": 12288}
        constraints = "".join(f"(assert (= {register} (_ bv{address} 64)))\n" for register, address in base.items())
        check_with_constraints(args.solver, output / f"{case}.smt2", program, constraints,
                               "(assert different_write_2_value)\n", ["sat", expected])
    outcomes = altered["memory_faults"]["outcomes"]
    assert [outcome["status"] for outcome in outcomes[:4]] == ["proved"] * 4
    assert outcomes[4]["first_difference"] == "failed_request_value"
    assert outcomes[5]["first_difference"] == "committed_write_2_value"


def check_fault_origin(args, positive):
    lift, region, _, effects = alias_graph(args, positive)
    exit_record = failed_exit(region, effects[1])
    assert exit_record["rva"] == effects[1]["rva"]
    exit_record["rva"] = effects[2]["rva"]
    reports = save_archive(args, "fault-rva", lift)
    _, legacy = run(args, "fault-rva-normal", 0, faults=False, reports=reports)
    assert legacy["M22Alias64"]["status"] == "proved" and "memory_faults" not in legacy["M22Alias64"]
    output, entries = run(args, "fault-rva", 1, reports=reports)
    altered = entries["M22Alias64"]
    assert altered["normal_status"] == "proved"
    outcomes = altered["memory_faults"]["outcomes"]
    assert [outcome["status"] for outcome in outcomes] == [
        "proved", "counterexample", "proved", "proved", "proved", "proved"
    ]
    assert outcomes[1]["first_difference"] == "fault_rva"
    assert int(outcomes[1]["original"].removeprefix("#x"), 16) == effects[1]["rva"]
    assert int(outcomes[1]["lifted"].removeprefix("#x"), 16) == effects[2]["rva"]
    check_query(args.solver, output, outcomes[1], model=True)

    exit_record["rva"] = effects[1]["rva"]
    exit_record["state"]["token"] = effects[1]["outcomes"][0]["token"]
    reports = save_archive(args, "fault-token", lift)
    _, entries = run(args, "fault-token", 2, reports=reports)
    altered = entries["M22Alias64"]
    assert altered["normal_status"] == "proved" and altered["status"] == "unproved"
    assert altered["memory_faults"]["status"] == "unproved" and not altered["memory_faults"]["outcomes"]


def check_swapped_stores(args, positive):
    lift, region, blocks, effects = alias_graph(args, positive)
    # The consecutive output stores cover two disjoint eight-byte ranges at R9 and R9+8.
    for index, displacement, old_register, new_register in ((3, 8, 0, 10), (4, 0, 10, 0)):
        block, effect = blocks[index], effects[index]
        address = region["values"][effect["address"]]
        constant, base = (region["values"][operand] for operand in address["operands"])
        registers = block["input"]["registers"]
        assert address["operation"] == 11 and base is region["values"][registers[9]]
        assert constant["operation"] == 4 and int(constant["immediate"]) == 8 - displacement
        assert effect["arguments"] == [registers[old_register]]
        constant["immediate"] = str(displacement)
        effect["arguments"] = [registers[new_register]]

    reports = save_archive(args, "swapped-stores", lift)
    output, entries = run(args, "swapped-stores", 1, reports=reports)
    altered = entries["M22Alias64"]
    assert altered["normal_status"] == "counterexample" and altered["first_difference"] == "write_1_address"
    program = check_query(args.solver, output, altered, model=True)
    check_with_constraints(
        args.solver, output / "return-and-final-memory.smt2", program, "",
        "(assert (or different_public_return_taken different_public_return_rax different_public_return_destination\n"
        "            different_ret_read_address different_ret_read_value (distinct native_memory_2 ssa_memory_2)))\n",
        ["sat", "unsat"],
    )
    outcomes = altered["memory_faults"]["outcomes"]
    assert [outcome["status"] for outcome in outcomes[:3]] == ["proved"] * 3
    assert outcomes[3]["first_difference"] == "failed_request_address"
    assert outcomes[5]["first_difference"] == "committed_write_1_address"
    check_query(args.solver, output, outcomes[3], model=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("image", "map", "reports", "solver", "output"):
        parser.add_argument(f"--{flag}", type=Path, required=True)
    args = parser.parse_args()
    positive = check_positive(args)
    check_stale_read(args, positive)
    check_fault_origin(args, positive)
    check_swapped_stores(args, positive)
    print(f"Verified eight normal paths, 32 first failures and the archive mutations in {args.output}")


if __name__ == "__main__":
    main()
