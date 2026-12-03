"""Run SMT checks for source templates and fixture-bound control edges."""

import argparse
import dataclasses
import hashlib
import json
import re
import subprocess
from functools import reduce
from pathlib import Path

import control_loop_obligations
import recursion_obligations


HERE = Path(__file__).resolve().parent
SOLVER_OPTIONS = {"smt_random_seed": 0, "sat_random_seed": 0, "timeout_ms": 10000}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify_solver(executable, lock):
    if executable.name.lower() != "z3.exe":
        raise ValueError("The solver entry must be the pinned z3.exe")
    for identity in lock["files"]:
        artifact = executable.parent / Path(identity["member"]).name
        if artifact.stat().st_size != identity["bytes"] or digest(artifact) != identity["sha256"]:
            raise ValueError(f"{artifact.name} differs from the pinned solver package")
    version = subprocess.run([executable, "-version"], capture_output=True, text=True, check=True, timeout=15).stdout.strip()
    if not version.startswith(f"Z3 version {lock['version']} "):
        raise ValueError(f"Unexpected solver identity {version}")
    return executable, version


@dataclasses.dataclass
class Obligation:
    id: str
    scope: str
    logic: str
    declarations: tuple
    assumptions: str
    difference: str
    expected: str = "unsat"
    inputs: tuple = ()


def vectors(width, *names):
    return tuple(f"(declare-const {name} (_ BitVec {width}))" for name in names)


def templates():
    for width in (8, 16, 32, 64):
        declarations = vectors(width, "a", "b")
        prefix = f"(bvadd ((_ zero_extend 1) a) ((_ zero_extend 1) b))"
        carry = f"(= ((_ extract {width} {width}) {prefix}) #b1)"
        yield Obligation(f"add-{width}-carry", "scalar-template", "QF_BV", declarations, "true",
                         f"(distinct {carry} (bvult (bvadd a b) a))")
        signed_prefix = f"(bvadd ((_ sign_extend 1) a) ((_ sign_extend 1) b))"
        overflow = f"(distinct {signed_prefix} ((_ sign_extend 1) (bvadd a b)))"
        sign_change = f"(= ((_ extract {width - 1} {width - 1}) (bvand (bvnot (bvxor a b)) (bvxor a (bvadd a b)))) #b1)"
        yield Obligation(f"add-{width}-overflow", "flag-template", "QF_BV", declarations, "true",
                         f"(distinct {overflow} {sign_change})")
        count_width = 6 if width == 64 else 5
        decl = vectors(width, "value") + vectors(8, "raw_count") + vectors(1, "old_cf")
        count = f"((_ extract {count_width - 1} 0) raw_count)"
        extended_count = f"((_ zero_extend {width - count_width}) {count})"
        left = f"(bvshl value {extended_count})"
        yield Obligation(f"shift-{width}-zero-count", "flag-template", "QF_BV", decl, f"(= {count} (_ bv0 {count_width}))",
                         f"(or (distinct {left} value) (distinct (ite (= {count} (_ bv0 {count_width})) old_cf #b0) old_cf))")

    register = vectors(64, "old") + vectors(32, "written")
    yield Obligation("eax-clears-high", "register-template", "QF_BV", register, "true",
                     "(distinct ((_ zero_extend 32) written) (concat #x00000000 written))")
    yield Obligation("eax-preserves-high-mutation", "register-negative", "QF_BV", register, "true",
                     "(distinct ((_ zero_extend 32) written) (concat ((_ extract 63 32) old) written))",
                     "sat", ("old", "written"))
    yield Obligation("partition-with-complement", "control-template", "QF_BV", ("(declare-const taken Bool)",), "true",
                     "(or (and taken (not taken)) (not (or taken (not taken))))")
    yield Obligation("duplicate-branch-mutation", "control-negative", "QF_BV", ("(declare-const taken Bool)",), "true",
                     "(or (and taken taken) (not (or taken taken)))", "sat", ("taken",))

    memory = ("(declare-const memory (Array (_ BitVec 64) (_ BitVec 8)))",) + vectors(64, "address") + vectors(8, "a", "b")
    yield Obligation("ordered-stores-at-alias", "memory-template", "QF_ABV", memory, "true",
                     "(distinct (select (store (store memory address a) address b) address) b)")
    yield Obligation("reordered-stores-mutation", "memory-negative", "QF_ABV", memory, "true",
                     "(distinct (select (store (store memory address a) address b) address)"
                     " (select (store (store memory address b) address a) address))", "sat", ("address", "a", "b"))

    loop = vectors(32, "index", "count")
    index_next = "(bvadd index #x00000001)"
    yield Obligation("counted-loop-one-step", "loop-induction-step", "QF_BV", loop, "(bvult index count)",
                     f"(not (bvule {index_next} count))")
    yield Obligation("skip-loop-step-mutation", "loop-negative", "QF_BV", loop, "(bvult index count)",
                     "(not (bvule (bvadd index #x00000002) count))", "sat", ("index", "count"))
    yield Obligation("empty-domain-negative", "domain-negative", "QF_BV", loop, "(bvult index index)", "false", "empty")


def fixture_bound(ownership, effects, control, trace):
    native_edges = ownership["oracle"]["direct_edges"]
    by_target = {}
    for edge in native_edges:
        if edge["operation"] == "call":
            by_target.setdefault(edge["target_rva"], set()).add(edge["continuation_rva"])
    callers = sorted(next(group for group in by_target.values() if len(group) >= 2))
    locations = {}
    leaf_frames = []
    for raw in control.read_text(encoding="utf-8").splitlines():
        if raw.startswith("leaf "):
            leaf_frames.append(tuple(map(int, raw.split()[1:])))
            continue
        source_rva, guard_rva, continuation_rva = map(int, raw.split())
        locations.setdefault(source_rva, []).append((guard_rva, continuation_rva))
    routes = next(route for route in locations.values() if {rva for _, rva in route} == set(callers))
    decl = vectors(32, "saved_return")
    known_returns = [f"(= saved_return (_ bv{return_rva} 32))" for return_rva in callers]
    guards = [f"(= saved_return (_ bv{guard_rva} 32))" for guard_rva, _ in routes]
    domain = f"(or {' '.join(known_returns)})"
    overlap = [f"(and {a} {b})" for i, a in enumerate(guards) for b in guards[i + 1:]]
    wrong = [f"(and {guard} (distinct saved_return (_ bv{continuation} 32)))"
             for guard, (_, continuation) in zip(guards, routes, strict=True)]
    yield Obligation("actual-private-return-set", "fixture-control", "QF_BV", decl, domain,
                     f"(or (not (or {' '.join(guards)})) {' '.join(overlap)} {' '.join(wrong)})")
    yield Obligation("miswired-private-return-mutation", "fixture-control-negative", "QF_BV", decl, known_returns[0],
                     f"(distinct saved_return (_ bv{callers[1]} 32))", "sat", ("saved_return",))
    if not leaf_frames:
        raise ValueError("The source graph does not witness a stack-preserving private leaf")
    yield from leaf_call_obligations(native_edges, locations, leaf_frames)

    observed_trace = {}
    for raw in trace.read_text(encoding="utf-8").splitlines():
        case, access, pc, *_ = raw.split()
        if access != "none":
            observed_trace[case] = int(pc, 16)
    for case in effects["native_effects"]["records"]:
        rva = case["observed"].get("fault_rva")
        if rva is None:
            continue
        case_id = case["id"]
        source_rva = observed_trace[case_id]
        declaration = vectors(32, "instruction")
        domain = f"(= instruction (_ bv{rva} 32))"
        yield Obligation(f"fault-site-{case_id}", "fixture-effect", "QF_BV", declaration, domain,
                         f"(distinct instruction (_ bv{source_rva} 32))")
        yield Obligation(f"fault-site-{case_id}-mutation", "fixture-effect-negative", "QF_BV", declaration, domain,
                         f"(distinct instruction (_ bv{source_rva + 1} 32))", "sat", ("instruction",))


def leaf_call_obligations(native_edges, locations, frames):
    calls = {edge["source"]["rva"]: edge for edge in native_edges if edge["operation"] == "call"}
    for call, entry, ret, saved_rva, push_size, pop_size in frames:
        original = calls[call]
        if (entry != original["target_rva"] or (saved_rva, original["continuation_rva"]) not in locations[ret]
                or push_size != 8 or pop_size != 8):
            raise ValueError(f"The source leaf witness disagrees with the original caller at {call:#x}")
        prefix = f"leaf-{call:x}"
        declarations = vectors(64, "load_base", "stack") + ("(declare-const incoming (Array (_ BitVec 64) (_ BitVec 8)))",)
        old_address = "stack"
        pushed = f"(bvsub stack (_ bv{push_size} 64))"
        return_address = f"(bvadd load_base (_ bv{saved_rva} 64))"
        native_address = f"(bvadd load_base (_ bv{original['continuation_rva']} 64))"
        memory = "incoming"
        for offset in range(8):
            byte = f"((_ extract {8 * offset + 7} {8 * offset}) {return_address})"
            memory = f"(store {memory} (bvadd {pushed} (_ bv{offset} 64)) {byte})"

        def load(slot):
            reads = [f"(select {memory} (bvadd {slot} (_ bv{offset} 64)))" for offset in reversed(range(8))]
            return reduce(lambda high, low: f"(concat {high} {low})", reads)

        precondition = "(and (bvuge load_base #x0000000100000000) (bvult load_base #x00007fffffff0000)" \
                       " (bvuge stack #x0000000000001000) (bvult stack #x00007ffffffff000)" \
                       " (= ((_ extract 3 0) stack) #x0))"
        loaded = load(pushed)
        yield Obligation(prefix + "-full-return", "fixture-leaf-frame", "QF_ABV", declarations, precondition,
                         f"(or (distinct {loaded} {native_address}) (distinct (bvadd {pushed} (_ bv{pop_size} 64)) stack))")
        yield Obligation(prefix + "-wrong-stack-mutation", "fixture-leaf-frame-negative", "QF_ABV", declarations, precondition,
                         f"(distinct {load(old_address)} {native_address})", "sat", ("load_base", "stack"))
        yield Obligation(prefix + "-truncated-return-mutation", "fixture-leaf-frame-negative", "QF_ABV", declarations, precondition,
                         f"(distinct ((_ zero_extend 32) ((_ extract 31 0) {loaded})) {native_address})",
                         "sat", ("load_base", "stack"))


def solve(obligation, solver, options, output):
    prelude = [
        f"(set-logic {obligation.logic})",
        f"(set-option :timeout {options['timeout_ms']})",
        f"(set-option :smt.random_seed {options['smt_random_seed']})",
        f"(set-option :sat.random_seed {options['sat_random_seed']})",
        "(set-option :produce-models true)",
        *obligation.declarations,
        f"(assert {obligation.assumptions})",
    ]
    miter = [*prelude, "(check-sat)", "(push)", f"(assert {obligation.difference})", "(check-sat)", "(pop)"]
    path = output / f"{obligation.id}.smt2"
    path.write_text("\n".join(miter) + "\n", encoding="ascii")

    def invoke(query_path):
        return subprocess.run([solver, "-smt2", query_path], capture_output=True, text=True,
                              cwd=solver.parent, timeout=30)

    result = {"obligation": obligation.id, "scope": obligation.scope, "logic": obligation.logic,
              "precondition_sha256": hashlib.sha256(obligation.assumptions.encode("ascii")).hexdigest(),
              "expected": obligation.expected, "result": "unknown", "query_ref": path.name, "query_sha256": digest(path)}
    try:
        completed = invoke(path)
    except subprocess.TimeoutExpired:
        result["reason"] = "solver-process-timeout"
        return result
    log_path = output / f"{obligation.id}.log"
    log_path.write_text(completed.stdout + completed.stderr, encoding="utf-8")
    result["log_ref"] = log_path.name
    states = re.findall(r"^(sat|unsat|unknown)$", completed.stdout, flags=re.MULTILINE)
    if completed.returncode or len(states) != 2 or "(error" in completed.stdout:
        result["reason"] = "solver-invocation-error"
        return result
    domain, difference = states
    result["domain"] = domain
    result["result"] = "empty" if domain == "unsat" else difference if domain == "sat" else "unknown"
    if result["result"] == "sat" and obligation.inputs:
        witness = output / f"{obligation.id}-witness.smt2"
        witness.write_text("\n".join([*prelude, f"(assert {obligation.difference})", "(check-sat)",
                                      f"(get-value ({' '.join(obligation.inputs)}))"]) + "\n", encoding="ascii")
        try:
            model = invoke(witness)
        except subprocess.TimeoutExpired:
            result["result"] = "unknown"
            result["reason"] = "solver-witness-timeout"
            return result
        if model.returncode != 0 or not model.stdout.startswith("sat\n") or "(error" in model.stdout:
            result["result"] = "unknown"
            result["reason"] = "solver-witness-unavailable"
            return result
        log = output / f"{obligation.id}-witness.log"
        log.write_text(model.stdout + model.stderr, encoding="utf-8")
        result["witness_ref"] = log.name
        result["witness_query_ref"] = witness.name
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--solver", type=Path, required=True)
    parser.add_argument("--ownership", type=Path, required=True)
    parser.add_argument("--effects", type=Path, required=True)
    parser.add_argument("--control", type=Path, required=True)
    parser.add_argument("--trace", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--business", type=Path, help="The current ordinary business fixture manifest.")
    parser.add_argument("--replay", type=Path, help="The current source-reference executable.")
    args = parser.parse_args()
    if bool(args.business) != bool(args.replay):
        parser.error("--business and --replay are required together")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    lock_path = HERE.parents[2] / "tools" / "regionvm" / "dependencies.lock.json"
    dependencies = json.loads(lock_path.read_text(encoding="utf-8"))["dependencies"]
    lock = next(dependency for dependency in dependencies if dependency["name"] == "Z3")
    binary, version = verify_solver(args.solver.resolve(), lock)
    ownership = json.loads(args.ownership.read_bytes())
    effects = json.loads(args.effects.read_bytes())
    checks = [*templates(), *fixture_bound(ownership, effects, args.control, args.trace)]
    first_recursive = len(checks)
    if args.business:
        recursive_checks, recursive_identity, native_instructions = recursion_obligations.prepare(
            Obligation, args.business.resolve(), args.replay.resolve(), output)
        checks.extend(recursive_checks)
        first_control_loop = len(checks)
        control_loop_checks, control_loop_identity, control_loop_images = control_loop_obligations.prepare(
            Obligation, args.business.resolve(), args.replay.resolve(), output, native_instructions)
        checks.extend(control_loop_checks)
    rows = [solve(item, binary, SOLVER_OPTIONS, output) for item in checks]
    matches = all(row["expected"] == row["result"] for row in rows)
    recursive = {"status": "not_run", "reason": "original-recursive-business-inputs-absent"}
    control_loop = {"status": "not_run", "reason": "original-counted-loop-business-inputs-absent"}
    if args.business:
        recursive = recursion_obligations.record(output, recursive_identity, native_instructions,
                                                 rows[first_recursive:first_control_loop])
        control_loop = control_loop_obligations.record(output, control_loop_identity, control_loop_images,
                                                       rows[first_control_loop:], recursive)
        matches = matches and recursive["status"] == "pass" and control_loop["status"] == "pass"
    report = {"profile": "Debug x64", "scope": "source-templates-and-fixture-control", "solver": version,
              "solver_sha256": digest(binary), "solver_package_sha256": lock["archive_sha256"],
              "dependency_lock_sha256": digest(lock_path),
              "ownership_manifest_sha256": digest(args.ownership), "effects_manifest_sha256": digest(args.effects),
              "source_control_sha256": digest(args.control), "source_trace_sha256": digest(args.trace),
              "options": SOLVER_OPTIONS,
              "qualification": {
                  "private_return_guard_domain": "The saved RVA is assumed to equal an independently observed caller continuation.",
                  "leaf_frame_domain": "A true selected leaf uses one accessible qword continuation slot, preserves the source stack between push and read, and uses a 64-bit load base.",
                  "still_unproved": ["Frame preservation for other nested call shapes", "Loaded-base translation outside the proved frame domains",
                                     "Inductive preservation across arbitrary source and candidate loop iterations",
                                     "Whole-region source-to-candidate equivalence"]
              },
              "recursion": recursive, "control_loop": control_loop, "proof": rows, "matches": matches}
    (output / "proof.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"RegionVM source obligations {sum(row['expected'] == row['result'] for row in rows)}/{len(rows)}")
    if args.business:
        print(f"RegionVM original recursion {recursive['status']}, {recursive['obligations']} obligations, "
              f"{recursive['concrete_counterexamples']} concrete counterexamples")
        print(f"RegionVM original counted loop {control_loop['status']}, {control_loop['obligations']} obligations, "
              f"{control_loop['concrete_counterexamples']} concrete counterexamples")
    return int(not matches)


if __name__ == "__main__":
    raise SystemExit(main())
