"""Inductive obligations for the original integer recursive worker."""

import hashlib
import json
from pathlib import Path
import re
import subprocess
import tempfile

from recursion_graph import (MEMBER, NOT_TAKEN, RAX, RCX, RDX, RSP, TAKEN, Graph,
                             add, bind, bv, decode_function, is_zero, low32, op, require, sub, zero32)


U32 = (1 << 32) - 1
USER_LIMIT = 1 << 47
MUTATION_INPUTS = ("seed", "depth", "stack", "image_base", "caller_pc")


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def conjunction(*terms):
    return op("and", *terms)


def differences(*pairs):
    return op("or", *(op("distinct", a, b) for a, b in pairs))


def declaration(name, width):
    return f"(declare-const {name} (_ BitVec {width}))"


def definition(name, width, expression):
    return f"(define-fun {name} () (_ BitVec {width}) {expression})"


def scale(stride, depth):
    return op("bvmul", bv(stride, 64), op("(_ zero_extend 32)", depth))


def address_window(address, low, high, signed=False):
    return conjunction(op("bvsle" if signed else "bvule", low, address),
                       op("bvslt" if signed else "bvult", address, high))


def stack_domain(stack, depth, frame):
    budget = add(bv(frame, 64), scale(frame + 8, depth))
    return conjunction(op("bvule", "low", stack), op("bvule", budget, sub(stack, "low")),
                       op("bvule", stack, sub("high", bv(8, 64))), op("=", op("(_ extract 3 0)", stack), "#x8"))


def load64(memory, address):
    bytes_at = [op("select", memory, add(address, bv(offset, 64))) for offset in reversed(range(8))]
    return op("concat", *bytes_at)


def store64(memory, address, value):
    for offset in range(8):
        byte = op(f"(_ extract {8 * offset + 7} {8 * offset})", value)
        memory = op("store", memory, add(address, bv(offset, 64)), byte)
    return memory


def path(graph, instructions, names, inputs, loaded="caller_pc"):
    state = inputs
    for kind in names:
        result = graph.local(instructions[kind], state, loaded)
        state = result[0]
    return result


def formula(seed, depth, increase):
    return add(seed, op("bvmul", bv(increase, 32), depth))


def obligations(make, kind, graph, source_native_difference, instructions, end_rva):
    prefix = f"m32-rvm02-recursion-{kind}"
    framed = "original-recursive-source-frame"
    negative = "original-recursive-source-negative"
    local_names = tuple(f"r{index}" for index in range(16)) + ("image_base", "loaded")
    locals_decl = tuple(declaration(name, 64) for name in local_names) + (declaration("zf", 1),)
    yield make(f"{prefix}-01-native-source", framed, "QF_BV", locals_decl, "true", source_native_difference)

    frame = instructions["allocate"].operand
    stride = frame + 8
    growth = instructions["add-seed"].operand + instructions["add-result"].operand
    resume_rva = instructions["call"].next_rva
    declared = tuple(declaration(name, 32) for name in ("seed", "depth"))
    declared += tuple(declaration(name, 64) for name in ("stack", "low", "high", "image_base", "caller_pc"))
    declared += (definition("resume", 64, add("image_base", bv(resume_rva, 64))),)
    resources = conjunction(op("bvuge", "low", bv(0x1000, 64)), op("bvule", "high", bv(USER_LIMIT, 64)),
                            op("bvule", "low", "high"), op("bvuge", "image_base", bv(0x10000, 64)),
                            op("bvule", "image_base", bv(USER_LIMIT - end_rva, 64)),
                            op("or", op("bvule", "high", add("image_base", bv(instructions["allocate"].rva, 64))),
                               op("bvule", add("image_base", bv(end_rva, 64)), "low")),
                            address_window("caller_pc", bv(0x1000, 64), bv(USER_LIMIT, 64)),
                            stack_domain("stack", bv(0, 32), frame))
    zero = is_zero("depth", 32)
    base = conjunction(resources, zero)
    step = conjunction(resources, op("not", zero))
    bounded = conjunction(step, op("bvule", "depth", bv(6, 32)), op("distinct", "caller_pc", "resume"),
                          stack_domain("stack", "depth", frame))
    array = "(Array (_ BitVec 64) (_ BitVec 8))"

    entry = [bv(0, 64)] * 16 + ["#b0"]
    entry[RCX], entry[RDX], entry[RSP] = zero32("seed"), zero32("depth"), "stack"
    branched = path(graph, instructions, ("allocate", "copy-seed", "test-depth", "branch-zero"), tuple(entry))
    base_state, _, base_read, _, base_target = path(graph, instructions, ("release", "ret"), branched[0])
    base_decl = declared + (f"(declare-const incoming {array})",)
    yield make(f"{prefix}-02-base", framed, "QF_ABV", base_decl, conjunction(base, op("=", "caller_pc", load64("incoming", "stack"))),
               differences((branched[1][TAKEN], "#b1"), (branched[1][NOT_TAKEN], "#b0"),
                           (base_state[RAX], zero32("seed")), (base_state[RSP], add("stack", bv(8, 64))),
                           (base_read, "stack"), (base_target, "caller_pc")))

    child, _, push, saved, _ = path(graph, instructions, ("add-seed", "dec-depth", "call"), branched[0])
    prepared = declared + (definition("child_seed", 32, low32(child[RCX])), definition("child_depth", 32, low32(child[RDX])),
                           definition("child_sp", 64, child[RSP]), definition("push_slot", 64, push),
                           definition("pushed_pc", 64, saved))
    yield make(f"{prefix}-03-step-domain", framed, "QF_BV", prepared, step,
               op("or", differences((branched[1][TAKEN], "#b0"), (branched[1][NOT_TAKEN], "#b1"),
                                    ("child_depth", sub("depth", bv(1, 32))), ("child_sp", sub("stack", bv(stride, 64))),
                                    ("push_slot", "child_sp"), ("pushed_pc", "resume")),
                  op("not", op("bvult", "child_depth", "depth"))))

    # Apply the hypothesis only to the checked, strictly smaller child.
    resumed = list(child)
    resumed[RAX], resumed[RSP] = zero32(formula("child_seed", "child_depth", growth)), add("child_sp", bv(8, 64))
    finish, _, read, _, target = path(graph, instructions, ("add-result", "release", "ret"), tuple(resumed))
    yield make(f"{prefix}-04-return-step", framed, "QF_BV", prepared, step,
               differences((finish[RAX], zero32(formula("seed", "depth", growth))), (finish[RSP], add("stack", bv(8, 64))),
                           (read, "stack"), (target, "caller_pc")))

    # Translate the two actual, checked addresses to offsets from the parent
    # RSP. The integer resource obligations below prove this translation stays
    # in the valid, non-wrapping interval. The child may modify only its lower
    # write window, which excludes its own incoming continuation.
    child_slot, parent_slot = bv(-stride, 64), bv(0, 64)

    def preserved(address):
        return op("=>", op("not", address_window(address, "floor", child_slot, signed=True)),
                  op("=", op("select", "after_child", address), op("select", "after_push", address)))

    live_bytes = [add(slot, bv(offset, 64)) for slot in (parent_slot, child_slot) for offset in range(8)]
    memory = conjunction(step, op("bvsle", "floor", child_slot), op("bvsge", "floor", bv(-stride * U32, 64)),
                         preserved("probe"), *map(preserved, live_bytes),
                         op("not", address_window("probe", "floor", parent_slot, signed=True)),
                         op("=", "caller_pc", load64("incoming", parent_slot)))
    memory_decl = prepared + (f"(declare-const incoming {array})", f"(declare-const after_child {array})",
                              declaration("probe", 64), declaration("floor", 64),
                              f"(define-fun after_push () {array} {store64('incoming', child_slot, 'pushed_pc')})")
    yield make(f"{prefix}-05-frame-step", framed, "QF_ABV", memory_decl, memory,
               differences((load64("after_child", child_slot), "resume"), (load64("after_child", parent_slot), "caller_pc"),
                           (op("select", "after_child", "probe"), op("select", "incoming", "probe"))))

    # View addresses as natural integers within the lower canonical window.
    # This proves the exact ordinary ranges for the projected BV operations.
    declarations = tuple(f"(declare-const {name} Int)" for name in ("s", "l", "h", "d", "i", "j"))
    declarations += (f"(define-fun bottom () Int (- s (* {stride} d)))",
                     f"(define-fun child () Int (- s {stride}))",
                     f"(define-fun slot_i () Int (- s (* {stride} i)))",
                     f"(define-fun slot_j () Int (- s (* {stride} j)))")
    space = (f"(and (<= 0 d {U32}) (<= 4096 l (- bottom {frame})) "
             f"(<= (+ s 8) h {USER_LIMIT}) (= (mod s 16) 8))")
    each = conjunction(space, "(<= 0 i d)", "(<= 0 j d)")
    interval = (f"(and (<= l (- slot_i {frame})) (<= (+ slot_i 8) h) (= (mod slot_i 16) 8) "
                "(=> (< i j) (<= (+ slot_j 8) slot_i)))")
    yield make(f"{prefix}-06-slots", framed, "QF_LIA", declarations, each, op("not", interval))
    child_space = (f"(and (<= l (- child {frame} (* {stride} (- d 1)))) (<= (+ child 8) h) (= (mod child 16) 8) "
                   f"(= (- child (* {stride} (- d 1))) bottom) (<= bottom child (+ child 8) s) "
                   f"(= (+ child 8) (- s {frame})))")
    yield make(f"{prefix}-07-resource-progress", framed, "QF_LIA", declarations, conjunction(space, "(< 0 d)"), op("not", child_space))

    def with_changed_child(result):
        state = list(resumed)
        state[RAX] = zero32(result)
        return path(graph, instructions, ("add-result", "release", "ret"), tuple(state))[0][RAX]

    changed_seed = formula(add("child_seed", bv(1, 32)), "child_depth", growth)
    yield make(f"{prefix}-mutation-seed-step", negative, "QF_BV", prepared, bounded,
               op("distinct", with_changed_child(changed_seed), zero32(formula("seed", "depth", growth))),
               "sat", MUTATION_INPUTS)
    non_wrapping_mutant = conjunction(bounded, op("bvuge", "depth", bv(2, 32)))
    changed_depth = formula("child_seed", sub("child_depth", bv(1, 32)), growth)
    yield make(f"{prefix}-mutation-depth-step", negative, "QF_BV", prepared, non_wrapping_mutant,
               op("distinct", with_changed_child(changed_depth), zero32(formula("seed", "depth", growth))),
               "sat", MUTATION_INPUTS)
    yield make(f"{prefix}-mutation-return-slot", negative, "QF_ABV", memory_decl, conjunction(memory, bounded),
               differences((child_slot, parent_slot), (load64("after_child", child_slot), "caller_pc")), "sat", MUTATION_INPUTS)
    wrong_resume = add("image_base", bv(instructions["release"].rva, 64))
    yield make(f"{prefix}-mutation-continuation", negative, "QF_BV", prepared, bounded,
               op("distinct", wrong_resume, "pushed_pc"), "sat", MUTATION_INPUTS)
    yield make(f"{prefix}-mutation-exit", negative, "QF_BV", prepared, bounded,
               conjunction(op("=", "depth", bv(1, 32)), op("distinct", base_state[RAX], zero32(formula("seed", "depth", growth)))),
               "sat", MUTATION_INPUTS)


def bound_file(directory, record):
    path = directory / record["file"]
    require(path.parent == directory and path.is_file() and path.stat().st_size == record["bytes"] and
            digest(path) == record["sha256"], f"Recursive proof input identity differs: {path.name}")
    return path


def prepare(make, manifest, replay, output):
    native = json.loads(manifest.read_bytes())
    build_path = bound_file(manifest.parent, native["build"])
    build = json.loads(build_path.read_bytes())
    require(native["profile"] == build["profile"] == "Debug x64" and
            native["inputs"] == {name: row["input"] for name, row in build["artifacts"].items()},
            "Recursive proof requires the current ordinary business PE and MAP identities")
    checks, bindings, all_instructions = [], {}, {}
    for kind in ("exe", "dll"):
        selected = build["artifacts"][kind]
        image = bound_file(manifest.parent, selected["input"])
        symbols = bound_file(manifest.parent, selected["map"])
        base, span, instructions = decode_function(image, symbols)
        oracle = native["oracles"][kind]
        by_name = oracle["symbols"]
        call = instructions["call"]
        matches = [row for row in oracle["original_private_and_direct_calls"]
                   if row.get("target") == MEMBER and row["instruction"]["rva"] == call.rva]
        require(oracle["preferred_image_base"] == base and by_name[MEMBER] == span["begin_rva"] and
                by_name["FixtureControlRecursionCall"] == call.rva and len(matches) == 1 and
                matches[0]["target_rva"] == call.operand and matches[0]["continuation_rva"] == call.next_rva and
                matches[0]["instruction"]["bytes"] == call.site["bytes"], "The native oracle disagrees with the original recursive body")
        with tempfile.TemporaryDirectory(prefix=f"recursion-{kind}-", dir=output) as temporary:
            pe_copy = Path(temporary) / image.name
            pe_copy.write_bytes(image.read_bytes())
            pe_copy.with_suffix(".map").write_bytes(symbols.read_bytes())
            command = [str(replay.resolve()), "--describe-source-graph", str(pe_copy), MEMBER]
            result = subprocess.run(command, cwd=temporary, capture_output=True, timeout=45)
        graph_path = output / f"recursion-{kind}.source-graph.txt"
        stderr_path = output / f"recursion-{kind}.source-graph.stderr"
        graph_path.write_bytes(result.stdout)
        stderr_path.write_bytes(result.stderr)
        require(result.returncode == 0 and not result.stderr, f"Missing checked recursive source graph: {stderr_path.name}")
        graph = Graph(result.stdout.decode("ascii"))
        inputs = tuple(f"r{index}" for index in range(16)) + ("zf",)
        difference = bind(graph, digest(image), digest(symbols), base, span, instructions, inputs, "loaded")
        checks.extend(obligations(make, kind, graph, difference, instructions, span["end_rva"]))
        all_instructions[kind] = instructions
        bindings[kind] = {"pe": selected["input"], "map": selected["map"], "native_range": span,
                          "native_instructions": [{"operation": item.kind, "operand": item.operand, **item.site}
                                                  for item in instructions.values()],
                          "recursive_stride_bytes": instructions["allocate"].operand + 8,
                          "rva": span["begin_rva"], "private_continuation_rva": call.next_rva,
                          "source_graph": graph_path.name, "source_graph_sha256": digest(graph_path),
                          "source_graph_argv": command, "source_graph_cwd": temporary, "source_graph_exit_code": result.returncode}
    identity = {"business_manifest_sha256": digest(manifest), "business_build_sha256": digest(build_path),
                "reference_sha256": digest(replay), "original_member": MEMBER, "bindings": bindings}
    return checks, identity, all_instructions


def read_witness(path):
    text = path.read_text(encoding="utf-8")
    numbers = {name: int(bits[2:], 16 if bits.startswith("#x") else 2)
               for name, bits in re.findall(r"\((\w+)\s+(#[xb][0-9a-f]+)\)", text)}
    require(all(name in numbers for name in MUTATION_INPUTS), f"Incomplete recursive solver witness {path.name}")
    return numbers


def replay_witness(instructions, witness, change=None):
    # Replay one bounded, concrete witness with an offline interpreter of the
    # decoded forms. Mutants are changes to this model, never patched PE bytes.
    seed, depth = witness["seed"], witness["depth"]
    outer, base, outside = (witness[name] for name in ("stack", "image_base", "caller_pc"))
    frame = instructions["allocate"].operand
    require(1 <= depth <= 6, "Counterexample is outside the bounded concrete replay window")
    stack, eax, zero = outer, 0, False
    slots = {outer: outside}
    pc = instructions["allocate"].rva
    by_rva = {item.rva: item for item in instructions.values()}
    events = []
    for _ in range(128):
        instruction = by_rva[pc]
        kind, value, pc = instruction.kind, instruction.operand, instruction.next_rva
        in_outer_body = stack == outer - frame
        if kind == "allocate":
            stack -= value
        elif kind == "copy-seed":
            eax = seed
        elif kind == "test-depth":
            zero = depth == (1 if change == "exit" and in_outer_body else 0)
        elif kind == "branch-zero":
            events.append({"branch_rva": instruction.rva, "taken": zero, "depth": depth})
            if zero:
                pc = value
        elif kind == "add-seed":
            seed = (seed + value + (change == "seed-step" and in_outer_body)) & U32
        elif kind == "dec-depth":
            depth = (depth - (2 if change == "depth-step" and in_outer_body else 1)) & U32
        elif kind == "call":
            resume = instructions["release"].rva if change == "continuation" and in_outer_body else pc
            stack -= 8
            slots[stack] = base + resume
            events.append({"call_rva": instruction.rva, "slot": stack, "resume_rva": resume})
            pc = value
        elif kind == "add-result":
            eax = (eax + value) & U32
        elif kind == "release":
            stack += value
        elif kind == "ret":
            slot = stack - frame - 8 if change == "return-slot" and stack == outer else stack
            target = slots[slot]
            events.append({"ret_rva": instruction.rva, "slot": slot, "target": target})
            if stack == outer:
                return {"eax": eax, "rsp": stack + 8, "target": target, "events": events}
            pc, stack = target - base, stack + 8
    raise ValueError("The concrete recursive witness did not settle within its step bound")


def record(output, identity, instructions, rows):
    conclusions = []
    matches = all(row["result"] == row["expected"] for row in rows)
    for row in rows:
        identifier = row["obligation"]
        if "-mutation-" not in identifier or row["result"] != "sat" or not row.get("witness_ref"):
            continue
        kind, change = identifier.removeprefix("m32-rvm02-recursion-").split("-mutation-", 1)
        witness = read_witness(output / row["witness_ref"])
        machine = instructions[kind]
        normal, mutant = replay_witness(machine, witness), replay_witness(machine, witness, change)
        expected = (witness["seed"] + witness["depth"] *
                    (machine["add-seed"].operand + machine["add-result"].operand)) & U32
        require(normal["eax"] == expected and normal["rsp"] == witness["stack"] + 8 and normal["target"] == witness["caller_pc"],
                f"The original witness did not replay {identifier}")
        if change == "return-slot":
            different = normal["target"] != mutant["target"] and normal["events"][-1]["slot"] != mutant["events"][-1]["slot"]
        else:
            different = normal["eax"] != mutant["eax"]
        require(different, f"The solver model does not concretely replay {identifier}")
        conclusions.append({"obligation": identifier, "input": witness, "original": normal,
                            "mutated": mutant, "witness_ref": row["witness_ref"]})
    matches = matches and len(conclusions) == 10
    report = {**identity, "status": "pass" if matches else "fail",
              "domain": {"quantification": "Arbitrary defined uint32 seed/depth, aligned uint64 frame and arbitrary defined stack bytes",
                         "induction": "Zero-depth base; unsigned depth decreases by one on each nonzero call",
                         "resources": "A contiguous readable/writable stack interval covers frame + stride*depth below entry RSP and the caller qword above it",
                         "frames": "The inductive write footprint is [entry_rsp - stride*depth, entry_rsp); the incoming return qword is excluded",
                         "addresses": "Lower canonical user space, non-wrapping arithmetic and original code range disjoint from stack",
                         "normal_return": "Original instruction path, no faults or asynchronous stack modifications, ordinary valid outside entry and return target, "
                                          "or the saved private continuation for a nested activation",
                         "limits": "Conditional on available stack at each depth. The induction range is independent of finite samples "
                                   "and of budgets used by concrete reference runs. Arithmetic wraps modulo 2^32.",
                         "counterexamples": "Offline concrete replay of the decoded original and one changed transition. Witness depth is constrained to 1..6."},
              "obligations": rows, "counterexamples": conclusions}
    result_path = output / "recursion-proof.json"
    result_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return {"status": report["status"], "file": result_path.name, "sha256": digest(result_path),
            "obligations": len(rows), "concrete_counterexamples": len(conclusions)}
