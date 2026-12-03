"""Induction over the checked original FixtureControl counted loop."""

import ctypes
from copy import copy
from dataclasses import dataclass, field, replace
import json
from pathlib import Path
import re
import subprocess
import tempfile

from control_loop_graph import ALTERNATE, HELPER, OUTER, WORKER, bind, decode_functions
from recursion_graph import (CALL, DIRECT, ENTRY, EXIT, NOT_TAKEN, RETURN, RAX, RCX, RDX, RSP, TAKEN, ZF, Graph, add, bv,
                             decode_function, is_zero, low32, op, require, sub, zero32)
from recursion_obligations import (U32, USER_LIMIT, address_window, bound_file, conjunction, declaration, definition, digest, formula,
                                   load64, store64)
from business_model import control_model


LIVE = (12, 13, 14, 15)
VOLATILE_WITHOUT_RESULT = (1, 2, 8, 9, 10, 11, 16)
INPUTS = ("a", "b", "n", "mode")
CALLEE_DEPTH = 2
PREFIX = "m32-rvm02-control-loop-"
SCOPE = "original-counted-loop-source"


def disjunction(*terms):
    return op("or", *terms) if len(terms) != 1 else terms[0]


def bit(name, digit):
    return op("=", op(f"(_ extract {digit} {digit})", name), "#b1")


def absolute(offset):
    return add("stack", bv(offset, 64))


def helper_result(seed):
    return op("bvxor", add(seed, bv(16, 32)), bv(0x141, 32))


@dataclass(frozen=True)
class PathState:
    registers: tuple
    sp: int
    slots: dict
    guards: tuple = ()
    checks: tuple = ()
    visited: tuple = ()
    calls: tuple = ()
    terminal: str = ""
    epilogue_counts: dict = field(default_factory=dict)

    @property
    def condition(self):
        return conjunction(*self.guards) if self.guards else "true"


class Steps:
    """Compose original source nodes until the checked entry, backedge or RET cut."""

    def __init__(self, graph, routing, instructions, growth):
        self.graph, self.routing, self.instructions, self.growth = graph, routing, instructions, growth
        self.declarations = []
        self.index = 0

    def term(self, width, expression=None):
        name = f"v{self.index}"
        self.index += 1
        self.declarations.append(declaration(name, width) if expression is None else definition(name, width, expression))
        return name

    def advance(self, state, instruction, worker):
        rva = instruction.rva
        kind = instruction.kind
        load = kind in ("pop", "ret")
        from_sp, slots = state.sp, dict(state.slots)
        stored_sp = from_sp - 8 if kind in ("push", "call") else from_sp
        require(not load or from_sp in slots, f"Missing source stack slot {from_sp} at {rva:#x}")
        before = state.registers
        projected, guards, access, saved, destination = self.graph.local(instruction, before, slots.get(from_sp), keyed_edges=True)
        regs = [left if left == right else self.term(1 if index == 16 else 64, right)
                for index, (left, right) in enumerate(zip(before, projected, strict=True))]
        checks = list(state.checks)
        sp = stored_sp + (8 if load else 0)
        if instruction.register == RSP and kind in ("sub-immediate", "add-immediate"):
            sp += instruction.operands[0] * (-1 if kind == "sub-immediate" else 1)
        if access is not None:
            checks.append(op("=", access, absolute(stored_sp)))
        if saved is not None:
            slots[stored_sp] = self.term(64, saved)
        checks.append(op("=", regs[RSP], absolute(sp)))
        calls = state.calls
        if kind == "call":
            callee = instruction.operands[0]
            # Summary is applied only after checking the source push and distinct,
            # original fall-through. Volatiles beyond RAX remain unconstrained.
            checks.append(op("=", slots[stored_sp], add("image_base", bv(instruction.next_rva, 64))))
            seed = low32(regs[RCX])
            if callee == worker:
                checks.append(op("=", low32(regs[RDX]), bv(CALLEE_DEPTH, 32)))
                result = formula(seed, low32(regs[RDX]), self.growth)
            else:
                result = helper_result(seed)
            for register in VOLATILE_WITHOUT_RESULT:
                regs[register] = self.term(1 if register == 16 else 64)
            regs[RAX] = self.term(64, zero32(result))
            regs[RSP] = self.term(64, add(regs[RSP], bv(8, 64)))
            sp += 8
            calls += (rva,)
        return (replace(state, registers=tuple(regs), sp=sp, slots=slots, checks=tuple(checks),
                        visited=state.visited + (rva,), calls=calls), guards, destination)

    def run(self, start, state, cut, *, return_rva=None, worker=None, epilogues=()):
        pending, terminals = [(start, state)], []
        while pending:
            rva, path = pending.pop()
            if rva in epilogues:
                path = replace(path, epilogue_counts={**path.epilogue_counts, rva: path.registers[14]})
            if rva == cut and path.visited:
                terminals.append(replace(path, terminal="loop"))
                continue
            require(rva not in path.visited, f"Unexpected original cycle at {rva:#x}")
            instruction = self.instructions[rva]
            next_path, guards, destination = self.advance(path, instruction, worker)
            routes = self.routing[rva]
            if instruction.kind == "call":
                require(set(routes) == {(CALL, instruction.operands[0])}, "Wrong source call target")
                pending.append((instruction.next_rva, next_path))
            elif instruction.kind == "ret":
                exit_route = (RETURN, return_rva) if return_rva is not None else (EXIT, None)
                wanted = add("image_base", bv(return_rva, 64)) if return_rva is not None else "caller_pc"
                checks = [op("=", destination, wanted)]
                checks.extend(op("=", guards[edge], "#b1" if target == exit_route else "#b0")
                              for target, edge in routes.items())
                require(exit_route in routes, "Missing original continuation")
                terminals.append(replace(next_path, terminal="return", checks=next_path.checks + tuple(checks)))
            else:
                for (role, dest), edge in routes.items():
                    require(role in (DIRECT, TAKEN, NOT_TAKEN), "Unsupported actual loop edge")
                    predicates = next_path.guards if role == DIRECT else (*next_path.guards, op("=", guards[edge], "#b1"))
                    pending.append((dest, replace(next_path, guards=predicates)))
        require(terminals, "Missing original counted-loop boundary")
        return terminals


def path_failures(paths, expected):
    obligations = [op("not", disjunction(*(path.condition for path in paths)))]
    for path in paths:
        obligations.append(conjunction(path.condition, op("not", conjunction(*path.checks, *expected(path)))))
    return disjunction(*obligations)


def stack_shape(entries, instructions, spans):
    cursor = entries[OUTER]
    prologue = []
    for register in LIVE:
        instruction = instructions[cursor]
        require((instruction.kind, instruction.register) == ("push", register), "Unexpected outer saved-register frame")
        prologue.append(instruction.next_rva - entries[OUTER])
        cursor = instruction.next_rva
    outer_sub, helper_sub = instructions[cursor], instructions[entries[HELPER]]
    require(all((item.kind, item.register, item.width) == ("sub-immediate", RSP, 64) and
                32 <= item.operands[0] <= 128 and item.operands[0] % 8 == 0
                for item in (outer_sub, helper_sub)), "Missing ordinary original Win64 call frame")
    ordinary = (outer_sub.operands[0], helper_sub.operands[0])
    for name, instruction, pushes in ((OUTER, outer_sub, list(zip(LIVE, prologue))), (HELPER, helper_sub, [])):
        start = entries[name]
        unwind = bytes.fromhex(spans[start]["unwind_info"]["bytes"])
        code = [instruction.next_rva - start, ((instruction.operands[0] - 8) // 8) << 4 | 2]
        for register, offset in reversed(pushes):
            code.extend((offset, register << 4))
        require(unwind[:4] == bytes((1, instruction.next_rva - start, len(code) // 2, 0)) and
                unwind[4:4 + len(code)] == bytes(code), f"Original {name} unwind/save metadata differs")
    return ordinary


def changed_source_input(graph, instructions, entries, change):
    """Keep node types and Phi edges, but feed a wrong real SSA value into one operation."""
    if change == "old-count":
        backedge = entries["FixtureControlBackedge"]
        predecessors = [item for item in instructions.values() if item.next_rva == backedge]
        require(len(predecessors) == 1 and (predecessors[0].kind, predecessors[0].register) == ("dec", 14),
                "Cannot identify the original count decrement")
        rva = predecessors[0].rva
        block = graph.blocks[graph.by_rva[rva]]
        node = block[4][ZF]
        row = graph.values[node]
        require(row[:3] == (26, 1, (1 << 8) | 3) and graph.values[row[7]][:2] == (12, 32) and
                graph.values[row[5]][:2] == (7, 32) and graph.values[row[5]][5:] == (block[3][14],),
                "The old-count mutation does not target an actual 32-bit decrement flag")
        index, wrong, consumer = 7, row[5], backedge
    elif change == "swap-value":
        rva = instructions[entries["FixtureControlSwap"]].next_rva
        item = instructions[rva]
        require((item.kind, item.register, item.operands) == ("mov", 12, (13,)), "Cannot identify the original exchange move")
        block = graph.blocks[graph.by_rva[rva]]
        full = graph.values[block[4][12]]
        require(full[:2] == (9, 64), "The original exchange is missing its 32-bit zero extension")
        node = full[5]
        row = graph.values[node]
        require(row[:3] == (7, 32, 0) and row[5:] == (block[3][13],), "The original exchange does not read the other value")
        index, wrong, consumer = 5, block[3][12], rva
    else:
        require(change == "alternate-b-source", "Unknown control-loop source mutation")
        rva = instructions[entries[ALTERNATE]].next_rva
        item = instructions[rva]
        require((item.kind, item.register, item.width, item.operands) == ("xor-immediate", RDX, 32, (4,)),
                "Cannot identify the alternate entry's original second input mapping")
        block = graph.blocks[graph.by_rva[rva]]
        extended = graph.values[block[4][RDX]]
        require(extended[:2] == (9, 64), "The alternate mapping must zero-extend EDX")
        result = graph.values[extended[5]]
        require(result[:2] == (15, 32), "The alternate mapping must use the original 32-bit XOR")
        node = result[5]
        row = graph.values[node]
        require(row[:3] == (7, 32, 0) and row[5:] == (block[3][RDX],),
                "The alternate XOR does not read the second incoming register")
        index, wrong, consumer = 5, block[3][RCX], rva
    original = row[index]
    require(original != wrong and graph.values[original][1] == graph.values[wrong][1], "The wrong SSA operand is ill typed")
    changed = copy(graph)
    changed.values = {**graph.values, node: row[:index] + (wrong,) + row[index + 1:]}
    return changed, {"source_rva": rva, "consumer_rva": consumer, "node": node, "operand_index": index - 5,
                     "original_value": original, "changed_value": wrong, "operand_bits": graph.values[wrong][1]}


def make_checks(make, kind, graph, routing, instructions, entries, spans, recursive, local_difference, mutations):
    prefix = PREFIX + kind
    local_decls = tuple(declaration(f"r{index}", 64) for index in range(16))
    local_decls += (declaration("zf", 1), declaration("image_base", 64), declaration("loaded", 64))
    yield make(f"{prefix}-01-native-source", SCOPE, "QF_BV", local_decls, "true", local_difference)
    outer_space, helper_space = stack_shape(entries, instructions, spans)
    loop_sp, worker_space = -32 - outer_space, recursive["allocate"].operand
    growth = recursive["add-seed"].operand + recursive["add-result"].operand
    require(growth == 8, "The separately proved worker summary differs from the control contract")
    worker_entry, helper_entry = entries[WORKER], entries[HELPER]
    calls = tuple(instructions[entries[name]] for name in ("FixtureControlCallA", "FixtureControlCallB"))
    worker_calls = [item for item in instructions.values() if helper_entry <= item.rva < spans[helper_entry]["end_rva"]
                    and item.kind == "call"]
    require(len(worker_calls) == 1 and worker_calls[0].operands == (worker_entry,) and
            all((item.kind, item.operands) == ("call", (helper_entry,)) for item in calls),
            "Original private callers differ")
    worker_call = worker_calls[0]
    start, cut = entries[OUTER], entries["FixtureControlLoop"]
    backedge, swap = entries["FixtureControlBackedge"], instructions[entries["FixtureControlSwap"]].next_rva
    require(instructions[backedge].kind == "jnz" and instructions[backedge].operands == (cut,) and
            instructions[swap].kind == "mov" and instructions[swap].register == 12,
            "Original counted-loop boundary differs")
    early_choices = [item for item in instructions.values() if swap < item.rva < backedge and item.kind == "jnz"]
    require(len(early_choices) == 1, "Missing the distinct original early exit")
    normal_epilogue, early_epilogue = instructions[backedge].next_rva, early_choices[0].operands[0]
    require(normal_epilogue != early_epilogue, "Original early and exhausted returns share an unchecked cut")
    shared = local_decls + tuple(declaration(name, 32) for name in (*INPUTS, "seed"))
    shared += (declaration("stack", 64), declaration("caller_pc", 64))
    rf = tuple(f"r{index}" for index in range(16)) + ("zf",)
    saves = dict(zip((-8, -16, -24, -32), (rf[index] for index in LIVE), strict=True))
    state = list(rf)
    for reg, name in zip((RCX, RDX, 8, 9), INPUTS, strict=True):
        state[reg] = op("concat", op("(_ extract 63 32)", rf[reg]), name)
    state[RSP] = "stack"
    original = PathState(tuple(state), 0, {0: "caller_pc"})
    def returned(path, high, low):
        regs = path.registers
        return [op("=", regs[RAX], op("concat", high, low)), op("=", regs[RSP], absolute(8)),
                *(op("=", regs[index], rf[index]) for index in LIVE)]

    def entered(path, a, b):
        if path.terminal == "return":
            return [is_zero("n", 32), *returned(path, a, b), "true" if not path.calls else "false"]
        return [op("not", is_zero("n", 32)), op("=", path.registers[RSP], absolute(loop_sp)),
                *(op("=", path.registers[index], zero32(name)) for index, name in zip(LIVE, (a, b, "n", "mode"), strict=True)),
                *(op("=", path.slots[offset], contents) for offset, contents in saves.items()),
                op("=", path.slots[0], "caller_pc"), "true" if not path.calls else "false"]

    initial_steps = Steps(graph, routing, instructions, growth)
    initial_paths = initial_steps.run(start, original, cut, worker=worker_entry)
    yield make(f"{prefix}-02-entry-and-zero", SCOPE, "QF_BV", shared + tuple(initial_steps.declarations),
               "true", path_failures(initial_paths, lambda path: entered(path, "a", "b")))

    # Both public input-state Phis lead to this same body and header. The
    # alternate equations feed the universally quantified step below.
    mapped_a, mapped_b = op("bvxor", "a", bv(2, 32)), op("bvxor", "b", bv(4, 32))
    for change, source in ((None, graph), ("alternate-b-source", mutations["alternate-b-source"][0])):
        steps = Steps(source, routing, instructions, growth)
        paths = steps.run(entries[ALTERNATE], original, cut, worker=worker_entry)
        difference = path_failures(paths, lambda path: entered(path, mapped_a, mapped_b))
        declarations = shared + tuple(steps.declarations)
        if change:
            yield make(f"{prefix}-mutation-{change}", SCOPE, "QF_BV", declarations, is_zero("n", 32), difference, "sat", INPUTS)
        else:
            yield make(f"{prefix}-08-alternate-entry-and-zero", SCOPE, "QF_BV", declarations, "true", difference)

    helper = Steps(graph, routing, instructions, growth)
    helper_paths = []
    for call in calls:
        helper_regs = list(rf)
        helper_regs[RSP], helper_regs[RCX] = absolute(loop_sp - 8), zero32("seed")
        saved_continuation = add("image_base", bv(call.next_rva, 64))
        checkpoint = PathState(tuple(helper_regs), loop_sp - 8, {loop_sp - 8: saved_continuation, 0: "caller_pc"})
        helper_paths.append(helper.run(helper_entry, checkpoint, None, return_rva=call.next_rva, worker=worker_entry))

    def helper_checks(path):
        regs = path.registers
        return [op("=", regs[RAX], zero32(helper_result("seed"))), op("=", regs[RSP], absolute(loop_sp)),
                *(op("=", regs[index], rf[index]) for index in LIVE),
                "true" if path.calls == (worker_call.rva,) else "false"]

    yield make(f"{prefix}-03-helper-return-sites", SCOPE, "QF_BV", shared + tuple(helper.declarations),
               "true", disjunction(*(path_failures(paths, helper_checks) for paths in helper_paths)))

    loop_regs = list(rf)
    loop_regs[RSP] = absolute(loop_sp)
    for index, name in zip(LIVE, INPUTS, strict=True):
        loop_regs[index] = zero32(name)
    current = PathState(tuple(loop_regs), loop_sp, {0: "caller_pc", **saves})
    even = op("not", bit(add("a", "n"), 0))
    modify_b = conjunction(op("not", even), op("not", bit("mode", 1)))
    left = op("ite", even, op("(_ rotate_left 3)", add(add("a", op("bvmul", bv(2, 32), "b")), bv(3, 32))), "a")
    right = op("ite", modify_b, op("bvxor", add(add("b", op("bvmul", bv(2, 32), "a")), bv(7, 32)), "n"), "b")
    result = helper_result(op("bvxor", "left", "right"))
    site_b, early = bit("mode", 0), bit("mode", 2)
    next_left = op("ite", site_b, op("bvxor", "right", result), "right")
    next_right = op("ite", site_b, "left", add("left", result))
    left_names = (definition("left", 32, left), definition("right", 32, right),
                  definition("next_a", 32, next_left), definition("next_b", 32, next_right),
                  definition("next_n", 32, sub("n", bv(1, 32))))
    active = op("not", is_zero("n", 32))

    def outcome(path):
        call_property = {(calls[0].rva,): op("not", site_b), (calls[1].rva,): site_b}.get(path.calls, "false")
        if path.terminal == "loop":
            return [call_property, op("not", early), op("not", is_zero("next_n", 32)),
                    op("bvult", "next_n", "n"),
                    *(op("=", path.registers[index], zero32(name))
                      for index, name in zip(LIVE, ("next_a", "next_b", "next_n", "mode"), strict=True)),
                    op("=", path.registers[RSP], absolute(loop_sp)),
                    *(op("=", path.slots[offset], contents) for offset, contents in saves.items()),
                    op("=", path.slots[0], "caller_pc")]
        # On the early path the DEC is not executed. The packed result reflects
        # the same completed iteration, including the exchange and helper.
        require(len(path.epilogue_counts) == 1, "Missing distinct original epilogue count")
        [(epilogue, count)] = path.epilogue_counts.items()
        expected_count = "n" if epilogue == early_epilogue else "next_n"
        return [call_property, early if epilogue == early_epilogue else conjunction(op("not", early), is_zero("next_n", 32)),
                op("=", count, zero32(expected_count)),
                *returned(path, "next_a", "next_b")]

    for change, source in ((None, graph), ("old-count", mutations["old-count"][0]), ("swap-value", mutations["swap-value"][0])):
        steps = Steps(source, routing, instructions, growth)
        paths = steps.run(cut, current, cut, worker=worker_entry, epilogues=(normal_epilogue, early_epilogue))
        declarations = shared + left_names + tuple(steps.declarations)
        if change:
            yield make(f"{prefix}-mutation-{change}", SCOPE, "QF_BV", declarations,
                       conjunction(active, op("=", "n", bv(1, 32))), path_failures(paths, outcome), "sat", INPUTS)
        else:
            yield make(f"{prefix}-04-loop-induction", SCOPE, "QF_BV", declarations, active, path_failures(paths, outcome))

    # Offsets come from native prologues and the two original pushes. The
    # recursive summary covers its own frame plus two smaller stack frames.
    helper_slot = loop_sp - 8
    worker_slot = helper_slot - helper_space - 8
    lower = worker_slot - worker_space - CALLEE_DEPTH * (worker_space + 8)
    natural = tuple(f"(declare-const {name} Int)" for name in ("s", "l", "h", "base"))
    code_begin, code_end = min(instructions), max(item.next_rva for item in instructions.values())
    resources = (f"(and (<= 4096 l (+ s {lower})) (<= (+ s 8) h {USER_LIMIT}) "
                 f"(= (mod s 16) 8) (<= 65536 base) (<= (+ base {code_end}) {USER_LIMIT}) "
                 f"(or (<= h (+ base {code_begin})) (<= (+ base {code_end}) l)))")
    windows = (f"(and (= (mod (+ s {loop_sp}) 16) 0) (= (mod (+ s {helper_slot}) 16) 8) "
               f"(= (mod (+ s {worker_slot}) 16) 8) (<= (+ s {worker_slot} 8) (+ s {helper_slot})) "
               f"(<= (+ s {helper_slot} 8) (- s 32)) (<= l (+ s {lower}) (+ s {worker_slot}) s) "
               f"(<= (+ s {helper_slot} 8) (+ s {loop_sp})) (<= (+ s {worker_slot} 8 32) (+ s {helper_slot})) "
               f"(<= l (+ s {worker_slot} (- {worker_space}) (- {CALLEE_DEPTH * (worker_space + 8)}))))")
    yield make(f"{prefix}-05-stack-resources", SCOPE, "QF_LIA", natural, resources, op("not", windows))

    array = "(Array (_ BitVec 64) (_ BitVec 8))"
    stack_bytes = (f"(declare-const before {array})", f"(declare-const after_worker {array})", declaration("image_base", 64))
    recursive_resume = worker_call.next_rva
    worker_address, helper_address = bv(worker_slot, 64), bv(helper_slot, 64)
    code_bounds = conjunction(op("bvuge", "image_base", bv(0x10000, 64)),
                              op("bvule", "image_base", bv(USER_LIMIT - max(instructions), 64)))
    for ordinal, call in enumerate(calls, start=6):
        pc, rec_pc = (add("image_base", bv(rva, 64)) for rva in (call.next_rva, recursive_resume))
        memory = store64(store64("before", helper_address, pc), worker_address, rec_pc)
        declarations = stack_bytes + (f"(define-fun actual_slots () {array} {memory})",)
        protected_slots = (bv(0, 64), *(bv(offset, 64) for offset in saves), helper_address, worker_address)
        bytes_to_check = [add(slot, bv(index, 64)) for slot in protected_slots for index in range(8)]
        footprint = bv(worker_slot - CALLEE_DEPTH * (worker_space + 8), 64)
        preserves = [op("=>", op("not", address_window(address, footprint, worker_address, signed=True)),
                        op("=", op("select", "after_worker", address), op("select", "actual_slots", address)))
                     for address in bytes_to_check]
        distinct_pc = [op("distinct", pc, add("image_base", bv(other.next_rva, 64))) for other in calls
                       if other != call]
        intact = [op("=", load64("after_worker", address), load64("before", address)) for address in protected_slots[:-2]]
        claims = conjunction(op("=", load64("after_worker", helper_address), pc),
                             op("=", load64("after_worker", worker_address), rec_pc), *distinct_pc, *intact)
        yield make(f"{prefix}-{ordinal:02}-continuation-qwords", SCOPE, "QF_ABV", declarations,
                   conjunction(code_bounds, *preserves), op("not", claims))


def verify_misrouted_jump(graph, base, image_sha, map_sha, entries, spans, instructions, owners, jump):
    start = entries[OUTER]
    wrong = instructions[start].next_rva
    original = graph.edges[jump]
    changed = copy(graph)
    changed.edges = {**graph.edges, jump: original[:2] + (graph.by_rva[wrong],) + original[3:]}
    source_rva = graph.blocks[original[0]][0]
    expected = f"Source successors differ from the actual instruction at {source_rva:#x}"
    try:
        bind(changed, base, image_sha, map_sha, entries, spans, instructions, owners)
    except ValueError as error:
        require(str(error) == expected, "The misrouted alternate jump was rejected for an unrelated reason")
        return {"result": "rejected", "edge_id": jump, "source_rva": source_rva, "original_target_rva": start,
                "wrong_target_rva": wrong, "diagnostic": str(error)}
    raise ValueError("Accepted the alternate jump past the actual shared prologue")


def prepare(make, manifest, replay, output, recursion):
    native = json.loads(manifest.read_bytes())
    build_path = bound_file(manifest.parent, native["build"])
    build = json.loads(build_path.read_bytes())
    checks, bindings, images = [], {}, {}
    for kind in ("exe", "dll"):
        selected = build["artifacts"][kind]
        image = bound_file(manifest.parent, selected["input"])
        symbols = bound_file(manifest.parent, selected["map"])
        base, entries, spans, instructions, owners = decode_functions(image, symbols, include_alternate=True)
        _, recursive_span, recursive = decode_function(image, symbols)
        require(recursive == recursion[kind] and recursive_span == spans[entries[WORKER]] and
                all(item.site == instructions[item.rva].site for item in recursive.values()),
                "Counted-loop induction was given a different recursive worker")
        oracle = native["oracles"][kind]
        require(oracle["preferred_image_base"] == base and all(oracle["symbols"][name] == rva for name, rva in entries.items()),
                "Control-flow oracle differs from the independently parsed MAP")
        helper_calls = [item.rva for item in instructions.values() if owners[item.rva] == entries[HELPER] and item.kind == "call"]
        require(len(helper_calls) == 1 and entries["FixtureControlRecursionCall"] == recursive["call"].rva,
                "Unexpected native recursive call sites")
        expected_calls = {entries[name] for name in ("FixtureControlCallA", "FixtureControlCallB", "FixtureControlRecursionCall")}
        expected_calls.update(helper_calls)
        require(expected_calls == {item.rva for item in instructions.values() if item.kind == "call"},
                "The original loop contains an unexpected call")
        for rva in expected_calls:
            item = instructions[rva]
            matches = [row for row in oracle["original_private_and_direct_calls"] if row["instruction"]["rva"] == rva]
            if not matches and rva in helper_calls:
                # This ordinary CALL has no MAP label and the manifest only records labeled calls.
                continue
            require(len(matches) == 1 and (matches[0]["target_rva"], matches[0]["continuation_rva"],
                    matches[0]["instruction"]["bytes"]) == (item.operands[0], item.next_rva, item.site["bytes"]),
                    "Original call/continuation oracle differs from the primary PE")
        with tempfile.TemporaryDirectory(prefix=f"control-loop-{kind}-", dir=output) as folder:
            pe_copy = Path(folder) / image.name
            pe_copy.write_bytes(image.read_bytes())
            pe_copy.with_suffix(".map").write_bytes(symbols.read_bytes())
            command = [str(replay), "--describe-control-loop-graph", str(pe_copy), OUTER, ALTERNATE, HELPER, WORKER]
            result = subprocess.run(command, cwd=folder, capture_output=True, timeout=45)
        path = output / f"control-loop-{kind}.source-graph.txt"
        stderr = path.with_suffix(".stderr")
        path.write_bytes(result.stdout)
        stderr.write_bytes(result.stderr)
        require(result.returncode == 0 and not result.stderr, f"No checked control-loop source graph: {stderr}")
        graph = Graph(result.stdout.decode("ascii"))
        difference, routing = bind(graph, base, digest(image), digest(symbols), entries, spans, instructions, owners)
        mutations = {change: changed_source_input(graph, instructions, entries, change)
                     for change in ("old-count", "swap-value", "alternate-b-source")}
        checks.extend(make_checks(make, kind, graph, routing, instructions, entries, spans, recursive, difference, mutations))
        images[kind] = image
        cut = graph.by_rva[entries["FixtureControlLoop"]]
        header_predecessors = [{"edge_id": edge, "from_rva": graph.blocks[row[0]][0], "role": row[5], "guard": row[6]}
                               for edge, row in graph.edges.items() if row[2] == cut]
        require(len(header_predecessors) == 2 and
                any(item["from_rva"] == entries["FixtureControlBackedge"] and item["role"] == TAKEN
                    for item in header_predecessors), "Missing original backedge or entry Phi")
        primary, alternate = (graph.by_rva[entries[name]] for name in (OUTER, ALTERNATE))
        alternate_code = [item for item in instructions.values() if owners[item.rva] == entries[ALTERNATE]]
        jump_rva = alternate_code[-1].rva
        jump = routing[jump_rva][DIRECT, entries[OUTER]]
        primary_edge, alternate_edge = (graph.entries[entries[name]][1] for name in (OUTER, ALTERNATE))
        require({edge for edge, row in graph.edges.items() if row[2] == primary and row[4] == 0} == {primary_edge, jump} and
                {edge for edge, row in graph.edges.items() if row[2] == alternate and row[4] == 0} == {alternate_edge},
                "Missing distinct public and tail-jump Phi inputs")
        public_input_edges = {
            OUTER: [{"edge_id": primary_edge, "role": ENTRY}, {"edge_id": jump, "role": DIRECT, "from_rva": jump_rva}],
            ALTERNATE: [{"edge_id": alternate_edge, "role": ENTRY}],
        }
        for name, block in ((OUTER, primary), (ALTERNATE, alternate)):
            for incoming in public_input_edges[name]:
                edge = incoming["edge_id"]
                regs = graph.blocks[block][3]
                incoming["phi_inputs"] = {str(index): {"phi": regs[index], "value": graph.phis[block, regs[index], edge]}
                                          for index in (RCX, RDX, 8, 9, RSP)}
        jump_test = verify_misrouted_jump(graph, base, digest(image), digest(symbols), entries, spans, instructions, owners, jump)
        bindings[kind] = {"pe": selected["input"], "map": selected["map"], "preferred_image_base": base,
                          "labels": entries, "function_ranges": {name: spans[entries[name]] for name in (OUTER, HELPER, WORKER)},
                          "instructions": [{**item.site, "operation": item.kind, "register": item.register, "width": item.width,
                                            "operands": item.operands} for item in instructions.values()],
                          "call_continuations": {f"{rva:#x}": instructions[rva].next_rva for rva in sorted(expected_calls)},
                          "public_input_edges": public_input_edges,
                          "alternate_leaf": {"begin_rva": entries[ALTERNATE], "end_rva": alternate_code[-1].next_rva,
                                             "runtime_function_record": None, "jump_rva": jump_rva,
                                             "jump_source_edge_id": jump, "target_rva": entries[OUTER]},
                          "changed_jump_test": jump_test,
                          "header_input_edges": header_predecessors,
                          "header_phi_values": {str(index): graph.blocks[cut][3][index] for index in (*LIVE, RSP)},
                          "ssa_mutations": {change: result[1] for change, result in mutations.items()},
                          "blocks": len(graph.blocks), "edges": len(graph.edges), "phis": len(graph.phis),
                          "effects": len(graph.effects), "source_graph": path.name, "source_graph_sha256": digest(path),
                          "source_graph_stderr": stderr.name, "source_graph_argv": command, "source_graph_exit_code": result.returncode}
    return checks, {"original_member": OUTER, "public_entries": [OUTER, ALTERNATE],
                    "build_sha256": digest(build_path), "manifest_sha256": digest(manifest),
                    "replay_sha256": digest(replay), "bindings": bindings}, images


def concrete_iteration(a, b, n, mode, change):
    if (a + n) & 1:
        if not mode & 2:
            b = ((b + 2 * a + 7) ^ n) & U32
    else:
        a = (a + 2 * b + 3) & U32
        a = ((a << 3) | (a >> 29)) & U32
    value = (((a ^ b) + 16) & U32) ^ 0x141
    if mode & 1:
        b ^= value
    else:
        a = (a + value) & U32
    exchanged = (a, a) if change == "swap-value" else (b, a)
    early = bool(mode & 4)
    remaining = n if early else n - 1
    loops = not early and bool(n if change == "old-count" else remaining)
    return {"a_after": exchanged[0], "b_after": exchanged[1], "n_after": remaining,
            "next": "early-return" if early else "backedge" if loops else "normal-return",
            "packed": None if loops else (exchanged[0] << 32) | exchanged[1]}


def record(output, identity, images, rows, recursion):
    passed = recursion["status"] == "pass" and all(row["result"] == row["expected"] for row in rows)
    counterexamples = []
    dll = ctypes.CDLL(str(images["dll"]))
    exports = {name: getattr(dll, name) for name in (OUTER, ALTERNATE)}
    for procedure in exports.values():
        procedure.argtypes, procedure.restype = (ctypes.c_uint32,) * 4, ctypes.c_uint64
    for row in rows:
        identifier = row["obligation"]
        if "-mutation-" not in identifier or row["result"] != "sat" or not row.get("witness_ref"):
            continue
        kind, change = identifier.removeprefix(PREFIX).split("-mutation-", 1)
        raw = (output / row["witness_ref"]).read_text(encoding="utf-8")
        model = {name: int(value[2:], 16 if value.startswith("#x") else 2)
                 for name, value in re.findall(r"\((\w+)\s+(#[xb][\da-f]+)\)", raw)}
        alternate = change == "alternate-b-source"
        require(model.keys() == set(INPUTS) and model["n"] == (0 if alternate else 1), "Missing bounded control-loop witness")
        args = tuple(model[name] for name in INPUTS)
        if alternate:
            a, b, _, _ = args
            a ^= 2
            original = {"next": "zero-return", "packed": (a << 32) | (b ^ 4)}
            changed = {"next": "zero-return", "packed": (a << 32) | (a ^ 4)}
        else:
            original = concrete_iteration(*args, None)
            changed = concrete_iteration(*args, change)
        if kind == "dll":
            export = ALTERNATE if alternate else OUTER
            observed = exports[export](*args)
            execution = {"export": export, "argv": args, "result": observed}
        else:
            command = [str(images["exe"]), "control", "1" if alternate else "0", *map(str, args)]
            run = subprocess.run(command, cwd=images["exe"].parent, text=True, capture_output=True, timeout=15)
            require(run.returncode == 0 and not run.stderr, "Original CPU counterexample execution failed")
            observed = int(json.loads(run.stdout)["returned"], 16)
            execution = {"argv": command, "exit_code": run.returncode, "stdout": run.stdout, "result": observed}
        require(original["packed"] == control_model((int(alternate), *args))[0] == observed and
                (original["next"] != changed["next"] if change == "old-count" else original["packed"] != changed["packed"]),
                "Control-loop counterexample did not concretely replay")
        mutation = identity["bindings"][kind]["ssa_mutations"][change]
        counterexamples.append({"obligation": identifier, "mutated_source_input": mutation, "input": model,
                                "original_step": original, "one_changed_step": changed,
                                "original_native_execution": execution, "witness_ref": row["witness_ref"]})
    domain = {
        "entries": "The primary entry uses the caller's original low 32-bit inputs. The actual alternate leaf "
                   "zero-extends a XOR 2 and b XOR 4, then jumps into the same primary prologue without changing RSP. "
                   "The checked primary Phi accepts its external call and that precise original alternate edge. "
                   "Both inputs satisfy the same loop-header, progress, early-exit and packed-return obligations.",
        "induction": "Arbitrary defined unsigned 32-bit a, b, count and mode at the original header. "
                     "A normal edge back to that header strictly decreases the unsigned count. "
                     "Zero count has no body iteration or helper call. Mode bit 2 returns after the first completed iteration.",
        "projection": "All GPR and defined ZF in each local instruction miter. Entry, header and return properties project "
                      "R12-R15, RSP, the saved qwords and the packed RAX result.",
        "continuations": "The actual A/B calls write distinct 64-bit fall-throughs, and the helper's private worker call has "
                         "its own lower slot. The recursive summary is reused only for identical original instructions, "
                         "with depth 2 and its documented stack preconditions.",
        "resources": "Ordinary aligned Win64 entry, contiguous readable/writable stack and disjoint mapped code, "
                     "known caller and private return qwords, no memory faults or asynchronous modifications.",
        "limits": "The result is a recurrence for the two fixed original FixtureControl public entries and their private helpers. "
                  "Other functions, unmodeled flags, faulting executions and protected products are outside this claim.",
        "counterexamples": "Change one source-model operand for the backedge, exchange, or alternate input per query. "
                           "The binder also rejects moving the alternate edge past the true shared prologue. Run the same model input "
                           "through the unmodified working EXE/DLL and replay the original and changed iteration offline.",
    }
    report = {**identity, "status": "pass" if passed and len(counterexamples) == 6 else "fail",
              "domain": domain, "recursion_input": recursion, "obligations": rows, "counterexamples": counterexamples}
    path = output / "control-loop-proof.json"
    path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return {"status": report["status"], "file": path.name, "sha256": digest(path),
            "obligations": len(rows), "concrete_counterexamples": len(counterexamples)}
