"""Decode original recursive instructions and bind their checked source SSA."""

from dataclasses import dataclass
from pathlib import Path
import re
import sys


sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "fixtures" / "source-ownership"))
from run_fixture import PeBytes


INVALID = 0xffffffff
RAX, RCX, RDX, RSP, ZF, TOKEN = 0, 1, 2, 4, 16, 17
ENTRY, DIRECT, TAKEN, NOT_TAKEN, CALL, RETURN, NORMAL, FAULT, EXIT = range(9)
UNBOUND = 9
MEMBER = "FixtureControlRecursive"


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def bv(value, width):
    return f"(_ bv{value & ((1 << width) - 1)} {width})"


def op(name, *arguments):
    return f"({name} {' '.join(arguments)})"


def add(a, b):
    return op("bvadd", a, b)


def sub(a, b):
    return op("bvsub", a, b)


def low32(term):
    return op("(_ extract 31 0)", term)


def zero32(term):
    return op("(_ zero_extend 32)", term)


def truth(predicate):
    return op("ite", predicate, "#b1", "#b0")


def is_zero(value, width):
    return op("=", value, bv(0, width))


def unsigned_resize(term, prior, width):
    if prior > width:
        return op(f"(_ extract {width - 1} 0)", term)
    if prior < width:
        return op(f"(_ zero_extend {width - prior})", term)
    return term


@dataclass(frozen=True)
class Instruction:
    kind: str
    site: dict
    operand: int = 0

    @property
    def rva(self):
        return self.site["rva"]

    @property
    def next_rva(self):
        return self.rva + len(bytes.fromhex(self.site["bytes"]))


# Each supported form decodes only its original architectural operand.
FORMS = (
    ("allocate", b"\x48\x83\xec", 1), ("copy-seed", b"\x8b\xc1", 0),
    ("test-depth", b"\x85\xd2", 0), ("branch-zero", b"\x74", 1),
    ("add-seed", b"\x83\xc1", 1), ("dec-depth", b"\xff\xca", 0),
    ("call", b"\xe8", 4), ("add-result", b"\x83\xc0", 1),
    ("release", b"\x48\x83\xc4", 1), ("ret", b"\xc3", 0),
)


def decode_function(image, symbols):
    pe = PeBytes(image)
    line = re.compile(rf"^\s+[0-9a-f]+:[0-9a-f]+\s+{MEMBER}\s+([0-9a-f]{{16}})\s+f\b", re.I)
    entries = [int(match[1], 16) - pe.image_base for row in symbols.read_text(encoding="oem").splitlines()
               if (match := line.match(row))]
    require(len(entries) == 1, f"The MAP must identify one {MEMBER} function")
    start = entries[0]
    span = pe.unwind({start}).get(start)
    require(span is not None and span["flags"] == 0 and span["end_rva"] > start, "Missing original normal recursive .pdata range")
    end = span["end_rva"]
    require((pe.section(start, end - start)["flags"] & 0x20000000) != 0, "Original recursive range is not executable")
    cursor = start
    instructions = {}
    for kind, prefix, width in FORMS:
        size = len(prefix) + width
        require(cursor + size <= end, f"The original {kind} lies outside its function range")
        raw = pe.read(cursor, size)
        require(raw.startswith(prefix), f"Unsupported original recursive instruction {raw.hex()} at {cursor:#x}")
        operand = int.from_bytes(raw[len(prefix):], "little", signed=True)
        if kind in ("call", "branch-zero"):
            operand += cursor + size
        instructions[kind] = Instruction(kind, pe.witness(cursor, size), operand)
        cursor += size
    require(cursor == end and instructions["call"].operand == start and
            instructions["branch-zero"].operand == instructions["release"].rva, "The native graph is not the supported self-recursion")
    frame = instructions["allocate"].operand
    require(frame >= 32 and instructions["release"].operand == frame, "Original Win64 frame allocation/release mismatch")
    return pe.image_base, span, instructions


class Graph:
    def __init__(self, text):
        head, *rows = text.splitlines()
        graph_format, self.input_sha, self.map_sha, base = head.split()
        require(graph_format in ("source-proof-v1", "source-proof-v2"), "Unknown source proof graph format")
        self.base = int(base)
        self.blocks, self.values, self.edges, self.exits, self.effects, self.outcomes, self.phis = ({} for _ in range(7))
        self.entries, self.spans = {}, {}
        for row in rows:
            tag, *parts = row.split()
            if tag == "block":
                identifier, rva, offset = map(int, parts[:3])
                state = tuple(map(int, parts[4:]))
                require(len(state) == 36 and identifier not in self.blocks, "Malformed or repeated source block")
                self.blocks[identifier] = (rva, offset, parts[3], state[:18], state[18:])
                continue
            numbers = tuple(map(int, parts))
            if tag == "entry":
                require(len(numbers) == 20 and numbers[0] not in self.entries, "Unexpected or repeated source entry")
                self.entries[numbers[0]] = numbers
            elif tag == "range":
                require(len(numbers) == 5 and numbers[0] not in self.spans, "Unexpected or repeated source proof range")
                self.spans[numbers[0]] = numbers
            elif tag in ("value", "edge", "effect", "exit"):
                group = {"value": self.values, "edge": self.edges, "effect": self.effects, "exit": self.exits}[tag]
                require(numbers[0] not in group, f"Repeated {tag} ID")
                group[numbers[0]] = numbers[1:]
            elif tag == "phi":
                block, phi, edge, value = numbers
                require((block, phi, edge) not in self.phis, "Repeated source phi input")
                self.phis[block, phi, edge] = value
            elif tag == "outcome":
                effect, kind, *outcome = numbers
                require((effect, kind) not in self.outcomes, "Repeated source effect outcome")
                self.outcomes[effect, kind] = tuple(outcome)
            else:
                raise ValueError(f"Unknown source proof record {tag}")
        self.by_rva = {block[0]: identifier for identifier, block in self.blocks.items()}
        require(self.entries and self.spans and self.spans.keys() <= self.entries.keys() and
                (len(self.entries) == 1) == (graph_format == "source-proof-v1") and
                len(self.by_rva) == len(self.blocks), "Incomplete source proof graph")

    @property
    def entry(self):
        require(len(self.entries) == 1, "The recursive proof requires one source entry")
        return next(iter(self.entries.values()))

    @property
    def span(self):
        return self.spans[self.entry[0]]

    def phi(self, identifier, edge, incoming):
        for dest, source in zip(self.blocks[identifier][3], incoming, strict=True):
            require(self.values[dest][:2] == (1, self.values[source][1]) and
                    self.phis.get((identifier, dest, edge)) == source, "Projected source phi loses an incoming state")

    def main_edges(self, identifier):
        return {edge: data for edge, data in self.edges.items() if data[0] == identifier and data[5] not in (NORMAL, FAULT)}

    def effect(self, identifier, kind):
        block = self.blocks[identifier]
        effects = [(key, value) for key, value in self.effects.items() if value[0] == identifier]
        if kind not in ("call", "ret", "push", "pop"):
            require(not effects and block[3][TOKEN] == block[4][TOKEN], "Unexpected memory effect in recursive arithmetic")
            return None
        require(len(effects) == 1, "The original stack operation requires one source memory effect")
        [(effect, (owner, position, rva, operation, width, alignment, order, reads, writes, write_access, may_fault,
                   fault_kind, address, token, *arguments))] = effects
        load = kind in ("ret", "pop")
        require(rva == block[0] and operation == int(not load) and
                (width, alignment, order, reads, writes, write_access, may_fault, fault_kind) == (64, 1, 0, load, not load, not load, 1, 1) and
                token == block[3][TOKEN] and len(arguments) == int(not load), "Source stack memory contract mismatch")
        require({key for key in self.outcomes if key[0] == effect} == {(effect, 0), (effect, 1)}, "Unexpected source memory outcomes")
        condition, next_token, normal, *values = self.outcomes[effect, 0]
        fault_condition, _, fault_edge = self.outcomes[effect, 1]
        target = self.edges[fault_edge][3]
        require(condition == fault_condition == INVALID and next_token == block[4][TOKEN] and
                len(values) == int(load) and self.edges[normal] == (owner, position, owner, INVALID, position + 1, NORMAL, INVALID, effect) and
                self.edges[fault_edge] == (owner, position, INVALID, target, 0, FAULT, INVALID, effect) and
                self.exits[target][0] == 1, "Source stack memory outcome mismatch")
        return address, (values[0] if load else None), (arguments[0] if arguments else None)

    def local(self, instruction, inputs, loaded, *, keyed_edges=False):
        identifier = self.by_rva[instruction.rva]
        block = self.blocks[identifier]
        terms = dict(zip(block[3][:TOKEN], inputs, strict=True))
        effect = self.effect(identifier, instruction.kind)
        if effect and effect[1] is not None:
            terms[effect[1]] = loaded

        def expr(value):
            if value in terms:
                return terms[value]
            operation, width, immediate, owning_block, _, *operands = self.values[value]
            require(owning_block == identifier, "Unbound cross-block source value")
            if operation in (4, 6):
                result = bv(immediate, width) if operation == 4 else add("image_base", bv(immediate, 64))
            elif operation == 7:
                result = op(f"(_ extract {immediate + width - 1} {immediate})", expr(operands[0]))
            elif operation == 9:
                prior = self.values[operands[0]][1]
                result = unsigned_resize(expr(operands[0]), prior, width)
            elif operation in (11, 12):
                left, right, *carry = operands
                operator = "bvadd" if operation == 11 else "bvsub"
                result = op(operator, expr(left), expr(right))
                if carry:
                    require(len(carry) == 1 and self.values[carry[0]][1] == 1, "Unexpected source carry operand")
                    result = op(operator, result, op(f"(_ zero_extend {width - 1})", expr(carry[0])))
            elif operation == 24:
                result = truth(op("=", *map(expr, operands)))
            elif operation == 26 and immediate & 0xff == 3:
                result = truth(is_zero(expr(operands[2]), self.values[operands[2]][1]))
            elif operation in (21, 31):
                left, count = operands
                require(width in (32, 64), "Unexpected projected shift width")
                amount = op("bvand", unsigned_resize(expr(count), self.values[count][1], width), bv(width - 1, width))
                result = op("bvshl", expr(left), amount)
                if operation == 31:
                    result = op("bvor", result, op("bvlshr", expr(left), sub(bv(width, width), amount)))
            elif operation == 27 and immediate == (21 << 8) | 3:
                original, count, shifted, incoming = operands
                width = self.values[original][1]
                require(width in (32, 64), "Unexpected projected shift flag width")
                amount = op("bvand", unsigned_resize(expr(count), self.values[count][1], width), bv(width - 1, width))
                result = op("ite", is_zero(amount, width), expr(incoming), truth(is_zero(expr(shifted), width)))
            else:
                operators = {13: "bvand", 14: "bvor", 15: "bvxor", 16: "bvnot", 17: "bvmul"}
                require(operation in operators, f"Unsupported projected source expression {operation}")
                result = op(operators[operation], *map(expr, operands))
            terms[value] = result
            return result

        state = tuple(expr(value) for value in block[4][:TOKEN])
        edges = self.main_edges(identifier)
        guards = {(edge if keyed_edges else row[5]): (expr(row[6]) if row[6] != INVALID else "#b1")
                  for edge, row in edges.items()}
        external = next((row[3] for row in edges.values() if row[5] == EXIT or (keyed_edges and row[5] == UNBOUND)), None)
        if external is not None:
            expected_exit = 4 if any(row[5] == UNBOUND for row in edges.values()) else 0
            require(self.exits[external][0] == expected_exit and self.exits[external][2:] == block[4],
                    "Incorrect original return exit")
        return state, guards, expr(effect[0]) if effect else None, expr(effect[2]) if effect and effect[2] is not None else None, (
            expr(self.exits[external][1]) if external is not None else None)


def native_local(instruction, inputs, loaded):
    state = list(inputs)
    kind, value = instruction.kind, instruction.operand
    access = saved = destination = None
    guards = {DIRECT: "#b1"}
    if kind in ("allocate", "release"):
        state[RSP] = (sub if kind == "allocate" else add)(state[RSP], bv(value, 64))
        state[ZF] = truth(is_zero(state[RSP], 64))
    elif kind == "copy-seed":
        state[RAX] = zero32(low32(state[RCX]))
    elif kind == "test-depth":
        state[ZF] = truth(is_zero(low32(state[RDX]), 32))
    elif kind == "branch-zero":
        guards = {TAKEN: state[ZF], NOT_TAKEN: op("bvnot", state[ZF])}
    elif kind in ("add-seed", "add-result", "dec-depth"):
        register = {"add-seed": RCX, "add-result": RAX, "dec-depth": RDX}[kind]
        prior = low32(state[register])
        result = sub(prior, bv(1, 32)) if kind == "dec-depth" else add(prior, bv(value, 32))
        state[register], state[ZF] = zero32(result), truth(is_zero(result, 32))
    elif kind == "call":
        state[RSP] = access = sub(state[RSP], bv(8, 64))
        saved = add("image_base", bv(instruction.next_rva, 64))
        guards = {CALL: "#b1"}
    elif kind == "ret":
        access = state[RSP]
        state[RSP] = add(access, bv(8, 64))
        destination = loaded
        # The guarded routing is checked separately against the actual CALL fall-through.
        guards = {}
    return tuple(state), guards, access, saved, destination


def bind(graph, image_identity, map_identity, pe_base, span, instructions, inputs, loaded):
    require((graph.input_sha, graph.map_sha, graph.base) == (image_identity, map_identity, pe_base), "Source graph has different PE or MAP identity")
    native_span = (span["begin_rva"], span["end_rva"], span["record"]["rva"], span["unwind_rva"], span["flags"])
    start = instructions["allocate"].rva
    require(graph.span == native_span and graph.entry[0] == start and set(graph.by_rva) == {item.rva for item in instructions.values()},
            "Source function span or instruction set differs from the original PE")
    entry_rva, entry_edge, *entry_state = graph.entry
    entry_id = graph.by_rva[entry_rva]
    require(graph.edges[entry_edge] == (INVALID, 0, entry_id, INVALID, 0, ENTRY, INVALID, INVALID), "Incorrect recursive source entry")
    graph.phi(entry_id, entry_edge, entry_state)
    mismatch = []
    continuation = instructions["call"].next_rva
    for instruction in instructions.values():
        identifier = graph.by_rva[instruction.rva]
        block = graph.blocks[identifier]
        require(block[:3] == (instruction.rva, instruction.site["file_offset"], instruction.site["bytes"]), "Source instruction bytes or offsets differ")
        edges = graph.main_edges(identifier)
        roles = {row[5]: row for row in edges.values()}
        kind = instruction.kind
        if kind == "branch-zero":
            targets = {TAKEN: graph.by_rva[instruction.operand], NOT_TAKEN: graph.by_rva[instruction.next_rva]}
        elif kind == "call":
            targets = {CALL: entry_id}
        elif kind == "ret":
            targets = {RETURN: graph.by_rva[continuation], EXIT: INVALID}
        else:
            targets = {DIRECT: graph.by_rva[instruction.next_rva]}
        require(len(edges) == len(roles) and roles.keys() == targets.keys() and all(roles[role][2] == dest for role, dest in targets.items()),
                f"Source edges differ at original {kind}")
        for edge, row in edges.items():
            require(row[4] == 0 and row[7] == INVALID, "Unexpected source control position")
            if row[2] != INVALID:
                require(row[3] == INVALID, "Source edge has both block and exit")
                graph.phi(row[2], edge, block[4])
        source = graph.local(instruction, inputs, loaded)
        machine = native_local(instruction, inputs, loaded)
        mismatch.extend(op("distinct", a, b) for a, b in zip(source[0], machine[0], strict=True) if a != b)
        native_guards = machine[1]
        if kind == "ret":
            guard = truth(op("=", loaded, add("image_base", bv(continuation, 64))))
            native_guards = {RETURN: guard, EXIT: op("bvnot", guard)}
        mismatch.extend(op("distinct", source[1][role], expected) for role, expected in native_guards.items() if source[1][role] != expected)
        for actual, expected in zip(source[2:], machine[2:], strict=True):
            require((actual is None) == (expected is None), "Source memory or return operation differs")
            if actual is not None and actual != expected:
                mismatch.append(op("distinct", actual, expected))
    require(sum(row[5] == ENTRY for row in graph.edges.values()) == 1 and len(graph.effects) == 2,
            "Unexpected recursive source entry or effects")
    return op("or", *mismatch) if mismatch else "false"
