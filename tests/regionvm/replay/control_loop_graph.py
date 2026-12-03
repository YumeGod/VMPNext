"""Bind the original counted-loop instructions, stack effects and source edges."""

from dataclasses import dataclass
import re

from recursion_graph import (CALL, DIRECT, ENTRY, EXIT, INVALID, NOT_TAKEN, RETURN, RAX, RCX, RDX, RSP, TAKEN, UNBOUND, ZF,
                             PeBytes, add, bv, is_zero, op, require, sub, truth, unsigned_resize, zero32)


OUTER, HELPER, WORKER = "FixtureControl", "FixtureControlHelper", "FixtureControlRecursive"
ALTERNATE = "FixtureControlAlternate"
LABELS = ("FixtureControlLoop", "FixtureControlDiamond", "FixtureControlMerge", "FixtureControlSwap",
          "FixtureControlBackedge", "FixtureControlCallA", "FixtureControlCallB", "FixtureControlRecursionCall")


@dataclass(frozen=True)
class Instruction:
    kind: str
    site: dict
    width: int
    register: int = -1
    operands: tuple = ()

    @property
    def rva(self):
        return self.site["rva"]

    @property
    def next_rva(self):
        return self.rva + len(self.site["bytes"]) // 2


def decode(pe, start, end):
    cursor = start
    rex = 0

    def take(count=1, signed=False):
        nonlocal cursor
        require(cursor + count <= end, f"Truncated native instruction at {start:#x}")
        value = int.from_bytes(pe.read(cursor, count), "little", signed=signed)
        cursor += count
        return value

    opcode = take()
    if 0x40 <= opcode <= 0x4f:
        rex, opcode = opcode, take()
    width = 64 if rex & 8 else 32
    b, x, r = (rex & 1) << 3, (rex & 2) << 2, (rex & 4) << 1
    register, operands = -1, ()
    register_forms = {0x03: "add", 0x0b: "or", 0x33: "xor", 0x85: "test", 0x8b: "mov"}
    if opcode in register_forms:
        modrm = take()
        require(modrm >> 6 == 3 and not x, f"Unsupported original register form at {start:#x}")
        kind, register, operands = register_forms[opcode], ((modrm >> 3) & 7) + r, (modrm % 8 + b,)
    elif opcode == 0x8d:
        modrm, sib = take(), take()
        require(modrm >> 6 in (0, 1) and modrm % 8 == 4 and
                ((sib >> 3) & 7, x) != (4, 0) and (modrm >> 6, sib % 8) != (0, 5),
                f"Unsupported original indexed LEA at {start:#x}")
        kind, register = "lea", ((modrm >> 3) & 7) + r
        operands = (sib % 8 + b, ((sib >> 3) & 7) + x, 1 << (sib >> 6), take(signed=True) if modrm >> 6 else 0)
    elif opcode in (0x83, 0xc1, 0xf6, 0xff):
        modrm = take()
        group = ((modrm >> 3) & 7, opcode)
        forms = {(0, 0x83): "add-immediate", (5, 0x83): "sub-immediate", (6, 0x83): "xor-immediate", (0, 0xc1): "rol",
                 (4, 0xc1): "shl", (0, 0xf6): "test-immediate", (1, 0xff): "dec"}
        require(modrm >> 6 == 3 and not (r or x) and group in forms and
                (opcode != 0xf6 or rex or modrm % 8 < 4), f"Unsupported native integer form at {start:#x}")
        kind, register = forms[group], modrm % 8 + b
        width = 8 if opcode == 0xf6 else width
        operands = () if opcode == 0xff else (take(signed=opcode == 0x83),)
    elif opcode in (0x35, 0xa8) and not rex:
        kind, register = ("xor-immediate", RAX) if opcode == 0x35 else ("test-immediate", RAX)
        width = 32 if opcode == 0x35 else 8
        operands = (take(width // 8),)
    elif 0xb8 <= opcode <= 0xbf and width == 32 and not (r or x):
        kind, register, operands = "mov-immediate", opcode - 0xb8 + b, (take(4),)
    elif 0x50 <= opcode <= 0x5f and not (r or x):
        kind, width, register = ("push" if opcode < 0x58 else "pop"), 64, opcode % 8 + b
    elif opcode in (0x74, 0x75, 0xeb, 0xe8, 0xe9) and not rex:
        kind = {0x74: "jz", 0x75: "jnz", 0xeb: "jmp", 0xe8: "call", 0xe9: "jmp"}[opcode]
        displacement = take(4 if opcode in (0xe8, 0xe9) else 1, signed=True)
        operands = (cursor + displacement,)
    elif opcode == 0xc3 and not rex:
        kind = "ret"
    else:
        raise ValueError(f"Unsupported native instruction {opcode:#x} at {start:#x}")
    return Instruction(kind, pe.witness(start, cursor - start), width, register, operands)


def decode_functions(image, symbols, *, include_alternate=False):
    pe = PeBytes(image)
    functions = (OUTER, HELPER, WORKER, ALTERNATE) if include_alternate else (OUTER, HELPER, WORKER)
    names = (*functions, *LABELS)
    entries = {}
    line = re.compile(r"^\s+[0-9a-f]+:[0-9a-f]+\s+(\w+)\s+([0-9a-f]{16})\s+(?:(f)\s+)?controls\.obj\s*$", re.I)
    for row in symbols.read_text(encoding="oem").splitlines():
        match = line.match(row)
        if match and match[1] in names:
            name = match[1]
            require(name not in entries and bool(match[3]) == (name in functions),
                    f"Ambiguous or incorrectly typed original MAP entry {name}")
            entries[name] = int(match[2], 16) - pe.image_base
    require(entries.keys() == set(names), "Missing original control MAP labels")
    spans = pe.unwind({entries[name] for name in functions})
    instructions, owners = {}, {}
    for name in functions:
        start = entries[name]
        if name == ALTERNATE:
            require(start == spans[entries[OUTER]]["end_rva"] and start not in spans,
                    "The original alternate entry is not the adjacent frameless MAP function")
            end = entries[HELPER]
        else:
            span = spans[start]
            end = span["end_rva"]
            require(span["version"] == 1 and span["flags"] == 0, f"Unsupported original function range {name}")
        require(start < end and pe.section(start, end - start)["flags"] & 0x20000000, f"Non-executable original range {name}")
        cursor = start
        while cursor < end:
            instruction = decode(pe, cursor, end)
            require(cursor not in instructions, "Overlapping original functions")
            instructions[cursor] = instruction
            owners[cursor] = start
            cursor = instruction.next_rva
        if name == ALTERNATE:
            leaf = [item for item in instructions.values() if owners[item.rva] == start]
            require([(item.kind, item.register, item.width) for item in leaf] ==
                    [("xor-immediate", RCX, 32), ("xor-immediate", RDX, 32), ("jmp", -1, 32)] and
                    leaf[-1].operands == (entries[OUTER],),
                    "The original alternate entry must map two input registers and tail-jump to the shared entry")
            if image.suffix.lower() == ".dll":
                exports = pe.exports()
                require(all(exports[name]["target_rva"] == entries[name] for name in (OUTER, ALTERNATE)),
                        "Original DLL exports differ from the two MAP entries")
        else:
            require(instruction.kind == "ret", f"Original range {name} has no terminal RET")
    require(all(rva in instructions for rva in entries.values()), "MAP label misses its original instruction boundary")
    return pe.image_base, entries, spans, instructions, owners


def native_state(instruction, inputs, loaded):
    """Bit-vector semantics for the decoded instruction, independently of SourceIR."""
    state = list(inputs)
    kind, width, register = instruction.kind, instruction.width, instruction.register
    operands = instruction.operands
    access = saved = destination = result = None

    def read(index, bits=width):
        return unsigned_resize(inputs[index], 64, bits)

    binary = {"add": "bvadd", "or": "bvor", "xor": "bvxor", "test": "bvand"}
    immediates = {"add-immediate": "bvadd", "sub-immediate": "bvsub",
                  "xor-immediate": "bvxor", "test-immediate": "bvand"}
    if kind == "mov":
        result = read(operands[0])
    elif kind == "mov-immediate":
        result = bv(operands[0], width)
    elif kind in binary:
        result = op(binary[kind], read(register), read(operands[0]))
    elif kind in immediates:
        result = op(immediates[kind], read(register), bv(operands[0], width))
    elif kind == "lea":
        base, index, scale, offset = operands
        address = add(add(read(base, 64), op("bvmul", read(index, 64), bv(scale, 64))), bv(offset, 64))
        result = unsigned_resize(address, 64, width)
    elif kind == "dec":
        result = sub(read(register), bv(1, width))
    elif kind == "rol":
        result = op(f"(_ rotate_left {operands[0] % width})", read(register))
    elif kind == "shl":
        count = operands[0] % width
        result = op("bvshl", read(register), bv(count, width))
        if count:
            state[ZF] = truth(is_zero(result, width))
    elif kind in ("call", "push"):
        state[RSP] = access = sub(inputs[RSP], bv(8, 64))
        saved = add("image_base", bv(instruction.next_rva, 64)) if kind == "call" else inputs[register]
    elif kind in ("ret", "pop"):
        access = inputs[RSP]
        state[RSP] = add(access, bv(8, 64))
        if kind == "ret":
            destination = loaded
        else:
            state[register] = loaded
    if result is not None:
        if kind not in ("mov", "mov-immediate", "lea", "shl", "rol"):
            state[ZF] = truth(is_zero(result, width))
        if kind not in ("test", "test-immediate"):
            require(width in (32, 64), "Unexpected partial-width write")
            state[register] = zero32(result) if width == 32 else result
    return tuple(state), access, saved, destination


def bind(graph, base, input_sha, map_sha, entries, spans, instructions, owners):
    require((graph.input_sha, graph.map_sha, graph.base) == (input_sha, map_sha, base),
            "Control source graph is for different PE or MAP bytes")
    original_entry = entries[OUTER]
    span = spans[original_entry]
    public_entries = {entries[name] for name in (OUTER, ALTERNATE) if name in entries}
    require(graph.entries.keys() == public_entries and set(graph.by_rva) == instructions.keys() and
            graph.spans == {original_entry: (original_entry, span["end_rva"], span["record"]["rva"], span["unwind_rva"], 0)},
            "Control source instructions or function range disagree with native decoding")
    for entry_rva, entry_edge, *entry_state in graph.entries.values():
        require(graph.edges[entry_edge] == (INVALID, 0, graph.by_rva[entry_rva], INVALID, 0, ENTRY, INVALID, INVALID),
                f"Incorrect public control-loop entry at {entry_rva:#x}")
        graph.phi(graph.by_rva[entry_rva], entry_edge, entry_state)
    continuations = {rva: [] for rva in spans}
    for instruction in instructions.values():
        if instruction.kind == "call":
            callee = instruction.operands[0]
            require(callee not in public_entries and callee in spans, "Unexpected target of the original private CALL")
            continuations[callee].append(instruction.next_rva)

    inputs, loaded = tuple(f"r{index}" for index in range(16)) + ("zf",), "loaded"
    mismatch, routing = [], {}
    for rva, instruction in instructions.items():
        identifier = graph.by_rva[rva]
        block = graph.blocks[identifier]
        require(block[:3] == (rva, instruction.site["file_offset"], instruction.site["bytes"]),
                f"Control source bytes or file offset differ at {rva:#x}")
        edges = graph.main_edges(identifier)
        actual = {(row[5], graph.blocks[row[2]][0] if row[2] != INVALID else None): edge for edge, row in edges.items()}
        require(len(actual) == len(edges), f"Duplicate original control alternative at {rva:#x}")
        kind = instruction.kind
        next_rva = instruction.next_rva
        source = graph.local(instruction, inputs, loaded, keyed_edges=True)
        native = native_state(instruction, inputs, loaded)
        expected = {(DIRECT, next_rva): "#b1"}
        if kind == "jmp":
            expected = {(DIRECT, instruction.operands[0]): "#b1"}
        elif kind in ("jz", "jnz"):
            take = "zf" if kind == "jz" else op("bvnot", "zf")
            expected = {(TAKEN, instruction.operands[0]): take, (NOT_TAKEN, next_rva): op("bvnot", take)}
        elif kind == "call":
            expected = {(CALL, instruction.operands[0]): "#b1"}
        elif kind == "ret":
            expected = {(RETURN, dest): truth(op("=", loaded, add("image_base", bv(dest, 64))))
                        for dest in continuations[owners[rva]]}
            if expected:
                guards = tuple(expected.values())
                expected[UNBOUND, None] = op("bvnot", op("bvor", *guards) if len(guards) > 1 else guards[0])
            else:
                expected[EXIT, None] = "#b1"
        require(actual.keys() == expected.keys(), f"Source successors differ from the actual instruction at {rva:#x}")
        for key, edge in actual.items():
            row = graph.edges[edge]
            require(row[4] == 0 and row[7] == INVALID and (row[2] == INVALID) != (row[3] == INVALID),
                    f"Invalid source control target at {rva:#x}")
            if row[2] != INVALID:
                graph.phi(row[2], edge, block[4])
            mismatch.append((source[1][edge], expected[key]))
        routing[rva] = actual
        pairs = list(zip(source[0], native[0], strict=True)) + list(zip(source[2:], native[1:], strict=True))
        require(all((lhs is None) == (rhs is None) for lhs, rhs in pairs), "Original stack operation differs from its source")
        mismatch.extend((lhs, rhs) for lhs, rhs in pairs if lhs is not None)
    expected_effects = sum(item.kind in ("call", "ret", "push", "pop") for item in instructions.values())
    require(sum(row[5] == ENTRY for row in graph.edges.values()) == len(public_entries) and len(graph.effects) == expected_effects,
            "Unexpected entry or memory effect")
    differences = [op("distinct", lhs, rhs) for lhs, rhs in mismatch if lhs != rhs]
    return (op("or", *differences) if differences else "false"), routing
