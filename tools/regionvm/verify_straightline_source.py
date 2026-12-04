"""Prove straight-line AMD64 source observations against their original PE."""

import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import tempfile
from dataclasses import dataclass
from itertools import zip_longest
from pathlib import Path


HERE = Path(__file__).resolve().parent
REGISTERS = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
             "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
ARRAY = "(Array (_ BitVec 64) (_ BitVec 8))"
SCALAR_WIDTHS = (8, 16, 32, 64)
BITWISE = {"add": "bvadd", "sub": "bvsub", "and": "bvand", "or": "bvor", "xor": "bvxor"}


class Unsupported(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise Unsupported(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def load(path):
    data = path.read_bytes()
    return json.loads(data), digest(data)


def publish(path, data):
    file = tempfile.NamedTemporaryFile(dir=path.parent, prefix=".proof-", suffix=".tmp", delete=False)
    temporary = Path(file.name)
    try:
        with file:
            file.write(data)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def indexed(rows, field):
    by_key = {row[field]: row for row in rows}
    require(len(by_key) == len(rows), f"Repeated {field}")
    return by_key


def at(rows, index):
    require(type(index) is int and 0 <= index < len(rows), f"Invalid source report ID {index}")
    return rows[index]


class OriginalImage:
    def __init__(self, image):
        self.image = image
        require(image[:2] == b"MZ", "Missing PE DOS header")
        offset, = struct.unpack_from("<I", image, 0x3c)
        require(image[offset:offset + 4] == b"PE\0\0", "Missing PE header")
        machine, count, _, _, _, optional_size, _ = struct.unpack_from("<HHIIIHH", image, offset + 4)
        optional = offset + 24
        require(machine == 0x8664 and image[optional:optional + 2] == b"\x0b\x02", "Expected an AMD64 PE32+ image")
        self.sections = []
        for index in range(count):
            header = optional + optional_size + index * 40
            virtual_size, address, file_size, pointer = struct.unpack_from("<IIII", image, header + 8)
            characteristics, = struct.unpack_from("<I", image, header + 36)
            if characteristics & 0x20000000:
                self.sections.append((address, min(virtual_size, file_size), pointer))

    def instruction(self, row):
        rva = row["rva"]
        expected = bytes.fromhex(row["bytes"])
        require(not any(operand["relocated"] for operand in row["operands"]),
                f"A relocated source operand at RVA {rva:#x} is outside the proof domain")
        offsets = [pointer + rva - address for address, size, pointer in self.sections
                   if address <= rva and rva + len(expected) <= address + size]
        require(0 < len(expected) <= 15 and offsets == [row["file_offset"]],
                f"RVA {rva:#x} does not identify one original executable byte range")
        start = offsets[0]
        data = self.image[start:start + len(expected)]
        require(data == expected, f"Original PE bytes differ at RVA {rva:#x}")
        return data


@dataclass(frozen=True)
class Term:
    bits: int
    text: str
    constant: int | None = None


def literal(bits, value):
    value %= 1 << bits
    return Term(bits, f"(_ bv{value} {bits})", value)


def extract(value, offset, bits):
    require(0 <= offset and 0 < bits <= value.bits - offset, "Invalid bit-vector slice")
    if offset == 0 and bits == value.bits:
        return value
    return Term(bits, f"((_ extract {offset + bits - 1} {offset}) {value.text})")


def extend(value, bits, signed=False):
    require(value.bits <= bits, "Invalid bit-vector extension")
    if bits == value.bits:
        return value
    operation = "sign_extend" if signed else "zero_extend"
    return Term(bits, f"((_ {operation} {bits - value.bits}) {value.text})")


def binary(operation, a, b):
    require(a.bits == b.bits, "Incompatible bit-vector operands")
    return Term(a.bits, f"({operation} {a.text} {b.text})")


def shift_left_constant(value, count):
    return binary("bvmul", value, literal(value.bits, 1 << count))


def concatenate(high, low):
    return Term(high.bits + low.bits, f"(concat {high.text} {low.text})")


def insert(word, offset, value):
    high_start = offset + value.bits
    require(0 <= offset and high_start <= word.bits, "Invalid bit-vector insertion")
    low = concatenate(value, extract(word, 0, offset)) if offset else value
    return concatenate(extract(word, high_start, word.bits - high_start), low) if high_start < word.bits else low


def byte_address(address, offset):
    return binary("bvadd", address, literal(64, offset))


def select_byte(memory, address):
    return Term(8, f"(select {memory} {address.text})")


def definition(key, expression, sort):
    return f"(define-fun {key} () {sort} {expression})"


class Formula:
    def __init__(self):
        self.lines = ["(set-logic QF_AUFBV)", "(set-option :produce-models true)",
                      "(set-option :smt.random_seed 0)", "(set-option :sat.random_seed 0)",
                      "(set-option :timeout 10000)", f"(declare-const initial_memory {ARRAY})"]
        self.registers = [Term(64, register) for register in REGISTERS]
        self.image_base = Term(64, "image_base")
        self.lines.extend(f"(declare-const {value.text} (_ BitVec 64))"
                          for value in [*self.registers, self.image_base])

    def name(self, key, expression, sort):
        self.lines.append(definition(key, expression, sort))
        return key

    def word(self, key, value):
        name = self.name(key, value.text, f"(_ BitVec {value.bits})")
        return Term(value.bits, name, value.constant)


@dataclass(frozen=True)
class Event:
    rva: int
    fault_rva: int
    writes: bool
    address: Term
    value: Term
    memory_before: str


class State:
    def __init__(self, formula, side):
        self.formula = formula
        self.side = side
        self.registers = formula.registers.copy()
        self.memory = "initial_memory"
        self.accesses = []
        self.stores = []
        self.fault_errors = []
        self.return_load = None
        self.result = None

    def store(self, rva, address, value, fault_rva):
        require(address.bits == 64 and value.bits in SCALAR_WIDTHS, "Unsupported store width or address")
        index = len(self.stores)
        address = self.formula.word(f"{self.side}_store_{index}_address", address)
        value = self.formula.word(f"{self.side}_store_{index}_value", value)
        event = Event(rva, fault_rva, True, address, value, self.memory)
        self.accesses.append(event)
        self.stores.append(event)
        written = self.memory
        for byte in range(value.bits // 8):
            location = byte_address(address, byte).text
            written = f"(store {written} {location} {extract(value, byte * 8, 8).text})"
        self.memory = self.formula.name(f"{self.side}_memory_{index}", written, ARRAY)

    def read(self, rva, address, width, fault_rva, is_return=False):
        require(address.bits == 64 and width in SCALAR_WIDTHS, "Unsupported load width or address")
        require(not is_return or (self.return_load is None and width == 64), "Invalid RET read")
        name = "ret" if is_return else f"load_{len(self.accesses)}"
        address = self.formula.word(f"{self.side}_{name}_address", address)
        value = select_byte(self.memory, address)
        for byte in range(1, width // 8):
            value = concatenate(select_byte(self.memory, byte_address(address, byte)), value)
        value = self.formula.word(f"{self.side}_{name}_loaded", value)
        event = Event(rva, fault_rva, False, address, value, self.memory)
        self.accesses.append(event)
        if is_return:
            self.return_load = event
        return value


def signed(data):
    return int.from_bytes(data, "little", signed=True)


def register_part(index, width, rex):
    if width == 8 and not rex and index >= 4:
        return index - 4, 8
    return index, 0


def native_read(registers, index, width, rex):
    index, offset = register_part(index, width, rex)
    return extract(registers[index], offset, width)


def native_write(state, rva, index, value, rex):
    index, offset = register_part(index, value.bits, rex)
    whole = extend(value, 64) if value.bits >= 32 else insert(state.registers[index], offset, value)
    state.registers[index] = state.formula.word(f"native_{rva:x}_gpr", whole)


def native_address(body, rex, width, state, next_rva):
    mode, base = body[0] >> 6, body[0] & 7
    if mode == 0 and base == 5:
        require(width == 64, "Unsupported instruction-pointer-relative addressing with 32-bit address size")
        require(len(body) >= 5, "Invalid RIP-relative displacement encoding")
        target_rva = next_rva + signed(body[1:5])
        return binary("bvadd", state.formula.image_base, literal(64, target_rva)), 5

    registers = state.registers
    length, index = 1, None
    if base == 4:
        require(len(body) >= 2, "Missing SIB byte")
        sib = body[1]
        base, index_field = sib & 7, (sib >> 3) & 7
        if index_field != 4 or rex & 2:
            index = extract(registers[index_field | ((rex & 2) << 2)], 0, width)
            index = shift_left_constant(index, sib >> 6)
        length += 1
    no_base = mode == 0 and base == 5
    require(not no_base or index is not None, "Only GPR-relative memory operands are supported")
    end = length + (4 if no_base else (0, 1, 4)[mode])
    require(len(body) >= end, "Invalid memory displacement encoding")
    address = literal(width, signed(body[length:end]))
    if not no_base:
        address = binary("bvadd", address, extract(registers[base | ((rex & 1) << 3)], 0, width))
    if index is not None:
        address = binary("bvadd", address, index)
    return extend(address, 64), end


def native_move(opcode, body, width, address_width, rex, rva, next_rva, state):
    require(body, "Missing MOV ModR/M byte")
    modrm = body[0]
    field = (modrm >> 3) & 7
    reg, rm = field | ((rex & 4) << 1), (modrm & 7) | ((rex & 1) << 3)
    address, end = (None, 1) if modrm >> 6 == 3 else native_address(body, rex, address_width, state, next_rva)
    if opcode in (0xc6, 0xc7):
        width = 8 if opcode == 0xc6 else width
        immediate_bytes = min(width, 32) // 8
        require(field == 0 and len(body) == end + immediate_bytes, "Invalid MOV immediate encoding")
        value = literal(width, signed(body[end:]))
    else:
        require(len(body) == end, "Invalid MOV operand encoding")
        if opcode in (0x8a, 0x8b, 0x0fb6, 0x0fb7):
            read_width = {0x8a: 8, 0x0fb6: 8, 0x0fb7: 16}.get(opcode, width)
            dest_width = 8 if opcode == 0x8a else width
            require(opcode != 0x0fb7 or width > 16, "Unsupported MOVZX destination width")
            if address is None:
                value = native_read(state.registers, rm, read_width, rex)
            else:
                value = state.read(rva, address, read_width, rva)
            native_write(state, rva, reg, extend(value, dest_width), rex)
            return
        width = 8 if opcode == 0x88 else width
        value = native_read(state.registers, reg, width, rex)
    if address is None:
        native_write(state, rva, rm, value, rex)
    else:
        state.store(rva, address, value, rva)


def native_step(data, rva, state):
    """Interpret a restricted set of x64 encodings directly from PE bytes."""
    if data == b"\xc3":
        target = state.read(rva, state.registers[4], 64, rva, is_return=True)
        state.result = (state.registers[0], target)
        return
    next_rva = rva + len(data)
    prefixes = set()
    while data and data[0] in (0x66, 0x67):
        require(data[0] not in prefixes, "Repeated x64 size prefix")
        prefixes.add(data[0])
        data = data[1:]
    rex = data[0] if data and 0x40 <= data[0] <= 0x4f else 0
    data = data[bool(rex):]
    require(data, "Missing x64 opcode")
    opcode, body = data[0], data[1:]
    if opcode == 0x0f:
        require(body, "Missing two-byte x64 opcode")
        opcode, body = 0x0f00 | body[0], body[1:]
    width = 64 if rex & 8 else (16 if 0x66 in prefixes else 32)
    address_width = 32 if 0x67 in prefixes else 64
    if opcode in (0x88, 0x89, 0x8a, 0x8b, 0xc6, 0xc7, 0x0fb6, 0x0fb7):
        native_move(opcode, body, width, address_width, rex, rva, next_rva, state)
        return
    registers = state.registers
    read = lambda index: extract(registers[index], 0, width)
    accumulator = {0x05: "add", 0x0d: "or", 0x25: "and", 0x2d: "sub", 0x35: "xor"}
    groups = {0: "add", 1: "or", 4: "and", 5: "sub", 6: "xor"}
    immediate_bytes = min(width, 32) // 8
    if opcode in accumulator:
        require(len(body) == immediate_bytes, "Invalid accumulator immediate encoding")
        destination = 0
        result = binary(BITWISE[accumulator[opcode]], read(0), literal(width, signed(body)))
    else:
        require(opcode in (0x81, 0x83) and body, f"Unsupported machine opcode {opcode:#x}")
        modrm = body[0]
        mode, field, base = modrm >> 6, (modrm >> 3) & 7, modrm & 7
        rm = base | ((rex & 1) << 3)
        require(mode == 3, "Unsupported memory operand")
        require(field in groups and len(body) == 1 + (immediate_bytes if opcode == 0x81 else 1),
                "Unsupported arithmetic encoding")
        destination = rm
        result = binary(BITWISE[groups[field]], read(rm), literal(width, signed(body[1:])))
    native_write(state, rva, destination, result, rex)


def ssa_expression(node, arguments, image_base):
    operation, bits, immediate = node["operation"], node["bits"], int(node["immediate"])
    if operation == 4 and not arguments:
        return literal(bits, immediate)
    if operation == 6:
        require(bits == 64 and not arguments and 0 <= immediate < 1 << 64, "Invalid SSA image address")
        return binary("bvadd", image_base, literal(64, immediate))
    if operation == 7 and len(arguments) == 1:
        return extract(arguments[0], immediate, bits)
    if operation == 8 and len(arguments) == 2:
        return insert(arguments[0], immediate, arguments[1])
    if operation in (9, 10) and len(arguments) == 1:
        return extend(arguments[0], bits, operation == 10)
    if operation == 16 and len(arguments) == 1:
        return Term(bits, f"(bvnot {arguments[0].text})")
    if operation == 17 and len(arguments) == 2:
        return binary("bvmul", *arguments)
    if operation == 21:
        count_bits = 6 if bits == 64 else 5
        require(len(arguments) == 2 and arguments[0].bits == bits and arguments[1].bits >= count_bits,
                "Invalid SSA left shift")
        value, count = arguments
        if count.constant is not None:
            return shift_left_constant(value, count.constant & ((1 << count_bits) - 1))
        width = max(bits, count_bits)
        count = extend(extract(count, 0, count_bits), width)
        return extract(binary("bvshl", extend(value, width), count), 0, bits)
    operations = {11: "add", 12: "sub", 13: "and", 14: "or", 15: "xor"}
    if operation in operations and len(arguments) in (2, 3):
        result = binary(BITWISE[operations[operation]], *arguments[:2])
        if len(arguments) == 3:
            require(operation in (11, 12) and arguments[2].bits == 1, "Invalid arithmetic carry")
            result = binary(BITWISE[operations[operation]], result, extend(arguments[2], bits))
        return result
    raise Unsupported(f"Unsupported SSA operation {operation} on the interface dependency path")


class SourceBlock:
    def __init__(self, region, block, incoming, predecessor, state, prove_faults):
        self.region = region
        self.block = block
        self.rva = block["rva"]
        self.id = block["id"]
        self.state = state
        self.prove_faults = prove_faults
        self.scheduled = set(block["values"])
        self.known = {}
        self.phis = indexed(block["phis"], "id")
        self.edges = {edge: at(region["edges"], edge) for edge in block["outgoing"]}
        require(all(edge["id"] == index and edge["from_block"] == self.id for index, edge in self.edges.items()),
                "An SSA edge belongs to a different block")
        input_registers = block["input"]["registers"]
        require(len(set(input_registers)) == len(REGISTERS), "Wrong number of distinct SSA GPR inputs")
        for key, prior, value in zip(input_registers, predecessor["registers"], state.registers, strict=True):
            self.bind(key, prior, incoming, 64)
            self.known[key] = value
        self.token = block["input"]["token"]
        self.bind(self.token, predecessor["token"], incoming, 0)

    def bind(self, key, prior, incoming, bits):
        node = at(self.region["values"], key)
        require(node["operation"] == 1 and node["block"] == self.id and node["bits"] == bits and
                node["kind"] == (0 if bits else 1), "Invalid SSA input port")
        alternatives = indexed(self.phis[key]["incoming"], "edge")
        require(alternatives[incoming]["value"] == prior, "SSA input port does not consume the predecessor port")

    def value(self, key, before):
        node = at(self.region["values"], key)
        require(node["block"] == self.id and node["kind"] == 0 and 1 <= node["bits"] <= 64,
                "The SSA expression is not a scalar in the current block")
        if node["operation"] != 1:
            require(0 <= node["position"] < before, "An SSA operand was used before it became available")
        if key in self.known:
            return self.known[key]
        require(key in self.scheduled, "An observed SSA scalar is absent from the execution schedule")
        arguments = [self.value(operand, node["position"]) for operand in node["operands"]]
        value = ssa_expression(node, arguments, self.state.formula.image_base)
        require(value.bits == node["bits"], "SSA expression result has the wrong width")
        self.known[key] = self.state.formula.word(f"ssa_{key}", value)
        return self.known[key]

    def effect_token(self, key, position):
        token = at(self.region["values"], key)
        require(token["operation"] == 3 and token["kind"] == 1 and token["bits"] == 0 and
                token["block"] == self.id and token["position"] == position and not token["operands"],
                "Invalid SSA effect outcome token")

    def fault_origin(self, effect, outcome, edge, fault_exit, normal_token):
        position = effect["position"]
        token = outcome["token"]
        self.effect_token(token, position + 1)
        require(effect["substep"] == position and edge["to_position"] == 0 and token != normal_token and
                not outcome["results"] and fault_exit["destination"] is None and fault_exit["substep"] == position and
                fault_exit["unwind_rva"] == self.block["unwind_rva"] == effect["unwind_rva"] and
                fault_exit["state"] == {**self.block["input"], "token": token},
                "Invalid SSA memory fault outcome or terminal state")
        rva = fault_exit["rva"]
        require(type(rva) is int and 0 <= rva < 1 << 32, "Invalid SSA memory fault exit RVA")
        return rva

    def effect(self, index, last_position, is_return):
        effect = at(self.region["effects"], index)
        position = effect["position"]
        require(effect["id"] == index and effect["rva"] == self.rva and effect["block"] == self.id and
                last_position < position and effect["input_token"] == self.token, "Invalid SSA effect origin, order or token")
        kind, width = effect["kind"], effect["width"]
        require(kind in ("store", "load"), "Unsupported SSA memory effect")
        write = kind == "store"
        require(width in SCALAR_WIDTHS and effect["ordering"] == 0 and
                effect["writes_memory"] == write and effect["reads_memory"] != write and
                effect["requires_write_access"] == write and effect["required_alignment"] == 1 and
                effect["may_fault"] and effect["fault_kind"] == 1 and not effect["may_reenter"] and
                not effect["conditional_byte_replacement"], "Unsupported SSA effect contract")
        outcomes = indexed(effect["outcomes"], "kind")
        require(set(outcomes) == {0, 1} and all(row["condition"] is None for row in outcomes.values()),
                "Conditional or unresolved SSA memory outcome")
        normal, fault = (self.edges.pop(outcomes[kind]["edge"]) for kind in (0, 1))
        fault_exit = at(self.region["exits"], fault["to_exit"])
        require(all(edge["effect"] == index and edge["from_position"] == position and edge["guard"] is None
                    for edge in (normal, fault)) and normal["role"] == 6 and normal["to_block"] == self.id and
                normal["to_position"] == position + 1 and normal["to_exit"] is None and fault["role"] == 7 and
                fault["to_block"] is None and fault_exit["kind"] == 1,
                "Unsupported SSA memory continuation")
        normal_token = outcomes[0]["token"]
        self.effect_token(normal_token, position)
        fault_rva = None
        if self.prove_faults:
            try:
                fault_rva = self.fault_origin(effect, outcomes[1], fault, fault_exit, normal_token)
            except (KeyError, IndexError, TypeError, ValueError) as error:
                self.state.fault_errors.append(f"At original RVA {self.rva:#x}: {error}")
        address = self.value(effect["address"], position)
        if write:
            argument, = effect["arguments"]
            value = self.value(argument, position)
            require(value.bits == width and not outcomes[0]["results"], "Invalid SSA store value")
            self.state.store(effect["rva"], address, value, fault_rva)
        else:
            result, = outcomes[0]["results"]
            definition = at(self.region["values"], result)
            require(not effect["arguments"] and definition["operation"] == 2 and definition["block"] == self.id and
                    definition["position"] == position and definition["bits"] == width and definition["kind"] == 0 and
                    not definition["operands"] and result not in self.known,
                    "Invalid SSA load")
            self.known[result] = self.state.read(effect["rva"], address, width, fault_rva, is_return)
        self.token = normal_token
        return position

    def finish(self, is_return):
        scheduled = [at(self.region["values"], key) for key in self.block["values"]]
        values = [node["position"] for node in scheduled]
        require(all(node["block"] == self.id for node in scheduled) and values == sorted(values),
                "SSA values are out of schedule order or belong to a different block")
        # DivideQuotient and DivideRemainder can fail even when their results are unused.
        require(all(node["operation"] not in (29, 30) for node in scheduled),
                "Unsupported scheduled SSA division quotient or remainder")
        positions = values + [at(self.region["effects"], key)["position"] for key in self.block["effects"]]
        require(len(set(positions)) == len(positions), "Repeated SSA schedule position")
        previous = -1
        for index in self.block["effects"]:
            previous = self.effect(index, previous, is_return)
        edge, = self.edges.values()
        before = edge["from_position"]
        require(not positions or before > max(positions), "SSA terminator precedes its schedule")
        output = self.block["output"]
        require(output["token"] == self.token and edge["effect"] is None, "SSA terminator drops the preceding effects")
        if is_return:
            require(edge["role"] == 8 and edge["to_block"] is None and self.state.return_load is not None,
                    "The original RET has no modeled public SSA return")
            exit_state = at(self.region["exits"], edge["to_exit"])
            require(exit_state["kind"] == 0 and exit_state["rva"] == self.rva and exit_state["state"]["token"] == self.token,
                    "Invalid public SSA return")
            self.state.result = (self.value(exit_state["state"]["registers"][0], before),
                                 self.value(exit_state["destination"], before))
            guard = edge["guard"]
            guard = literal(1, 1) if guard is None else self.value(guard, before)
            require(guard.bits == 1, "The SSA return guard is not one bit")
            return edge, guard
        require(edge["role"] == 1 and edge["to_exit"] is None and edge["to_position"] == 0 and edge["guard"] is None,
                "The SSA block does not have one unguarded fallthrough")
        registers = [self.value(key, before) for key in output["registers"]]
        require(len(registers) == len(REGISTERS) and all(value.bits == 64 for value in registers),
                "Invalid SSA GPR output state")
        self.state.registers = registers
        return edge, None


def source_entry(region, row, block):
    edge = at(region["edges"], row["edge"])
    require(edge["id"] == row["edge"] and edge["role"] == 0 and edge["from_block"] is None and
            edge["to_block"] == block["id"] and edge["to_position"] == 0 and edge["guard"] is None and
            edge["effect"] is None and edge["to_exit"] is None, "Invalid SSA public entry edge")
    state = row["state"]
    require(len(set(state["registers"])) == len(REGISTERS), "Invalid SSA public GPR entry ports")
    for key, bits in [(reg, 64) for reg in state["registers"]] + [(state["token"], 0)]:
        node = at(region["values"], key)
        require(node["operation"] == 0 and node["kind"] == (0 if bits else 1) and
                node["bits"] == bits and node["block"] is None, "Invalid SSA public entry state")
    return state


def compose(region, entry, blocks, instructions, original_edges, prove_faults):
    formula = Formula()
    native, ssa = State(formula, "native"), State(formula, "ssa")
    rva = entry["rva"]
    source = source_entry(region, entry, blocks[rva])
    incoming = entry["edge"]
    path = []
    while True:
        require(not path or path[-1] < rva, "The entry does not describe a straight-line path")
        path.append(rva)
        block = blocks[rva]
        data = instructions[rva]
        try:
            native_step(data, rva, native)
            is_return = native.result is not None
            next_rva = None if is_return else rva + len(data)
            expected = "return" if is_return else "fallthrough"
            require(original_edges.get(rva) == [(expected, next_rva)], "Unsupported original control transfer")
            edge, guard = SourceBlock(region, block, incoming, source, ssa, prove_faults).finish(is_return)
            if is_return:
                return formula, native, ssa, guard, path
            require(next_rva in blocks and edge["to_block"] == blocks[next_rva]["id"],
                    "The SSA successor differs from the original fallthrough")
        except Unsupported as error:
            raise Unsupported(f"At original RVA {rva:#x}: {error}") from error
        source, incoming, rva = block["output"], edge["id"], next_rva


def request_comparisons(label, original, actual):
    yield f"{label}_rva", literal(32, original.rva), literal(32, actual.rva)
    yield f"{label}_width", literal(16, original.value.bits), literal(16, actual.value.bits)
    yield f"{label}_address", original.address, actual.address
    yield f"{label}_is_write", literal(1, original.writes), literal(1, actual.writes)


def event_comparisons(label, original, actual):
    yield f"{label}_count", literal(64, len(original)), literal(64, len(actual))
    for index, (expected, lifted) in enumerate(zip(original, actual)):
        prefix = f"{label}_{index}"
        yield from request_comparisons(prefix, expected, lifted)
        if expected.value.bits == lifted.value.bits:
            yield f"{prefix}_value", expected.value, lifted.value


def normal_comparisons(native, ssa, guard):
    yield from event_comparisons("write", native.stores, ssa.stores)
    yield "ret_read_address", native.return_load.address, ssa.return_load.address
    yield "ret_read_value", native.return_load.value, ssa.return_load.value
    yield "public_return_taken", literal(1, 1), guard
    yield "public_return_rax", native.result[0], ssa.result[0]
    yield "public_return_destination", native.result[1], ssa.result[1]
    yield from event_comparisons("access", native.accesses, ssa.accesses)


FIRST_FAILURE = Term(64, "first_failed_access")
MEMORY_WITNESS = Term(64, "observed_memory_address")


@dataclass(frozen=True)
class FaultSchedule:
    attempted: list
    succeeded: list
    returned: Term
    memory: str


def fault_schedule(state, return_guard):
    """Select the memory before the failed access, including every preceding successful store."""
    formula = state.formula
    attempted, succeeded = [], []
    memory = state.memory
    selector = FIRST_FAILURE.text
    no_fault = f"(= {selector} {literal(64, 0).text})"
    for ordinal, effect in enumerate(state.accesses, 1):
        index = literal(64, ordinal).text
        name = f"{state.side}_access_{ordinal}"
        attempted.append(formula.word(f"{name}_attempted",
                                      Term(1, f"(ite (or {no_fault} (bvuge {selector} {index})) #b1 #b0)")))
        succeeded.append(formula.word(f"{name}_succeeded",
                                      Term(1, f"(ite (or {no_fault} (bvugt {selector} {index})) #b1 #b0)")))
        memory = f"(ite (= {selector} {index}) {effect.memory_before} {memory})"
    memory = formula.name(f"{state.side}_terminal_memory", memory, ARRAY)
    size = literal(64, len(state.accesses)).text
    returned = formula.word(f"{state.side}_returned",
                            Term(1, f"(ite (or {no_fault} (bvugt {selector} {size})) {return_guard.text} #b0)"))
    return FaultSchedule(attempted, succeeded, returned, memory)


def fault_at(state, ordinal):
    return state.accesses[ordinal - 1] if ordinal <= len(state.accesses) else None


def selected_fault(schedule, ordinal):
    if ordinal > len(schedule.attempted):
        return literal(1, 0)
    attempted, succeeded = schedule.attempted[ordinal - 1], schedule.succeeded[ordinal - 1]
    return binary("bvand", attempted, Term(1, f"(bvnot {succeeded.text})"))


def fault_comparisons(ordinal, native, ssa, original_schedule, lifted_schedule):
    yield "fault_taken", selected_fault(original_schedule, ordinal), selected_fault(lifted_schedule, ordinal)
    yield "public_return_taken", original_schedule.returned, lifted_schedule.returned
    original, lifted = fault_at(native, ordinal), fault_at(ssa, ordinal)
    if original is not None and lifted is not None:
        yield "fault_rva", literal(32, original.fault_rva), literal(32, lifted.fault_rva)
        yield from request_comparisons("failed_request", original, lifted)
        if original.writes and lifted.writes and original.value.bits == lifted.value.bits:
            yield "failed_request_value", original.value, lifted.value
    for label, expected, actual in (
        ("attempted", original_schedule.attempted, lifted_schedule.attempted),
        ("succeeded", original_schedule.succeeded, lifted_schedule.succeeded),
    ):
        for step, (left, right) in enumerate(zip_longest(expected, actual, fillvalue=literal(1, 0)), 1):
            yield f"access_{step}_{label}", left, right
    original_prefix, lifted_prefix = native.accesses[:ordinal - 1], ssa.accesses[:ordinal - 1]
    yield from event_comparisons("committed_write", [event for event in original_prefix if event.writes],
                                 [event for event in lifted_prefix if event.writes])
    yield from event_comparisons("successful_access", original_prefix, lifted_prefix)
    yield ("committed_memory_byte", select_byte(original_schedule.memory, MEMORY_WITNESS),
           select_byte(lifted_schedule.memory, MEMORY_WITNESS))


def verify_solver(executable):
    lock, lock_digest = load(HERE / "dependencies.lock.json")
    z3 = next(row for row in lock["dependencies"] if row["name"] == "Z3")
    require(executable.name.lower() == "z3.exe", "The solver must be the pinned z3.exe")
    for file in z3["files"]:
        data = (executable.parent / Path(file["member"]).name).read_bytes()
        require(len(data) == file["bytes"] and digest(data) == file["sha256"], "Solver binaries differ from the dependency lock")
    result = subprocess.run([executable, "-version"], check=True, capture_output=True, text=True, timeout=15)
    version = result.stdout.strip()
    require(version.startswith(f"Z3 version {z3['version']} "), "Unexpected Z3 version")
    return {"version": version, "dependency_lock_sha256": lock_digest,
            "archive_sha256": z3["archive_sha256"], "files": z3["files"]}


def run_solver(executable, prefix, formula, suffix):
    program = ("\n".join(formula) + "\n").encode("ascii")
    identity = digest(program)
    path = prefix.with_name(f"{prefix.name}-{identity}{suffix}")
    publish(path, program)
    result = subprocess.run([executable, "-smt2", path], capture_output=True, text=True, timeout=25)
    require(result.returncode == 0 and not result.stderr.strip(), f"Solver error: {result.stdout.strip()} {result.stderr.strip()}")
    return path.name, identity, result.stdout.strip()


def model_reads(state, limit):
    for index, event in enumerate(state.accesses[:limit]):
        if event.writes:
            continue
        name = "ret" if event is state.return_load else f"load_{index}"
        yield event.address.text, None
        for byte in range(event.value.bits // 8):
            byte_value = select_byte("initial_memory", byte_address(event.address, byte))
            yield f"{state.side}_initial_{name}_byte_{byte}", byte_value


def solve(executable, prefix, formula, compared, model_inputs, assumption=None):
    query = formula.lines.copy()
    if assumption is not None:
        query.append(f"(assert {assumption})")
    observed = []
    for label, expected, actual in compared:
        require(expected.bits == actual.bits, f"Incomparable {label}")
        original, lifted, distinct = f"original_{label}", f"lifted_{label}", f"different_{label}"
        sort = f"(_ BitVec {expected.bits})"
        query.extend((definition(original, expected.text, sort), definition(lifted, actual.text, sort),
                      definition(distinct, f"(distinct {original} {lifted})", "Bool")))
        observed.append((label, original, lifted, distinct))
    different = " ".join(row[3] for row in observed)
    query.extend(("(check-sat)", f"(assert (or {different}))", "(check-sat)"))
    filename, identity, output = run_solver(executable, prefix, query, ".smt2")
    output = output.splitlines()
    proof = {"query": filename, "query_sha256": identity, "solver_result": output}
    if output == ["sat", "unsat"]:
        return {**proof, "status": "proved"}
    if output != ["sat", "sat"]:
        return {**proof, "status": "unproved", "reason": "Empty, unsupported or unknown proof domain"}

    evidence = [*REGISTERS, formula.image_base.text] + [key for row in observed for key in row[1:]]
    for name, value in model_inputs:
        if value is not None:
            query.append(definition(name, value.text, f"(_ BitVec {value.bits})"))
        evidence.append(name)
    filename, identity, model = run_solver(executable, prefix, query + [f"(get-value ({' '.join(evidence)}))"], ".model.smt2")
    values = dict(re.findall(r"\(([a-z][a-z0-9_]+)\s+(true|false|#x[0-9a-f]+|#b[01]+)\)", model))
    require(set(evidence) == set(values), "The solver did not return a complete counterexample")
    label, expected, actual, _ = next(row for row in observed if values[row[3]] == "true")
    return {**proof, "status": "counterexample", "model_query": filename,
            "model_query_sha256": identity, "first_difference": label,
            "original": values[expected], "lifted": values[actual], "model_values": values}


def combined_status(statuses):
    statuses = set(statuses)
    if "counterexample" in statuses:
        return "counterexample"
    return "proved" if statuses == {"proved"} else "unproved"


def fault_site(event):
    if event is not None:
        return {"rva": event.fault_rva, "request_rva": event.rva, "access": "write" if event.writes else "read",
                "width": event.value.bits}
    return None


def solve_faults(solver, prefix, formula, native, ssa, guard):
    if ssa.fault_errors:
        return {"status": "unproved", "reasons": ssa.fault_errors, "outcomes": []}
    formula.lines.extend(f"(declare-const {term.text} (_ BitVec {term.bits}))" for term in
                         (FIRST_FAILURE, MEMORY_WITNESS))
    original_schedule, lifted_schedule = fault_schedule(native, literal(1, 1)), fault_schedule(ssa, guard)
    outcomes = []
    for ordinal in range(1, max(len(native.accesses), len(ssa.accesses)) + 1):
        assumption = f"(= {FIRST_FAILURE.text} {literal(64, ordinal).text})"
        compared = fault_comparisons(ordinal, native, ssa, original_schedule, lifted_schedule)
        inputs = [(FIRST_FAILURE.text, None), (MEMORY_WITNESS.text, None),
                  ("initial_observed_memory_byte", select_byte("initial_memory", MEMORY_WITNESS))]
        inputs.extend(model_reads(native, ordinal - 1))
        inputs.extend(model_reads(ssa, ordinal - 1))
        query_prefix = prefix.with_name(f"{prefix.name}-fault-{ordinal}")
        try:
            outcome = solve(solver, query_prefix, formula, compared, inputs, assumption)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            outcome = {"status": "unproved", "reason": str(error)}
        outcomes.append({"first_failed_access": ordinal, "original_fault": fault_site(fault_at(native, ordinal)),
                         "lifted_fault": fault_site(fault_at(ssa, ordinal)), **outcome})
    return {"status": combined_status(outcome["status"] for outcome in outcomes), "outcomes": outcomes}


def prove_region(region, entries, rows, edges, image, solver, output, ordinal, proofs, prove_faults):
    require(all(block["substep"] == 0 for block in region["blocks"]),
            "Source instructions with additional execution substeps are outside the straight-line domain")
    block_rows = indexed(region["blocks"], "rva")
    block_ids = indexed(region["blocks"], "id")
    require(set(block_ids) == set(range(len(block_rows))) and set(block_rows) == set(rows) and rows,
            "The original instruction and primary SSA block domains differ or are empty")
    require(all(block["lift_attempted"] and block["member_rvas"] == rows[rva]["member_rvas"]
                for rva, block in block_rows.items()),
            "Unsupported or incorrectly owned SSA block")
    source_entries = indexed(region["entries"], "rva")
    require(set(source_entries) == set(entries) and entries and set(entries) <= set(rows),
            "The original and SSA public entry domains differ or are empty")
    require(not region["diagnostics"], "The SSA region has unresolved diagnostics")
    original_edges = {}
    for edge in edges:
        original_edges.setdefault(edge["from_rva"], []).append((edge["kind"], edge["target_rva"]))
    require(set(original_edges) == set(rows), "The original control and instruction domains differ")
    declared_effects = [index for block in block_rows.values() for index in block["effects"]]
    require(sorted(declared_effects) == list(range(len(region["effects"]))), "Incomplete SSA effect schedule")
    declared_edges = [entry["edge"] for entry in source_entries.values()]
    declared_edges += [index for block in block_rows.values() for index in block["outgoing"]]
    require(sorted(declared_edges) == list(range(len(region["edges"]))), "Incomplete SSA control schedule")
    declared_exits = [edge["to_exit"] for edge in region["edges"] if edge["to_exit"] is not None]
    require(sorted(declared_exits) == list(range(len(region["exits"]))), "Incomplete SSA exit domain")

    instructions = {rva: image.instruction(row) for rva, row in rows.items()}
    covered = set()
    for rva, public in sorted(entries.items()):
        prefix = output / f"region-{ordinal}-entry-{rva:08x}"
        try:
            formula, native, ssa, guard, chain = compose(region, source_entries[rva], block_rows, instructions,
                                                         original_edges, prove_faults)
            covered.update(chain)
            inputs = [*model_reads(native, None), *model_reads(ssa, None)]
            proof = solve(solver, prefix, formula, normal_comparisons(native, ssa, guard), inputs)
            proof["instruction_rvas"] = chain
            if prove_faults:
                faults = solve_faults(solver, prefix, formula, native, ssa, guard)
                proof["normal_status"] = proof["status"]
                proof["memory_faults"] = faults
                proof["status"] = combined_status((proof["status"], faults["status"]))
        except (KeyError, IndexError, TypeError, ValueError, RecursionError, subprocess.SubprocessError) as error:
            proof = {"status": "unproved", "reason": str(error)}
        proofs.append({"region": region["id"], "entry_rva": rva,
                       "entry_names": sorted({source["name"] for source in public["sources"] if source.get("name")}), **proof})
    require(covered == set(rows), "Public entry paths do not cover every original instruction")


def verify(args, report):
    analysis, analysis_identity = load(args.reports / "source-analysis.json")
    lift, lift_identity = load(args.reports / "source-lift.json")
    original = args.image.read_bytes()
    require(analysis["schema_version"] == lift["schema_version"] == 1 and
            analysis["scope"] == lift["scope"] == "build" and
            analysis["schema_kind"] == "regionvm-source-ownership" and lift["schema_kind"] == "regionvm-source-lift",
            "Unexpected source report schema")
    run_id = analysis["run_id"]
    require(re.fullmatch(r"[0-9a-f]{32}", run_id) and run_id == lift["run_id"] and
            analysis["input_sha256"] == lift["input_sha256"] == digest(original),
            "Source reports do not identify the same build run and original PE")
    map_identity = analysis["map_sha256"]
    require((args.map is None and map_identity is None) or
            (args.map is not None and digest(args.map.read_bytes()) == map_identity),
            "Supply the original MAP identified by source-analysis.json when one was used")
    require(analysis["accepted"] and analysis["source_analysis_complete"] and lift["complete"],
            "The normal build did not complete source ownership and lifting")
    report.update(run_id=run_id, input_sha256=analysis["input_sha256"], map_sha256=map_identity,
                  source_analysis_sha256=analysis_identity, source_lift_sha256=lift_identity)
    report["solver"] = verify_solver(args.solver)
    image = OriginalImage(original)
    regions = indexed(lift["regions"], "id")
    structural = indexed(lift["structural_verification"], "region")
    required = {row["region_id"] for row in analysis["instructions"] + analysis["public_entries"] if row["region_id"]}
    request = args.region or sorted(required)
    report["region_selection"] = {"mode": "explicit" if args.region else "all", "region_ids": request}
    require(request and len(set(request)) == len(request) and set(request) <= required, "Invalid proof region selection")
    require(set(request) <= set(regions), "The source lift omitted a requested original region")
    require(args.region or set(regions) == required, "Original and lifted region identities do not match")
    for ordinal, name in enumerate(request):
        try:
            require(structural[name]["status"] == "verified-structure", "The normal build did not verify this source structure")
            rows = indexed([row for row in analysis["instructions"] if row["region_id"] == name], "rva")
            entries = indexed([row for row in analysis["public_entries"] if row["region_id"] == name], "rva")
            edges = [row for row in analysis["edges"] if row["source_region"] == name]
            prove_region(regions[name], entries, rows, edges, image, args.solver, args.output, ordinal,
                         report["entries"], args.memory_faults)
        except (KeyError, IndexError, TypeError, ValueError) as error:
            report["unproved_regions"].append({"region": name, "reason": str(error)})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", type=Path, required=True, help="original AMD64 PE")
    parser.add_argument("--map", type=Path, help="original MAP used by the build, if any")
    parser.add_argument("--reports", type=Path, required=True, help="one normal build's source report directory")
    parser.add_argument("--region", action="append", help="region ID to prove, repeatable (default: all)")
    parser.add_argument("--solver", type=Path, required=True, help="z3.exe from tools/regionvm/dependencies.lock.json")
    parser.add_argument("--output", type=Path, required=True, help="directory for proof.json and SMT-LIB queries")
    parser.add_argument("--memory-faults", action="store_true", help="also prove every first memory access failure")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    report = {"schema_version": 1, "scope": "original-amd64-to-source-ssa-normal-interface",
              "verifier_sha256": digest(Path(__file__).read_bytes()),
              "observed": ["ordered reads and writes (instruction RVA, direction, width, address, value)",
                           "public return RAX, RET read and destination"],
              "assumptions": ["same arbitrary defined entry GPRs, 64-bit image base and initial byte memory",
                              "immutable original instruction bytes during execution",
                              "successful accesses in a sequential memory environment"],
              "outside_scope": ["concurrent, volatile and atomic accesses",
                                "non-RAX register and flag observations at the public return",
                                "Windows ABI and eventual native destination dispatch", "protected candidate and product behavior"],
              "entries": [], "unproved_regions": []}
    if args.memory_faults:
        report["scope"] = "original-amd64-to-source-ssa-memory-interface"
        report["observed"].append("first failed memory request and original fault RVA, preceding accesses and committed bytes")
        report["assumptions"][-1] = "shared sequential environment selects all successes or one first failed access"
        report["outside_scope"].extend(("OS fault-address details, exception delivery and unwind",
                                        "register and flag observations at a fault"))
    else:
        report["outside_scope"].append("memory fault and exception behavior")
    try:
        verify(args, report)
    except (OSError, KeyError, IndexError, TypeError, ValueError, struct.error, subprocess.SubprocessError) as error:
        report["reason"] = str(error)
    statuses = {row["status"] for row in report["entries"]}
    if "counterexample" in statuses:
        status, code = "counterexample", 1
    elif statuses == {"proved"} and not report["unproved_regions"] and "reason" not in report:
        status, code = "proved", 0
    else:
        status, code = "unproved", 2
    report["status"] = status
    path = args.output / "proof.json"
    publish(path, (json.dumps(report, indent=2) + "\n").encode("utf-8"))
    print(f"{status} {path}")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
