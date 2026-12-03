"""Native effects checks for the shared Debug fixture runner."""

import ctypes as ct
import json
import re


FLAGS = {"CF": 0, "PF": 2, "AF": 4, "ZF": 6, "SF": 7, "DF": 10, "OF": 11}
LAHF_FLAGS = {"CF", "PF", "AF", "ZF", "SF"}
INPUT_FLAGS = {"CF": 1, "PF": 1, "ZF": 1, "SF": 0, "DF": 0, "OF": 0}
TRACKED_FLAG_MASK = sum(1 << position for position in FLAGS.values())
VALUE_MASK = (1 << 64) - 1
SENTINEL = 0xC0DEC0DE12345678
MAP_SITE = re.compile(r"^\s+[0-9a-f]+:[0-9a-f]+\s+(M22\w+)\s+([0-9a-f]+)\s", re.IGNORECASE)
DUMP_LINE = re.compile(r"^\s+([0-9a-f]{16}):\s+((?:[0-9a-f]{2} )+)\s*(.*)$", re.IGNORECASE)


class Observation(ct.Structure):
    _fields_ = [("value", ct.c_uint64), ("auxiliary", ct.c_uint64), ("flags", ct.c_uint64),
                ("exception_code", ct.c_uint32), ("exception_pc", ct.c_size_t),
                ("pre_flags", ct.c_uint64), ("fault_flags", ct.c_uint64)]


class PageObservation(ct.Structure):
    _fields_ = [("instruction", Observation), ("memory_after", ct.c_uint64), ("fault_address", ct.c_size_t),
                ("access", ct.c_size_t), ("fault_rax", ct.c_uint64), ("completed", ct.c_uint32), ("written_pages", ct.c_uint32)]


class MemoryShiftObservation(ct.Structure):
    _fields_ = [("page", PageObservation), ("bytes_after", ct.c_ubyte * 16)]


class SignedDivideObservation(ct.Structure):
    _fields_ = [("instruction", Observation), ("fault_rax", ct.c_uint64), ("fault_rdx", ct.c_uint64),
                ("fault_address", ct.c_size_t), ("access", ct.c_size_t), ("completed", ct.c_uint32),
                ("bytes_after", ct.c_ubyte * 16)]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def snapshot(result, expected_flags, lahf=False):
    verified = {flag: (result.flags >> FLAGS[flag]) & 1 for flag in expected_flags}
    require(verified == expected_flags, f"flags {verified} yielded different bits than {expected_flags}")
    observed = {"value": hex(result.value), "flag_snapshot": hex(result.flags), "verified_flags": verified,
                "verified_flag_mask": hex(sum(1 << FLAGS[flag] for flag in verified))}
    if lahf:
        expected = {flag: value for flag, value in expected_flags.items() if flag in LAHF_FLAGS}
        actual = {flag: (result.auxiliary >> FLAGS[flag]) & 1 for flag in expected}
        require(actual == expected, f"LAHF bits {actual} differ from {expected}")
        observed.update({"lahf_snapshot": hex(result.auxiliary), "lahf_verified_flags": actual})
    return observed


def classify_flags(value, expected):
    checked = {flag: (value >> FLAGS[flag]) & 1 for flag in expected}
    require(checked == expected, f"defined flags {checked} differ from fixture setup {expected}")
    defined = sum(1 << FLAGS[flag] for flag in expected)
    return {"value": hex(value), "tracked_mask": hex(TRACKED_FLAG_MASK), "defined_mask": hex(defined),
            "undefined_mask": hex(TRACKED_FLAG_MASK & ~defined), "defined_values": checked}


def instruction_fault_flags(result, expected):
    observed = classify_flags(result.fault_flags, expected)
    observed["windows_exception_context_rf"] = {"mask": "0x10000", "pre_instruction": (result.pre_flags >> 16) & 1,
                                                  "exception_context": (result.fault_flags >> 16) & 1}
    return observed


def output_slots(initial, result):
    final = (result.value, result.auxiliary, result.flags)
    return {"slots": ["value", "auxiliary", "flags"],
            "initial_le_bytes": b"".join(value.to_bytes(8, "little") for value in initial).hex(),
            "final_le_bytes": b"".join(value.to_bytes(8, "little") for value in final).hex()}


def bind(dll, name, *argtypes):
    method = getattr(dll, name)
    method.argtypes = argtypes
    method.restype = None
    return method


def shift_cases(contract):
    for row in contract:
        width = row["width"]
        incoming = int(row["input"], 0)
        width_mask = (1 << width) - 1
        low = incoming & width_mask
        for raw in row["raw_counts"]:
            count = raw & (63 if width == 64 else 31)
            shifted = (low << count) & width_mask
            if count == 0:
                flags = dict(INPUT_FLAGS)
            else:
                flags = {"DF": 0, "ZF": int(shifted == 0), "SF": (shifted >> (width - 1)) & 1,
                         "PF": int(bin(shifted & 255).count("1") % 2 == 0)}
                if count < width:
                    flags["CF"] = (low >> (width - count)) & 1
                if count == 1:
                    flags["OF"] = flags["SF"] ^ flags["CF"]
            value = (incoming & ~width_mask) | shifted if width < 32 else shifted
            case = {"id": f"shift{width}-{raw}", "symbol": f"M22Shift{width}",
                    "width": width, "inputs": [row["input"], hex(raw)], "masked_count": count,
                    "value": hex(value), "flags": flags}
            if count == 0 and width == 32:
                case["value_mask"] = hex(width_mask)
            yield case


def memory_shift_forms(contract):
    for operation in contract["operations"]:
        for width in contract["widths"]:
            counts = contract["raw_counts"]
            if contract["also_count_operand_width_and_width_plus_one"]:
                counts = [*counts, width, width + 1]
            yield operation, width, f"M22Memory{operation.capitalize()}{width}", list(dict.fromkeys(counts))
    for row in contract["immediate_forms"]:
        yield row["operation"], row["width"], row["symbol"], [row["raw_count"]]


def memory_shift_result(operation, width, incoming, raw_count):
    value_mask = (1 << width) - 1
    count = raw_count & (63 if width == 64 else 31)
    value = incoming & value_mask
    sign = value >> (width - 1)
    if count == 0:
        return incoming, dict(INPUT_FLAGS)
    if operation in ("rol", "ror"):
        rotation = count % width
        left = rotation if operation == "rol" else (width - rotation) % width
        result = ((value << left) | (value >> (width - left))) & value_mask
        high = result >> (width - 1)
        flags = {**INPUT_FLAGS, "CF": (result & 1) if operation == "rol" else high}
        if count == 1:
            flags["OF"] = high ^ (flags["CF"] if operation == "rol" else ((result >> (width - 2)) & 1))
        else:
            del flags["OF"]
    else:
        if operation == "shl":
            result = (value << count) & value_mask
        elif operation == "shr":
            result = value >> count
        else:
            signed = value - (1 << width) if sign else value
            result = (signed >> count) & value_mask
        high = result >> (width - 1)
        flags = {"DF": 0, "ZF": int(result == 0), "SF": high, "PF": int((result & 255).bit_count() % 2 == 0)}
        if operation == "shl" and count < width:
            flags["CF"] = (value >> (width - count)) & 1
        elif operation == "sar" or (operation == "shr" and count < width):
            flags["CF"] = (value >> (min(count, width) - 1)) & 1
        if count == 1:
            flags["OF"] = {"shl": sign ^ high, "shr": sign, "sar": 0}[operation]
    return (incoming & ~value_mask) | result, flags


def witnesses(image, map_file, disassembly, contract):
    symbols = {m[1]: int(m[2], 16) - image.image_base for line in map_file.read_text(encoding="oem").splitlines()
               if (m := MAP_SITE.match(line))}
    decoded = {int(m[1], 16) - image.image_base: (bytes.fromhex(m[2]), m[3])
               for line in disassembly.read_text(encoding="oem").splitlines() if (m := DUMP_LINE.match(line))}
    sites = {"M22DirectionSet": "std", "M22DirectionRestore": "cld", "M22DivideSite": "div",
             "M22ExchangeAddEffect": "lock xadd", "M22ExchangeEffect": "xchg", "M22CompareExchangeEffect": "lock cmpxchg",
             "M22CompareExchangeDwordEffect": "lock cmpxchg", "M22ConditionalReadEffect": "cmovne"}
    for case in contract["register_cases"]:
        sites[case["symbol"] + "Effect"] = "add" if case["symbol"].startswith("M22Add") else "mov"
    for row in contract["shift_inputs"]:
        sites[f"M22Shift{row['width']}Effect"] = "shl"
    if "memory_shifts" in contract:
        for operation, _, symbol, _ in memory_shift_forms(contract["memory_shifts"]):
            sites[symbol + "Effect"] = operation
    if "signed_divisions" in contract:
        for width in contract["signed_divisions"]["widths"]:
            for form in ("", "Memory"):
                sites[f"M22SignedDivide{form}{width}Effect"] = "idiv"
    for case in contract["store_cases"]:
        sites[case["symbol"] + "Effect"] = "mov"
    for case in contract["alias_cases"]:
        width = case["width"]
        read = "movzx" if width < 32 else "mov"
        sites.update({f"M22Alias{width}Read": read, f"M22Alias{width}Write": "mov", f"M22Alias{width}ReadAgain": read})
    records = {}
    for label, mnemonic in sites.items():
        rva = symbols[label]
        data, assembly = decoded[rva]
        require(" ".join(assembly.lower().split()).startswith(mnemonic + " ") or assembly.lower() == mnemonic,
                f"{label} disassembled to {assembly!r}, expected {mnemonic}")
        require(image.read(rva, len(data)) == data, f"linked bytes differ at {label}")
        records[label] = {**image.witness(rva, len(data)), "disassembly": assembly, "mnemonic": mnemonic}
    return records


def observe_page_cases(library, cases, sites):
    operations = {"M22CompareExchangeDword": 0, "M22CompareExchange": 1, "M22ConditionalRead": 2}
    protections = {"no_access": 1, "read_only": 2, "read_write": 4}
    accesses = {0: "read", 1: "write"}
    call = library.M22ObservePageEffect
    call.argtypes = (ct.c_uint32, ct.c_uint32, ct.c_uint64, ct.c_uint64, ct.c_uint64, ct.POINTER(PageObservation))
    call.restype = ct.c_bool
    for case in cases:
        site = case["symbol"] + "Effect"
        initial = (SENTINEL, SENTINEL, SENTINEL)
        result = PageObservation(Observation(*initial))
        setup = dict(INPUT_FLAGS)
        if case["symbol"] == "M22ConditionalRead":
            selected = int(case["source"], 0) != 0
            setup.update({"CF": 0, "PF": int(not selected), "ZF": int(not selected)})
        made = call(operations[case["symbol"]], protections[case["page"]],
                    *(int(case[key], 0) for key in ("before", "input_rax", "source")), ct.byref(result))
        require(made, f"{case['id']} did not allocate, protect and release a private page")
        outputs = result.instruction
        require(result.memory_after == int(case["after"], 0), f"{case['id']} memory after instruction differs")
        raw = {"completed": bool(result.completed), "memory_after": hex(result.memory_after),
               "exception_code": hex(outputs.exception_code), "output_slots": output_slots(initial, outputs),
               "pre_instruction_flags": classify_flags(outputs.pre_flags, setup)}
        if "fault" in case:
            rva = outputs.exception_pc - library._handle
            access = accesses.get(result.access)
            require(not result.completed and outputs.exception_code == 0xc0000005 and access == case["fault"] and
                    result.fault_address and rva == sites[site]["rva"], f"{case['id']} fault did not match the effect")
            require(outputs.value == outputs.auxiliary == outputs.flags == SENTINEL and
                    result.fault_rax == int(case["input_rax"], 0), f"{case['id']} changed output or RAX before the fault")
            if "fault_zf" in case:
                require((outputs.fault_flags >> FLAGS["ZF"]) & 1 == case["fault_zf"], f"{case['id']} fault had wrong predicate")
            raw.update({"fault_access": access, "fault_address_confirmed": True, "fault_rva": rva,
                        "fault_context_rax": hex(result.fault_rax), "fault_context_flags": hex(outputs.fault_flags),
                        "fault_flags": instruction_fault_flags(outputs, setup),
                        "unwritten_output_sentinel": hex(outputs.value)})
        else:
            require(result.completed and not outputs.exception_code and outputs.value == int(case["result"], 0),
                    f"{case['id']} register or completion differs: {outputs.value:#x}")
            raw.update(snapshot(outputs, case["flags"]))
        yield {**case, "effect_sites": [site], "observed": raw}


def observe_memory_shifts(library, contract, sites):
    protections = {"no_access": 1, "read_only": 2, "read_write": 4}
    call = library.M22ObserveMemoryShift
    call.argtypes = (ct.c_uint32, ct.c_uint32, ct.c_uint64, ct.c_uint64, ct.c_uint64, ct.POINTER(MemoryShiftObservation))
    call.restype = ct.c_bool
    initial = (SENTINEL, SENTINEL, SENTINEL)
    initial_memory = int(contract["initial_memory"], 0)
    initial_rax = int(contract["initial_rax"], 0)
    offset = contract["operand_offset"]
    require(0 <= offset <= 8, "the guarded memory shift operand leaves its observed buffer")
    bytes_before = bytes(offset) + initial_memory.to_bytes(8, "little") + bytes(8 - offset)
    for index, (operation, width, symbol, counts) in enumerate(memory_shift_forms(contract)):
        site = symbol + "Effect"
        for page in contract["pages"]:
            for count in counts:
                row = f"{symbol.lower()}-{count}-{page}"
                result = MemoryShiftObservation(PageObservation(Observation(*initial)))
                require(call(index, protections[page], initial_memory, initial_rax, count, ct.byref(result)),
                        f"{row} did not complete memory observation setup and cleanup")
                outputs = result.page.instruction
                actual_bytes = bytes(result.bytes_after)
                access = {"id": row, "symbol": symbol, "memory_shift": operation, "width": width,
                          "page": page, "raw_count": count, "masked_count": count & (63 if width == 64 else 31),
                          "operand_offset": offset, "input_rax": hex(initial_rax), "effect_sites": [site]}
                observed = {"bytes_before": bytes_before.hex(), "bytes_after": actual_bytes.hex(),
                            "written_pages": result.page.written_pages, "exception_code": hex(outputs.exception_code),
                            "output_slots": output_slots(initial, outputs),
                            "pre_instruction_flags": classify_flags(outputs.pre_flags, INPUT_FLAGS)}
                if page == "read_write":
                    expected, flags = memory_shift_result(operation, width, initial_memory, count)
                    expected_bytes = bytes_before[:offset] + expected.to_bytes(8, "little") + bytes_before[offset + 8:]
                    require(result.page.completed and outputs.exception_code == 0 and outputs.value == initial_rax and
                            outputs.auxiliary == result.page.memory_after == expected and actual_bytes == expected_bytes and
                            result.page.written_pages == 1, f"{row} did not write back the original-width memory operand")
                    observed.update(snapshot(outputs, flags))
                else:
                    fault_rva = outputs.exception_pc - library._handle
                    require(not result.page.completed and outputs.exception_code == 0xc0000005 and
                            fault_rva == sites[site]["rva"] and result.page.access == 1 and result.page.fault_address and
                            result.page.fault_rax == initial_rax and result.page.written_pages == 0 and
                            result.page.memory_after == initial_memory and actual_bytes == bytes_before and
                            (outputs.value, outputs.auxiliary, outputs.flags) == initial,
                            f"{row} did not fault on its original write access before committing state")
                    observed.update({"fault_rva": fault_rva, "fault_access": "write", "fault_address_confirmed": True,
                                     "fault_context_rax": hex(result.page.fault_rax),
                                     "fault_flags": instruction_fault_flags(outputs, INPUT_FLAGS)})
                yield {**access, "observed": observed}


def signed_division_vectors(width):
    limit = 1 << (width - 1)
    double_limit = 1 << (width * 2 - 1)
    return [
        ("positive-positive", 17, 5), ("positive-negative", 17, -5),
        ("negative-positive", -17, 5), ("negative-negative", -17, -5),
        ("zero-result-with-negative-remainder", -1, 5), ("zero-dividend", 0, -1),
        ("max-quotient", limit - 1, 1), ("min-quotient", -limit, 1),
        ("near-max-with-remainder", limit * 3 - 1, 3), ("near-min-with-remainder", -limit * 3 - 2, 3),
        ("positive-overflow", limit * 3, 3), ("negative-overflow", -(limit + 1) * 3, 3),
        ("negate-narrow-min", -limit, -1), ("wide-dividend-max", double_limit - 1, 1),
        ("wide-dividend-min", -double_limit, 1), ("wide-negative-quotient", limit * limit, -limit),
        ("wide-negative-dividend", -(limit * (limit - 1)) - 1, limit - 1),
        ("divisor-min", limit, -limit), ("divisor-zero", -17, 0),
    ]


def signed_division_words(width, dividend, rax, rdx):
    mask = (1 << width) - 1
    low, high = dividend & mask, (dividend >> width) & mask
    if width == 8:
        return (rax & ~0xffff) | low | (high << 8), rdx
    return (rax & ~mask) | low, (rdx & ~mask) | high


def signed_division_result(width, dividend, divisor, rax, rdx):
    quotient = abs(dividend) // abs(divisor)
    if (dividend < 0) != (divisor < 0):
        quotient = -quotient
    limit = 1 << (width - 1)
    if not -limit <= quotient < limit:
        return None
    mask = (1 << width) - 1
    low, high = quotient & mask, (dividend - quotient * divisor) & mask
    if width == 8:
        return (rax & ~0xffff) | low | (high << 8), rdx
    if width == 16:
        return (rax & ~mask) | low, (rdx & ~mask) | high
    return low, high


def observe_signed_divides(library, contract, sites):
    protections = {"register": 0, "read_only": 2, "no_access": 1}
    call = library.M22ObserveSignedDivide
    call.argtypes = (ct.c_uint32, ct.c_uint32, ct.c_uint64, ct.c_uint64, ct.c_uint64, ct.POINTER(SignedDivideObservation))
    call.restype = ct.c_bool
    initial = (SENTINEL, SENTINEL, SENTINEL)
    patterns = [int(value, 0) for value in contract["register_patterns"]]
    offset = contract["operand_offset"]
    require(0 <= offset <= 8, "the signed divisor leaves its observed byte range")
    for index, width in enumerate(contract["widths"]):
        for page in ("register", *contract["divisor_memory"]):
            member = f"M22SignedDivide{'' if page == 'register' else 'Memory'}{width}"
            site = member + "Effect"
            inputs = signed_division_vectors(width) if page != "no_access" else [
                ("valid", 17, -5), ("divisor-zero", -17, 0), ("quotient-overflow", 1 << (width - 1), 1)
            ]
            for name, dividend, divisor in inputs:
                label = f"idiv{width}-{page}-{name}"
                rax, rdx = signed_division_words(width, dividend, *patterns)
                result = SignedDivideObservation(Observation(*initial))
                form = index if page == "register" else index + len(contract["widths"])
                encoded_divisor = divisor & VALUE_MASK
                require(call(form, protections[page], rax, rdx, encoded_divisor, ct.byref(result)),
                        f"{label} did not use or release its original operand")
                outputs = result.instruction
                observed = {"output_slots": output_slots(initial, outputs), "exception_code": hex(outputs.exception_code),
                            "pre_instruction_flags": classify_flags(outputs.pre_flags, INPUT_FLAGS)}
                if page != "register":
                    before = bytes(offset) + encoded_divisor.to_bytes(8, "little") + bytes(8 - offset)
                    actual = bytes(result.bytes_after)
                    require(actual == before, f"{label} modified the divisor or its neighbors")
                    observed.update({"bytes_before": before.hex(), "bytes_after": actual.hex()})
                expected = signed_division_result(width, dividend, divisor, rax, rdx) if divisor and page != "no_access" else None
                if expected is not None:
                    require(result.completed and outputs.exception_code == 0 and (outputs.value, outputs.auxiliary) == expected,
                            f"{label} returned a different quotient, remainder or preserved register part")
                    observed.update(snapshot(outputs, {"DF": 0}))
                else:
                    status = 0xc0000005 if page == "no_access" else (0xc0000094 if divisor == 0 else 0xc0000095)
                    rva = outputs.exception_pc - library._handle
                    memory_fault = bool(result.fault_address) and result.access == 0
                    require(not result.completed and outputs.exception_code == status and rva == sites[site]["rva"] and
                            (outputs.value, outputs.auxiliary, outputs.flags) == initial and
                            (result.fault_rax, result.fault_rdx) == (rax, rdx) and
                            (memory_fault if page == "no_access" else not result.fault_address),
                            f"{label} did not preserve state at the original divide or memory fault")
                    observed.update({"fault_rva": rva, "fault_context_rax": hex(result.fault_rax), "fault_context_rdx": hex(result.fault_rdx),
                                     "fault_flags": instruction_fault_flags(outputs, INPUT_FLAGS),
                                     "divide_error": {0xc0000094: "zero-divisor", 0xc0000095: "quotient-overflow"}.get(status)})
                    if memory_fault:
                        observed.update({"fault_access": "read", "fault_address_confirmed": True})
                yield {"id": label, "symbol": member, "signed_division": True, "width": width, "page": page,
                       "dividend": str(dividend), "divisor": str(divisor), "input_rax": hex(rax), "input_rdx": hex(rdx),
                       "operand_offset": offset, "effect_sites": [site], "observed": observed}


def observe_native_effects(dll, map_file, disassembly, contract_file, image_type):
    contract = json.loads(contract_file.read_text(encoding="utf-8"))
    library = ct.WinDLL(str(dll))
    pointer = ct.POINTER(Observation)
    memory_pointer = ct.POINTER(ct.c_ubyte)
    sites = witnesses(image_type(dll), map_file, disassembly, contract)
    records = []
    for case in [*contract["register_cases"], *shift_cases(contract["shift_inputs"])]:
        result = Observation()
        call = bind(library, case["symbol"], ct.c_uint64, ct.c_uint64, pointer)
        call(*(int(value, 0) for value in case["inputs"]), ct.byref(result))
        mask = int(case["value_mask"], 0) if "value_mask" in case else VALUE_MASK
        require(result.value & mask == int(case["value"], 0), f"{case['id']} register value differs: {result.value:#x}")
        records.append({**case, "effect_sites": [case["symbol"] + "Effect"], "observed": snapshot(result, case["flags"], lahf=True)})

    direction = bind(library, "M22Direction", ct.c_uint32, pointer)
    for value in contract["direction"]:
        result = Observation()
        direction(value, ct.byref(result))
        checked = snapshot(result, {"DF": value})
        require((result.auxiliary >> FLAGS["DF"]) & 1 == 0, "fixture did not restore caller DF")
        records.append({"id": f"direction-{value}", "input": value, "observed": checked,
                        "effect_sites": (["M22DirectionSet"] if value else []) + ["M22DirectionRestore"],
                        "returned_flag_snapshot": hex(result.auxiliary)})

    divide = bind(library, "M22ObserveDivide", ct.c_uint64, ct.c_uint64, pointer)
    divide_site = sites["M22DivideSite"]
    for case in contract["divide_cases"]:
        initial = (SENTINEL, SENTINEL, 0)
        result = Observation(*initial)
        divide(*case["inputs"], ct.byref(result))
        setup = {**INPUT_FLAGS, "CF": 0}
        raw = {"quotient_slot": hex(result.value), "remainder_slot": hex(result.auxiliary),
               "exception_code": hex(result.exception_code), "exception_pc": hex(result.exception_pc),
               "fault_rva": None, "flags": None, "output_slots": output_slots(initial, result),
               "pre_instruction_flags": classify_flags(result.pre_flags, setup)}
        if "exception_code" in case:
            require(result.exception_code == int(case["exception_code"], 0), "wrong exception for zero denominator")
            require(result.value == result.auxiliary == SENTINEL and result.flags == 0, "zero divide completed an output write")
            actual_rva = result.exception_pc - library._handle
            require(actual_rva == divide_site["rva"], "fault PC differs from the linked DIV instruction")
            raw["fault_rva"] = actual_rva
            raw["fault_instruction"] = divide_site
            raw["fault_flags"] = instruction_fault_flags(result, setup)
        else:
            require(result.exception_code == result.exception_pc == 0 and result.value == int(case["quotient"], 0) and
                    result.auxiliary == int(case["remainder"], 0), "native division returned the wrong quotient or remainder")
        records.append({**case, "effect_sites": ["M22DivideSite"], "observed": raw})

    starting_bytes = bytes.fromhex(contract["store_bytes_before"])
    array_type = ct.c_ubyte * len(starting_bytes)
    for case in contract["store_cases"]:
        memory = array_type.from_buffer_copy(starting_bytes)
        store = bind(library, case["symbol"], memory_pointer, ct.c_uint64)
        store(memory, int(case["value"], 0))
        actual = bytes(memory).hex()
        require(actual == case["bytes_after"], f"{case['symbol']} changed different bytes: {actual}")
        records.append({**case, "effect_sites": [case["symbol"] + "Effect"],
                        "observed": {"write_range": [1, 1 + case["width"] // 8],
                                     "bytes_before": starting_bytes.hex(), "bytes_after": actual}})

    for case in contract["alias_cases"]:
        memory = array_type.from_buffer_copy(starting_bytes)
        result = Observation()
        width = case["width"]
        symbol = f"M22Alias{width}"
        length = width // 8
        read_offset, write_offset = (case[key] for key in ("read_offset", "write_offset"))
        require(0 <= read_offset <= len(memory) - length and 0 <= write_offset <= len(memory) - length, "range leaves buffer")
        read_pointer = ct.cast(ct.byref(memory, read_offset), memory_pointer)
        write_pointer = ct.cast(ct.byref(memory, write_offset), memory_pointer)
        load_store = bind(library, symbol, memory_pointer, memory_pointer, ct.c_uint64, pointer)
        load_store(read_pointer, write_pointer, int(case["write"], 0), ct.byref(result))
        actual = bytes(memory).hex()
        require(actual == case["bytes_after"] and result.value == int(case["first_read"], 0) and
                result.auxiliary == int(case["next_read"], 0), f"{case['id']} memory or ordered reads differ")
        records.append({**case, "symbol": symbol, "effect_sites": [symbol + suffix for suffix in ("Read", "Write", "ReadAgain")],
                        "observed": {"write_minus_read": write_offset - read_offset,
                                     "same_address": ct.addressof(read_pointer.contents) == ct.addressof(write_pointer.contents),
                                     "read_range": [read_offset, read_offset + length], "write_range": [write_offset, write_offset + length],
                                     "first_read": hex(result.value), "next_read": hex(result.auxiliary),
                                     "bytes_before": starting_bytes.hex(), "bytes_after": actual}})

    for case in contract["atomic_cases"]:
        cell = ct.c_uint64(int(case["before"], 0))
        result = Observation()
        operands = [int(value, 0) for value in case["operands"]]
        operation = bind(library, case["symbol"], ct.POINTER(ct.c_uint64), *([ct.c_uint64] * len(operands)), pointer)
        operation(ct.byref(cell), *operands, ct.byref(result))
        require(cell.value == int(case["after"], 0) and result.value == int(case["result"], 0),
                f"native atomic memory or result differs for {case['id']}")
        records.append({**case, "effect_sites": [case["symbol"] + "Effect"],
                        "observed": {**snapshot(result, case["flags"]), "memory_after": hex(cell.value)}})

    records.extend(observe_page_cases(library, contract["page_cases"], sites))
    if "memory_shifts" in contract:
        records.extend(observe_memory_shifts(library, contract["memory_shifts"], sites))
    if "signed_divisions" in contract:
        records.extend(observe_signed_divides(library, contract["signed_divisions"], sites))
    require(len({row["id"] for row in records}) == len(records), "duplicate effect observation ID")
    return {"fixture_version": contract["version"], "loaded_base": hex(library._handle), "case_count": len(records),
            "records": records, "instruction_sites": sites, "divide_instruction": divide_site}
