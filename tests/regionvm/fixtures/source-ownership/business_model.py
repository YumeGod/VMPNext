"""Independent expected business results for the frozen public inputs."""

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
SENTINEL = 0xFEDCBA9876543210
RECORD_SENTINEL = [0xAAAAAAAA, 0xBBBBBBBB, 0xCCCCCCCC]


def rot(value, count, width):
    mask = (1 << width) - 1
    value &= mask
    return ((value << count) | (value >> (width - count))) & mask


def mini_model(args):
    a, b, count, cell, readable, nested = args
    path = []
    for _ in range(count):
        if (a ^ b) & 1:
            path.append("load-arm")
            if not readable:
                return {"returned": hex(SENTINEL), "calls": 0, "reentries": 0, "depth_after": 0, "nested_result": "0x0",
                        "exception_code": "0xc0000005", "exception_access": 0}, [*path, "read-fault"]
            b = ((b ^ ((a + 7) & MASK32)) + cell) & MASK32
        else:
            path.append("pure-arm")
            a = rot(a + 3 * b + 5, 3, 32)
        a = (a + (b ^ (b >> 3))) & MASK32
        path.append("private-return")
    value = (((a + 0x23) & MASK32) << 32) | (b ^ 0xA5)
    nested_value = ((3 + 0x23) << 32) | (9 ^ 0xA5) if nested else 0
    return {"returned": hex(value), "calls": 1 + int(nested), "reentries": int(nested), "depth_after": 0,
            "nested_result": hex(nested_value), "exception_code": "0x0", "exception_access": 0}, [*path, "external-finalize"]


def batch_result(status, count, checksum):
    return (status << 56) | (count << 32) | checksum


def batch_model(records, alias):
    received = [row.copy() for row in records]
    output = received if alias else [RECORD_SENTINEL.copy() for _ in records]
    state, status, processed, nested = 0, 0, 0, 0
    events = []
    for position in range(len(received)):
        key, amount, flags = received[position]
        if flags & 2:
            status = 1
            break
        if key == 0 or flags & 4:
            status = 2
            break
        score = (((amount ^ key) * 5 + 7) if key & 1 else (amount * 3 + key * 32)) & MASK32
        state = ((rot(state, 5, 32) ^ score) + key * 31) & MASK32
        output[position] = [key, score, flags]
        processed += 1
        if flags & 1:
            events.append(0x10000000 + (score & 0xFFFF))
            if position + 1 < len(received):
                following = received[position + 1]
                following[1] = (following[1] + (score & 7) + 1) & MASK32
                events.append(0x20000000 + (following[1] & 0xFFFF))
            if flags & 8:
                child = batch_model([[17, 3, 0]], False)
                nested = int(child["returned"], 0)
                events += [0x30000000, 0x40000000 + child["output"][0][1]]
            if flags & 16:
                status = 3
                events.append(0x50000000)
                break
    return {"returned": hex(batch_result(status, processed, state)), "input": received, "output": output, "events": events,
            "reentries": events.count(0x30000000), "depth_after": 0, "nested_result": hex(nested)}


def control_model(args):
    alternate, a, b, n, policy = args
    if alternate:
        a, b = a ^ 2, b ^ 4
    path = []
    while n:
        if (a + n) & 1:
            if policy & 2:
                path.append("critical-edge")
            else:
                b = ((b + 2 * a + 7) ^ n) & MASK32
                path.append("odd")
        else:
            a = rot(a + 2 * b + 3, 3, 32)
            path.append("even")
        helper = (((a ^ b) + 16) & MASK32) ^ 0x141
        if policy & 1:
            b ^= helper
            path.append("private-site-b")
        else:
            a = (a + helper) & MASK32
            path.append("private-site-a")
        a, b = b, a
        if policy & 4:
            path.append("early-exit")
            break
        n -= 1
        if n:
            path.append("backedge")
    return (a << 32) | b, path


def circuit_model(args):
    a, b, carry_out = args
    carry = int(a + b > MASK32)
    overflow = bool(carry and carry_out == 0x7FFFFFFF)
    summed = (a + b) & MASK32
    lower = summed ^ 0x10000 if overflow else rot(summed, 7, 32)
    return (((carry_out + carry) & MASK32) << 32) | lower, {"carry": carry, "overflow": overflow}


def diamond_model(args):
    a, b, count = args
    path = []
    for n in range(count, 0, -1):
        if a & 1:
            b = ((b + 7) ^ (a * 2)) & MASK32
            path.append("odd")
        else:
            a = ((a + 3) ^ (b * 4)) & MASK32
            path.append("even")
        a = (a + 3 * n) & MASK32
        b ^= a
    return (a << 32) | b, path


def private_model(args):
    length, index, value, width = args
    audit = {"capacity": 32, "logical_length": length, "offset": index, "width": width}
    if length > 32 or width not in (1, 2, 4, 8) or index >= length or index + width > length:
        return MASK64, {**audit, "valid": False}
    first = 0x7766554433221100
    second = (~first) & MASK64
    third = rot(second, 8, 64)
    fourth = (~third) & MASK64
    memory = bytearray().join(word.to_bytes(8, "little") for word in (first, second, third, fourth))
    initial = memory.hex()
    memory[index:index + width] = (value & ((1 << (8 * width)) - 1)).to_bytes(width, "little")
    words = [int.from_bytes(memory[i:i + 8], "little") for i in range(0, 32, 8)]
    value = rot(rot(rot(words[0], 3, 64) ^ words[1], 7, 64) ^ words[2], 11, 64) ^ words[3]
    return value, {**audit, "valid": True, "initial_bytes": initial, "expected_local_bytes": memory.hex()}
