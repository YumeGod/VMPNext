"""Independent integer and Win64 frame expectations for the private call fixture."""

MASK32 = 0xffffffff
ROOT_OBSERVATION = 0xff
FRAME_BYTES = 0x38
SLOT_BYTES = 8
SOURCE_STACK = 0x8000
SOURCE_OUTSIDE_RETURN = 0x4b0000
CALL_NAMES = ("FixtureCallFramesSiteA", "FixtureCallFramesSiteB", "FixtureCallFramesSiteRecursive")
RESUME_NAMES = ("FixtureCallFramesResumeA", "FixtureCallFramesResumeB", "FixtureCallFramesResumeRecursive")
RET_NAMES = ("FixtureCallFramesRet", "FixtureCallFramesUnobservedRet",
             "FixtureCallFramesWorkerRet", "FixtureCallFramesUnobservedWorkerRet")


def samples(contract):
    for site in contract["sites"]:
        for depth in contract["depths"]:
            for seed in contract["seeds"]:
                for remaining in (ROOT_OBSERVATION, *range(depth, -1, -1)):
                    yield (f"calls-{site}-{depth}-{seed:08x}-{remaining}", seed, depth, (site << 8) | remaining)


def expected(seed, depth, selector, symbols):
    site, remaining = selector >> 8, selector & 0xff
    outer = remaining == ROOT_OBSERVATION
    initial_result = (seed + 8 * depth) & MASK32
    returned = initial_result ^ 0x141 if site == 0 else (initial_result + 0x23) & MASK32
    if outer:
        level, preserved, value = 0, seed, returned
        continuation, resume_rva = None, symbols[RESUME_NAMES[site]]
    else:
        level = depth - remaining + 1
        preserved = (seed + 3 * (level - 1)) & MASK32
        value = (preserved + 8 * remaining) & MASK32
        continuation = symbols[RESUME_NAMES[site if level == 1 else 2]]
        resume_rva = symbols[RESUME_NAMES[2]] if remaining else None
    stack_offset = -level * (FRAME_BYTES + SLOT_BYTES)
    return {"returned": returned, "entry_slot": stack_offset, "exit_slot": stack_offset,
            "return_rva": continuation, "resume_rsp": stack_offset - FRAME_BYTES if resume_rva is not None else None,
            "resume_rva": resume_rva, "preserved": preserved, "activation_result": value}


def observed(raw, selector, symbols, native):
    entered, original_return, left, loaded_return, resumed, site_tag, root, values = raw["slots"]
    if not root or not entered or entered != left or not original_return or original_return != loaded_return:
        raise ValueError("Entry and exit must observe the same return slot and saved address")
    if (not resumed) != (not site_tag) or not 0 <= site_tag <= len(RESUME_NAMES):
        raise ValueError("Invalid resumed RSP or continuation tag")
    outer = selector & 0xff == ROOT_OBSERVATION
    image_base = raw["image_base"]
    return_rva = original_return - image_base
    if outer and symbols["FixtureCallFrames"] <= return_rva <= max(symbols[name] for name in RET_NAMES):
        raise ValueError("Outer return points into an inspected activation")
    if native:
        if root % 16 != 8 or entered % 16 != 8 or (resumed and resumed % 16):
            raise ValueError("Native stack alignment differs at CALL or RET")
    elif root != SOURCE_STACK or (outer and original_return != SOURCE_OUTSIDE_RETURN):
        raise ValueError("The abstract source caller and return slot differ")
    return {"returned": raw["returned"], "entry_slot": entered - root, "exit_slot": left - root,
            "return_rva": None if outer else return_rva, "resume_rsp": resumed - root if resumed else None,
            "resume_rva": symbols[RESUME_NAMES[site_tag - 1]] if site_tag else None, "preserved": values & MASK32,
            "activation_result": values >> 32}
