#include <cstdint>

using StackCallback = void (*)();
using CallerCallback = std::int32_t (*)(std::int32_t, volatile std::int32_t *);

static thread_local const void *remembered_borrow = nullptr;
static thread_local CallerCallback remembered_callback = nullptr;

extern "C" void WriteAndReenter(std::uint8_t *whole, std::uint8_t *overlap, StackCallback callback)
{
    if (overlap != whole + 2) {
        whole[0] = 0xee;
        return;
    }
    const auto checkpoint = static_cast<std::uint8_t>((whole[0] & 0x0f) + 0x50);
    whole[0] = 0x44;
    whole[1] = 0x33;
    overlap[0] = checkpoint;
    overlap[1] = 0x66;
    callback();
    if (whole[2] != checkpoint || whole[3] != 0x66)
        whole[0] = 0xee;
    overlap[0] = 0x77;
}

extern "C" std::int32_t WriteCaller(std::int32_t input, volatile std::int32_t *cell, CallerCallback callback,
                                   std::int32_t bias, std::int32_t fifth)
{
    *cell = input + bias;
    return callback(input, cell) + fifth;
}

extern "C" std::uint32_t WriteBorrowWithFifth(std::uint8_t *whole, std::uint8_t *overlap, StackCallback callback,
                                             std::uint32_t tag, std::uint32_t fifth)
{
    WriteAndReenter(whole, overlap, callback);
    return tag + fifth;
}

extern "C" void RememberBorrow(std::uint8_t *whole, std::uint8_t *, StackCallback)
{
    remembered_borrow = whole;
}

extern "C" const void *RecallBorrow()
{
    return remembered_borrow;
}

extern "C" void ClearBorrow()
{
    remembered_borrow = nullptr;
}

extern "C" void RememberCallback(CallerCallback callback)
{
    remembered_callback = callback;
}

extern "C" std::int32_t InvokeRemembered(std::int32_t input, volatile std::int32_t *cell)
{
    return remembered_callback ? remembered_callback(input, cell) : 0;
}

extern "C" void ClearCallback()
{
    remembered_callback = nullptr;
}

extern "C" std::uint32_t WriteThenRead(std::uint32_t *side_effect, const volatile std::uint8_t *input)
{
    *side_effect = 0x201e1a17;
    return *input;
}
