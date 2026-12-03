#include <windows.h>
#include <cstdint>
#include <cstring>

extern "C" void M3RepMove(const uint8_t*, uint8_t*, uint64_t, uint64_t);
extern "C" void M3RepFill(uint64_t, uint8_t*, uint64_t, uint64_t);

namespace {

struct Observation {
	uint64_t instruction, count, access, fault_flags;
	int64_t source_advance, destination_advance;
	uint64_t fault_position, exception;
	uint8_t bytes[8];
};

struct Pages {
	explicit Pages(DWORD bytes)
		: start(static_cast<uint8_t *>(VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE))) {}
	~Pages()
	{
		if (start)
			VirtualFree(start, 0, MEM_RELEASE);
	}
	uint8_t *start;
};

int ObserveFault(Observation &out, EXCEPTION_POINTERS *exception, const uint8_t *source, uint8_t *destination)
{
	const auto &context = *exception->ContextRecord;
	const auto &record = *exception->ExceptionRecord;
	if (record.ExceptionCode != EXCEPTION_ACCESS_VIOLATION || record.NumberParameters < 2)
		return EXCEPTION_CONTINUE_SEARCH;
	out.instruction = context.Rip;
	out.count = context.Rcx;
	out.access = record.ExceptionInformation[0];
	out.fault_flags = context.EFlags;
	out.source_advance = static_cast<int64_t>(context.Rsi - reinterpret_cast<uintptr_t>(source));
	out.destination_advance = static_cast<int64_t>(context.Rdi - reinterpret_cast<uintptr_t>(destination));
	const uintptr_t address = out.access == 1 ? context.Rdi : context.Rsi;
	out.fault_position = record.ExceptionInformation[1] == address;
	out.exception = record.ExceptionCode;
	return EXCEPTION_EXECUTE_HANDLER;
}

void Run(unsigned scenario, Observation &out, const uint8_t *source, uint8_t *destination)
{
	const uint64_t count = scenario == 3 || scenario == 5 ? 0 : 5;
	__try {
		if (scenario >= 4)
			M3RepFill(0x7a, destination, count, 0);
		else
			M3RepMove(source, destination, count, scenario == 2);
	} __except(ObserveFault(out, GetExceptionInformation(), source, destination)) {
	}
}

} // namespace

extern "C" int M3RepObserve(unsigned scenario, Observation *out)
{
	if (!out || scenario > 5)
		return 1;
	*out = {};
	SYSTEM_INFO system{};
	GetSystemInfo(&system);
	const DWORD width = system.dwPageSize;
	const Pages source_pages(2 * width), destination_pages(2 * width);
	if (!source_pages.start || !destination_pages.start)
		return 2;
	const bool write_guard = scenario == 1 || scenario >= 4;
	const uint8_t input[] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
	auto *source_low = source_pages.start + (scenario == 2 ? width - 3 : (scenario == 0 ? width - 2 : 0));
	auto *destination_low = destination_pages.start + (write_guard ? width - 2 : 0);
	std::memcpy(source_low, input, sizeof(input));
	std::memset(destination_low, 0xee, sizeof(out->bytes));
	const uint8_t *source = source_low + (scenario == 2 ? 4 : 0);
	uint8_t *destination = destination_low + (scenario == 2 ? 4 : 0);
	DWORD previous = 0;
	if ((scenario == 0 || scenario == 3) && !VirtualProtect(source_pages.start + width, width, PAGE_NOACCESS, &previous))
		return 3;
	if (write_guard && !VirtualProtect(destination_pages.start + width, width, PAGE_READONLY, &previous))
		return 3;
	if (scenario == 2 && !VirtualProtect(source_pages.start, width, PAGE_NOACCESS, &previous))
		return 3;
	if (scenario == 3)
		source = source_pages.start + width;
	if (scenario == 5)
		destination = destination_pages.start + width;
	Run(scenario, *out, source, destination);
	std::memcpy(out->bytes, destination_low, sizeof(out->bytes));
	return 0;
}
