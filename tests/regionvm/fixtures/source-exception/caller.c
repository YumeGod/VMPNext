#include <windows.h>

typedef int (__cdecl *Callback)(int value);
__declspec(dllimport) int __cdecl Invoke(int value, Callback callback);

__declspec(dllexport) __declspec(noinline) int __cdecl CallbackValue(volatile int divisor)
{
    volatile int posted = divisor + 13;
    return 84 / divisor + posted;
}

__declspec(dllexport) __declspec(noinline) int __cdecl FixtureSync(int divisor)
{
    volatile int accounted = 1;
    volatile int release = 2;
    int result;
    __try {
        __try {
            accounted += 30;
            result = Invoke(divisor, CallbackValue);
            accounted += 33;
        } __finally {
            if (AbnormalTermination())
                release = 19;
            else
                release = 37;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        result = 100;
    }
    return accounted + release + result;
}

static int FilterDivide(DWORD code)
{
    return code == EXCEPTION_INT_DIVIDE_BY_ZERO ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH;
}

__declspec(dllexport) int __cdecl FixtureFiltered(volatile int divisor)
{
    int result;
    __try {
        result = 84 / divisor;
    } __except (FilterDivide(GetExceptionCode())) {
        result = 17;
    }
    return result;
}
