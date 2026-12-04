typedef int (__cdecl *Callback)(int value);

__declspec(dllexport) int __cdecl Invoke(volatile int value, Callback callback)
{
    volatile int requested = value;
    return callback(requested) + 3;
}
