# VMPNext

VMPNext builds the VMProtect core and command-line tool with the Ultimate feature set. It protects executables and libraries and supports `.vmp` project files, Lua scripts, licensing, and watermarks.

## Windows x64

Install Visual Studio with the **Desktop development with C++** workload, the v145 toolset, and a Windows SDK. Install libffi with `vcpkg install libffi:x64-windows-static-md`. Run these commands from the repository root, setting `$ffi` to the installed triplet directory.

```powershell
$ffi = 'C:\vcpkg\installed\x64-windows-static-md'
.\build.bat -LibffiDirectory $ffi
.\bin\win-x64\VMProtectCon.exe .\tests\fixtures\win32-app-test1-i386.vmp .\bin\example.exe
```

The example writes the protected executable to `bin\example.exe`. Use `-Target Core` to build just the core library, or `-Target Test` to build and run the native and command-line tests. Tests require Python 3. If libffi is installed under `.deps\libffi`, you can omit `-LibffiDirectory`.

For a local Debug x64 build, run `.\build.bat -Configuration Debug`. It uses the triplet's `debug\lib\ffi.lib` and the Visual Studio debug CRT. The default Debug deployment is `bin\win-x64-debug`. When `core\VMProtectLicense.ini` exists, the script copies it next to the Debug CLI in the build directory and the default deployment. Use `.\build.bat -Configuration Debug -Target Test` to run the Debug suites.

## Linux and macOS (Intel)

Use GNU Make, Clang, pkg-config, and libffi development files. Linux also needs OpenSSL development files for the core and libcurl development files for the native runtime and its tests.

```sh
make console
bin/64/Release/vmprotect_con tests/fixtures/win32-app-test1-i386.vmp bin/example.exe
make test
```

Use `make core` for the library alone. Builds default to x86-64. Set `BITS=32` for a 32-bit toolchain with matching libraries. The test runner uses Python 3. Linux integration tests run 32-bit and 64-bit ELF fixtures and use Wine, when available, to execute the Windows fixture.

## Repository guide

| Location | Contents |
| --- | --- |
| [VMProtectCon](VMProtectCon/), [core](core/) | Command-line entry point and protection engine |
| [runtime](runtime/), [sdk](sdk/) | Native and managed runtimes and SDKs |
| [tests](tests/), [examples](examples/) | Test suites, input fixtures, and example projects |
| [build/make](build/make/), [vcproj](vcproj/) | Shared Make rules and Visual Studio projects |

Command-line reference in [English](docs/manual/en/mode_console.htm) and [Russian](docs/manual/ru/mode_console.htm).
