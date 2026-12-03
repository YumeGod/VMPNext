"""Build the Windows x64 public workload and compare it through the ordinary CLI."""

import argparse
from collections import Counter
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import statistics
import struct
import subprocess
import sys
from time import perf_counter_ns
import xml.etree.ElementTree as ET


HERE = Path(__file__).resolve().parent
MODES = {"virtualization": (0, "V"), "ultra": (2, "U"), "mutation": (1, "M")}
WORKLOADS = {"shipping", "stock", "payment", "frame"}
NATIVE_COMPILER_FLAGS = {"Release": ("/O2", "/EHsc", "/MT"),
                         "Debug": ("/Od", "/EHsc", "/MTd", "/Z7", "/D_DEBUG")}
MEMBERS = (
    "shipping_charge",
    "stock_batch",
    "post_stock_change",
    'VMProtectMarker "baseline payment rebate"',
    "write_frame",
)
MAXIMUM_PROTECTION = 0x513C8
OBSERVATION = re.compile(r"^observation (\d+) ([\da-f]+) ([\da-f]+) ([01])\n", re.MULTILINE)
SELECTION = re.compile(r"\[([VMU])\] ([0-9A-Fa-f]+) (.+)$")
STARTUP_MESSAGES = {
    "This application is protected with unregistered version of VMProtect.": "unregistered_warning",
    "This application is protected with unregistered version of VMProtect and cannot be executed on this computer.":
        "unregistered_execution_denied",
}
LOADER_FATAL_EXIT = 0xDEADC0DE
FAILED_RUNS = {"failed", "timeout_without_notice", "loader_fatal_exit_0xdeadc0de"}


def identity(path):
    return {"bytes": path.stat().st_size, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def validate_cases(corpus):
    cases = corpus.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("the development set must contain cases")
    seen = set()
    business = set()
    for case in cases:
        if not isinstance(case, dict):
            raise ValueError("each case must be a JSON object")
        case_id = case.get("id")
        if not isinstance(case_id, str) or not case_id or case_id != case_id.strip() or case_id in seen:
            raise ValueError("case IDs must be nonempty and unique")
        seen.add(case_id)
        argv = case.get("argv")
        if not isinstance(argv, list) or not argv or not all(isinstance(arg, str) for arg in argv):
            raise ValueError(f"{case_id} must specify a command as a list of strings")
        if type(case.get("exit_code")) is not int or not all(isinstance(case.get(key), str)
                                                           for key in ("stdout", "stderr")):
            raise ValueError(f"{case_id} must specify an exit code, stdout and stderr")
        if argv[0] not in WORKLOADS:
            raise ValueError(f"{case_id} specifies an unknown workload")
        if case["exit_code"] == 0:
            business.add(argv[0])
    if business != WORKLOADS:
        raise ValueError(f"missing positive cases for {', '.join(sorted(WORKLOADS - business))}")
    return cases


def pe_image(path):
    data = path.read_bytes()
    if data[:2] != b"MZ":
        raise ValueError(f"missing MZ header in {path}")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    machine, section_count, _, _, _, optional_size, _ = struct.unpack_from("<HHIIIHH", data, pe + 4)
    optional = pe + 24
    if data[pe:pe + 4] != b"PE\0\0" or machine != 0x8664 or data[optional:optional + 2] != b"\x0b\x02":
        raise ValueError(f"expected an AMD64 PE32+ image in {path}")
    sections = []
    for offset in range(optional + optional_size, optional + optional_size + section_count * 40, 40):
        name, length, rva, raw_size, _, _, _, _, _, flags = struct.unpack_from("<8sIIIIIIHHI", data, offset)
        sections.append({"name": name.rstrip(b"\0").decode("ascii", "replace"), "rva": rva,
                         "length": length, "raw_size": raw_size, "executable": bool(flags & 0x20000000)})
    return {"machine": "AMD64", "format": "PE32+", "entry_rva": struct.unpack_from("<I", data, optional + 16)[0],
            "image_base": struct.unpack_from("<Q", data, optional + 24)[0], "sections": sections}


def read_startup_notice(title, acknowledge=False):
    # The Windows notification may be drawn by the system. Inspect only windows
    # titled with this fixture executable and return only known policy messages.
    user32 = ctypes.WinDLL("user32")
    callback = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.GetWindowTextW.argtypes = (wintypes.HWND, wintypes.LPWSTR, ctypes.c_int)
    user32.EnumWindows.argtypes = (callback, wintypes.LPARAM)
    user32.EnumChildWindows.argtypes = (wintypes.HWND, callback, wintypes.LPARAM)
    user32.IsWindowVisible.argtypes = (wintypes.HWND,)
    user32.GetClassNameW.argtypes = (wintypes.HWND, wintypes.LPWSTR, ctypes.c_int)
    user32.GetDlgCtrlID.argtypes = (wintypes.HWND,)
    user32.SendMessageTimeoutW.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM,
                                           wintypes.LPARAM, wintypes.UINT, wintypes.UINT, ctypes.c_void_p)
    found = []

    @callback
    def top(window, _):
        buffer = ctypes.create_unicode_buffer(512)
        user32.GetWindowTextW(window, buffer, len(buffer))
        if buffer.value.casefold() == title.casefold() and user32.IsWindowVisible(window):
            observed = []
            buttons = []

            @callback
            def child(member, _):
                text = ctypes.create_unicode_buffer(512)
                user32.SendMessageTimeoutW(member, 0x000D, len(text), ctypes.addressof(text), 2, 100, None)
                if text.value in STARTUP_MESSAGES:
                    observed.append(text.value)
                if acknowledge:
                    kind = ctypes.create_unicode_buffer(96)
                    user32.GetClassNameW(member, kind, len(kind))
                    if kind.value == "Button":
                        buttons.append(member)
                return True

            user32.EnumChildWindows(window, child, 0)
            if observed:
                result = {"category": STARTUP_MESSAGES[observed[0]], "text": observed[0]}
                if acknowledge and len(buttons) == 1:
                    button = buttons[0]
                    button_id = user32.GetDlgCtrlID(button)
                    if button_id > 0:
                        result["acknowledged"] = bool(user32.SendMessageTimeoutW(window, 0x0111, button_id,
                                                                                button, 2, 500, None))
                found.append(result)
                return False
        return True

    user32.EnumWindows(top, 0)
    return next(iter(found), None)


def invoke(argv, cwd, timeout, check_notice=False):
    command = [str(arg) for arg in argv]
    start = perf_counter_ns()
    notice = None
    with subprocess.Popen(command, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        try:
            stdout, stderr = process.communicate(timeout=timeout)
            exit_code = process.returncode
            terminated_exit_code = None
        except subprocess.TimeoutExpired:
            if check_notice:
                notice = read_startup_notice(Path(command[0]).name)
            process.kill()
            stdout, stderr = process.communicate()
            exit_code = None
            terminated_exit_code = process.returncode
            if notice:
                cleanup = read_startup_notice(Path(command[0]).name, acknowledge=True)
                notice["acknowledged_after_termination"] = cleanup.get("acknowledged", False) if cleanup else None
    return {"argv": command, "working_directory": str(cwd), "timeout_s": timeout,
            "wall_ms": round((perf_counter_ns() - start) / 1e6, 3), "exit_code": exit_code,
            "launch_notice": notice, "terminated_exit_code": terminated_exit_code,
            "stdout": stdout.decode("oem", "replace").replace("\r\n", "\n"),
            "stderr": stderr.decode("oem", "replace").replace("\r\n", "\n")}


def project_file(path, mode, input_name):
    root = ET.Element("Document", Version="2")
    protection = ET.SubElement(root, "Protection", InputFileName=input_name,
                               Options=str(MAXIMUM_PROTECTION), VMOptions="0", VMCodeSectionName=".vmp")
    procedures = ET.SubElement(protection, "Procedures")
    for name in MEMBERS:
        ET.SubElement(procedures, "Procedure", MapAddress=name, CompilationType=str(mode))
    ET.indent(root)
    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)


def console_registration(line):
    if line.startswith(("Registered to:", "注册给:", "Зарегистрировано на:", "Enregistré à:")):
        return "registered_banner"
    if line.strip() in ("Unregistered Version", "未注册版本", "Незарегистрированная версия",
                        "Version non enregistrée"):
        return "unregistered_banner"
    return "unknown"


def protect(cli, native, folder, profile, mode_name, timeout):
    mode, letter = MODES[mode_name]
    tag = f"{profile}-{mode_name}"
    project = folder / f"{tag}.vmp"
    target = folder / f"{tag}.exe"
    project_file(project, mode, native.name)
    result = invoke([cli, native.name, target.name, "-pf", project.name], folder, timeout)
    lines = result.pop("stdout").splitlines()
    registration = console_registration(lines[1]) if len(lines) > 1 else "unknown"
    # The second line can contain the SDK's user name and email. Retain the
    # category with the banner and public project diagnostics.
    result["stdout"] = "\n".join(lines[:1] + lines[2:])
    result["console_registration"] = registration
    selection = []
    for line in lines[2:]:
        if match := SELECTION.search(line):
            kind, address, name = match.groups()
            selection.append({"compilation_type": kind, "address": int(address, 16), "name": name})
    result["selection"] = selection
    result["selection_matches"] = sorted((s["compilation_type"], s["name"]) for s in selection) == sorted(
        (letter, name) for name in MEMBERS
    )
    result["project"] = {"file": project.name, **identity(project), "flags": MAXIMUM_PROTECTION, "vm_options": 0}
    if registration == "unregistered_banner":
        vm_type, vm_count = "Classic", 1
    elif registration == "registered_banner":
        vm_type, vm_count = "Advanced", 10
    else:
        vm_type, vm_count = None, None
    result["vm_prepare_from_legacy_source"] = {"type": vm_type, "main_count": vm_count}
    result["runtime_vm_observation"] = None
    return target, result


def check_case(artifact, image, case, timeout):
    result = invoke([artifact, *case["argv"]], artifact.parent, timeout, check_notice=True)
    observed = None
    if match := OBSERVATION.search(result["stderr"]):
        events, base, pc, instruction = match.groups()
        module_base, pc = int(base, 16), int(pc, 16)
        rva = pc - module_base if pc else None
        section = next((s for s in image["sections"] if rva is not None and
                        s["rva"] <= rva < s["rva"] + s["length"]), None)
        observed = {"guard_reads": int(events), "module_base": hex(module_base), "pc": hex(pc),
                    "rva": hex(rva) if rva is not None else None, "section": section["name"] if section else None,
                    "executable_section": bool(section and section["executable"]),
                    "rep_movsb": instruction == "1"}
        result["stderr"] = OBSERVATION.sub("", result["stderr"], count=1)
    result["observation"] = observed
    observed_reads = observed["guard_reads"] if observed else None
    expected_reads = case.get("guard_reads")
    matches = all(result[key] == case[key] for key in ["exit_code", "stdout", "stderr"])
    matches = matches and observed_reads == expected_reads
    if expected_reads == 1:
        matches = matches and observed["rep_movsb"] and observed["executable_section"]
    result["status"] = "passed" if matches else "failed"
    if result["exit_code"] is None:
        result["status"] = "blocked_startup_notice" if result["launch_notice"] else "timeout_without_notice"
    elif result["exit_code"] == LOADER_FATAL_EXIT:
        result["status"] = "loader_fatal_exit_0xdeadc0de"
    startup_status = result["status"]
    if startup_status == "blocked_startup_notice" or (
        startup_status in ("timeout_without_notice", "loader_fatal_exit_0xdeadc0de") and
        not result["stdout"] and not result["stderr"] and not observed
    ):
        result["startup_stop_reason"] = startup_status
    return result


def run_cases(artifact, image, cases, repeats, timeout):
    checks = []
    startup_failure = None
    for case in cases:
        runs = []
        if startup_failure is None:
            for _ in range(repeats):
                sample = check_case(artifact, image, case, timeout)
                runs.append(sample)
                if reason := sample.get("startup_stop_reason"):
                    startup_failure = {"case": case["id"], "reason": reason}
                    break
        statuses = {sample["status"] for sample in runs}
        if not statuses:
            status = "not_run"
        elif len(statuses) > 1:
            status = "mixed_results"
        else:
            status = next(iter(statuses))
        row = {"case": case["id"], "status": status, "samples": runs}
        if len(runs) < repeats and startup_failure:
            row["unattempted_samples"] = repeats - len(runs)
            row["startup_failure"] = startup_failure
        checks.append(row)
    durations = [sample["wall_ms"] for check in checks for sample in check["samples"] if sample["status"] == "passed"]
    sample_statuses = Counter(run["status"] for check in checks for run in check["samples"])
    workloads = {}
    for workload in sorted(WORKLOADS):
        business_statuses = [check["status"] for case, check in zip(cases, checks, strict=True)
                             if case["argv"][0] == workload and case["exit_code"] == 0]
        workloads[workload] = {"positive_cases": len(business_statuses),
                               "passed_positive_cases": business_statuses.count("passed"),
                               "status": "passed" if all(s == "passed" for s in business_statuses) else "not_verified"}
    return {"checks": checks, "case_count": len(cases), "passed_cases": sum(c["status"] == "passed" for c in checks),
            "case_status_counts": dict(Counter(check["status"] for check in checks)),
            "sample_status_counts": dict(sample_statuses), "workloads": workloads,
            "startup_failure": startup_failure,
            "successful_process_samples": len(durations),
            "median_successful_process_ms": statistics.median(durations) if durations else None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="New directory for artifacts and evidence")
    parser.add_argument("--sdk-dir", required=True, type=Path, help="Directory with the built SDK DLL and import library")
    parser.add_argument("--source-root", default=HERE.parents[2], type=Path, help="Root of the baseline checkout")
    parser.add_argument("--configuration", choices=tuple(NATIVE_COMPILER_FLAGS), default="Release",
                        help="Build configuration of the native fixture, paired with a CLI/SDK of the same configuration")
    parser.add_argument("--console", action="append", nargs=2, default=[], metavar=("LABEL", "EXE"))
    parser.add_argument("--native-only", action="store_true", help="Check the development set without M0.2 protected arms")
    parser.add_argument("--samples", type=int, default=3)
    parser.add_argument("--run-timeout", type=float, default=5)
    args = parser.parse_args()
    if args.samples < 1 or args.run_timeout <= 0:
        parser.error("samples and run timeout must be positive")
    if args.native_only == bool(args.console):
        parser.error("specify at least one --console for M0.2, or explicitly request --native-only")
    labels = [label for label, _ in args.console]
    if len(labels) != len(set(labels)) or any(not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,30}", label) for label in labels):
        parser.error("use unique console labels made of lower-case letters, digits and hyphens")
    corpus = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
    try:
        cases = validate_cases(corpus)
    except ValueError as error:
        parser.error(str(error))
    compiler = shutil.which("cl.exe")
    if os.name != "nt" or not compiler:
        parser.error("run from a Windows x64 Visual Studio developer prompt")

    folder = args.output.resolve()
    folder.mkdir(parents=True, exist_ok=False)
    source, sdk = args.source_root.resolve(), args.sdk_dir.resolve()
    revision = invoke(["git", "rev-parse", "HEAD"], source, 10)
    report = {"format_version": 3, "development_set": corpus["version"], "run_id": folder.name,
              "configuration": args.configuration,
              "scope": "native_only" if args.native_only else "protected_profiles",
              "development_set_files": {name: identity(HERE / name) for name in ("cases.json", "native.cpp", "run_baseline.py")},
              "source_commit": revision["stdout"].strip() if revision["exit_code"] == 0 else None,
              "environment": {"windows": platform.platform(), "python": sys.version.split()[0],
                              "vctools": os.environ.get("VCToolsVersion"), "windows_sdk": os.environ.get("WindowsSDKVersion")},
              "samples_per_case": args.samples, "protected_arms": {}}
    dll = shutil.copyfile(sdk / "VMProtectSDK64.dll", folder / "VMProtectSDK64.dll")
    report["sdk"] = {"dll": identity(dll), "import_library": identity(sdk / "VMProtectSDK64.lib"),
                     "header": identity(source / "sdk" / "VMProtectSDK.h")}
    native = folder / "baseline-native.exe"
    debug_symbols = ["/DEBUG:FULL", "/PDB:baseline-native.pdb", "/PDBALTPATH:%_PDB%"] if args.configuration == "Debug" else []
    report["native_build"] = invoke([
        compiler, "/nologo", "/Bv", *NATIVE_COMPILER_FLAGS[args.configuration], "/W4", f"/I{source / 'sdk'}", HERE / "native.cpp",
        "/Fo:native.obj", f"/Fe:{native.name}", "/link", f"/LIBPATH:{sdk}", "/INCREMENTAL:NO", "/OPT:REF",
        "/OPT:NOICF", "/Brepro", "/MAP:baseline-native.map", *debug_symbols,
    ], folder, 180)
    failed = report["native_build"]["exit_code"] != 0
    blocked = False
    if not failed:
        image = pe_image(native)
        report["native"] = {"file": native.name, **identity(native), "pe": image,
                            "map": {"file": "baseline-native.map", **identity(folder / "baseline-native.map")},
                            **run_cases(native, image, cases, args.samples, args.run_timeout)}
        if args.configuration == "Debug":
            symbols = folder / "baseline-native.pdb"
            report["native"]["pdb"] = {"file": symbols.name, **identity(symbols)}
        failed = report["native"]["passed_cases"] != len(cases)
        for profile, cli_path in args.console:
            cli = Path(cli_path).resolve(strict=True)
            group = {"cli": {"file": str(cli), **identity(cli)}, "modes": {}}
            report["protected_arms"][profile] = group
            for mode_name in MODES:
                artifact, compilation = protect(cli, native, folder, profile, mode_name, 180)
                arm = {"compile": compilation, "business_input_sha256": report["native"]["sha256"], "artifact": None}
                group["modes"][mode_name] = arm
                if compilation["exit_code"] != 0 or not artifact.is_file():
                    failed = True
                    continue
                failed |= not compilation["selection_matches"]
                image = pe_image(artifact)
                arm["artifact"] = {"file": artifact.name, **identity(artifact), "pe": image}
                arm.update(run_cases(artifact, image, cases, args.samples, args.run_timeout))
                failed |= bool(FAILED_RUNS.intersection(arm["sample_status_counts"]))
                blocked |= "blocked_startup_notice" in arm["sample_status_counts"]

    result = 1 if failed else 3 if blocked else 0
    report["exit_code"] = result
    (folder / "legacy-baseline.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(folder / "legacy-baseline.json")
    return result


if __name__ == "__main__":
    raise SystemExit(main())
