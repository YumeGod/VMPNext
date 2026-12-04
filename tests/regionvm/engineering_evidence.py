"""File identities and command logs shared by the Windows engineering runners."""

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
from time import perf_counter


FIXTURE_MANIFESTS = {
    "ownership": "source-ownership/source-ownership-manifest.json",
    "native_effects": "native-effects/native-effects-manifest.json",
    "abi": "stack-borrow/stack-borrow-manifest.json",
    "business": "business/native-business-manifest.json",
}
SHARED_WORKERS_MANIFEST = "shared-workers/shared-workers-manifest.json"
SHARED_WORKERS_REFERENCE = "shared-workers/shared-workers-reference.json"
SOURCE_EXCEPTION_MANIFEST = "source-exception/source-exception-manifest.json"
SOURCE_EXCEPTION_REFERENCE = "source-exception/source-exception-reference.json"
SOURCE_EXCEPTION_CONTROL = "source-exception/source-exception-reference-input-control.json"
TEST_SDK = "VMProtectSDK64.dll"
STANDARD_TEST_SCHEMA = 2


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def artifact(path, root):
    return {"uri": path.relative_to(root).as_posix(), "bytes": path.stat().st_size, "sha256": sha256(path)}


def verified_artifact(record, root):
    relative = Path(record["uri"])
    path = root / relative
    if relative.is_absolute() or ".." in relative.parts or not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("Artifact URI escapes its evidence directory")
    if artifact(path, root) != record:
        raise ValueError(f"Artifact identity differs for {relative.as_posix()}")
    return path


def copy_verified_binary(source, destination, expected_sha256):
    shutil.copyfile(source, destination)
    if sha256(destination) != expected_sha256:
        raise ValueError(f"Binary identity differs for {source.name}")
    return destination


def copy_console_license(source_directory, execution_directory):
    source = source_directory / "VMProtectLicense.ini"
    if source.is_file():
        shutil.copyfile(source, execution_directory / source.name)


def write_json(path, value):
    with path.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")


def read_json(path):
    with path.open(encoding="utf-8") as stream:
        value = json.load(stream)
    if not isinstance(value, dict):
        raise ValueError(f"Expected a JSON object in {path.name}")
    return value


def combined_status(*states):
    for state in ("fail", "blocked", "not_run"):
        if state in states:
            return state
    return "pass"


def redact_registration(line):
    if b"Personal License" in line or b"Company License" in line:
        return b"[registered license banner redacted]\n"
    return line


def command(argv, cwd, root, filename, *, env=None, command_line=None, console=True):
    argv = list(map(str, argv))
    start = perf_counter()
    log = root / filename
    exit_code = None
    error = None
    with log.open("xb") as stream:
        try:
            with subprocess.Popen(command_line or argv, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as child:
                for line in child.stdout:
                    line = redact_registration(line)
                    stream.write(line)
                    if console:
                        sys.stdout.buffer.write(line)
                        sys.stdout.buffer.flush()
                exit_code = child.wait()
        except OSError as exc:
            error = str(exc)
            stream.write((error + "\n").encode("utf-8"))
    return {"argv": argv, "cwd": str(cwd), "exit_code": exit_code, "launch_error": error,
            "wall_seconds": round(perf_counter() - start, 3), "log": artifact(log, root), "log_sha256": sha256(log)}
