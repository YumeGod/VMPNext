#!/usr/bin/env python3
from pathlib import Path
import subprocess
import sys


if __name__ == "__main__":
    arguments = [
        sys.executable, "-m", "SCons", "-f", "Sconstruct-x86disasm",
        f"release={int('release' in sys.argv[1:])}",
        f"amd64={int('x64' in sys.argv[1:])}",
    ]
    if "clean" in sys.argv[1:]:
        arguments.append("-c")
    sys.exit(subprocess.run(arguments, cwd=Path(__file__).resolve().parent).returncode)
