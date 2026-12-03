"""Exercise the built console through its public command line."""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class ConsoleTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.cwd = Path(self.directory.name)

    def run_console(self, *args, expected):
        result = subprocess.run(
            [str(executable), *args], cwd=self.cwd, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, timeout=60,
        )
        self.assertEqual(result.returncode, expected, result.stdout)
        return result.stdout

    def test_usage(self):
        output = self.run_console(expected=1)
        for option in (b"-pf", b"-sf", b"-lf", b"-bd", b"-wm", b"-we"):
            self.assertIn(option, output)

    def test_missing_option_arguments(self):
        for option in ("-pf", "-sf", "-wm", "-lf", "-bd"):
            with self.subTest(option=option):
                output = self.run_console("input.exe", option, expected=1)
                self.assertIn(option.encode(), output)

    def test_invalid_build_date(self):
        output = self.run_console("input.exe", "-bd", "2023-02-29", expected=1)
        self.assertIn(b"-bd", output)

    def test_missing_project_and_license_files(self):
        for option in ("-pf", "-lf"):
            with self.subTest(option=option):
                output = self.run_console("input.exe", option, "missing.xml", expected=1)
                self.assertIn(b"missing.xml", output)

    def test_compile_project_to_named_output(self):
        fixtures = Path(__file__).resolve().parents[1] / "test-binaries"
        input_name = "win32-app-test1-i386"
        project_name = input_name + ".vmp"
        for name in (input_name, project_name):
            shutil.copyfile(fixtures / name, self.cwd / name)
        (self.cwd / "licenses.xml").write_text(
            "<Document><LicenseManager/></Document>", encoding="utf-8",
        )
        (self.cwd / "check.lua").write_text(
            "function OnBeforeCompilation()\n"
            "    assert(vmprotect.core():licenses():count() == 0)\n"
            "    assert(vmprotect.core():files():count() == 0)\n"
            "    print('checked project managers')\n"
            "end\n", encoding="utf-8",
        )
        output = self.run_console(input_name, "output.exe", "-pf", project_name,
                                  "-sf", "check.lua", "-lf", "licenses.xml",
                                  "-bd", "2024-02-29", "-we", expected=0)
        self.assertIn(b"checked project managers", output)
        with (self.cwd / "output.exe").open("rb") as output:
            self.assertEqual(output.read(2), b"MZ")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: python test_console.py PATH_TO_CONSOLE [unittest options]")
    executable = Path(sys.argv.pop(1)).resolve(strict=True)
    unittest.main()
