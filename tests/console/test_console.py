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
        output = b"\n".join(line for line in result.stdout.splitlines()
                            if b"Personal License" not in line and b"Company License" not in line)
        self.assertEqual(result.returncode, expected, output)
        return output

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
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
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

    def test_regionvm_public_project_forms_preserve_output(self):
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        input_path = self.cwd / "app.exe"
        shutil.copyfile(fixtures / "win64-app-msvc-amd64", input_path)
        project_path = self.cwd / "order.vmp"
        project_path.write_text(
            '<Document Version="2"><Protection InputFileName="app.exe" VMBackend="regionvm">'
            '<Regions><Region Id="order"><Member RVA="0x1000"/></Region></Regions>'
            '</Protection><Script><![CDATA[local project_name = "order"]]>'
            '</Script></Document>', encoding="utf-8",
        )
        output_path = self.cwd / "protected.exe"
        sentinel = b"previously published output\x00\xff"
        reason = b"[backend-not-ready]" if sys.platform == "win32" else b"[unsupported-regionvm-host]"
        output_path.write_bytes(sentinel)
        old_mtime = output_path.stat().st_mtime_ns
        for args in ((project_path.name, output_path.name),
                     (input_path.name, output_path.name, "-pf", project_path.name)):
            with self.subTest(args=args):
                output = self.run_console(*args, expected=1)
                self.assertIn(reason, output)
                self.assertNotIn(b"Compiled", output)
                self.assertEqual(output_path.read_bytes(), sentinel)
                self.assertEqual(output_path.stat().st_mtime_ns, old_mtime)
        output_path.unlink()
        output = self.run_console(project_path.name, output_path.name, expected=1)
        self.assertIn(reason, output)
        self.assertFalse(output_path.exists())

    @unittest.skipUnless(sys.platform == "win32", "RegionVM staged publishing requires Windows")
    def test_regionvm_hook_observes_selection_and_discarded_stage(self):
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        shutil.copyfile(fixtures / "seh-x64", self.cwd / "app.exe")
        project = self.cwd / "order.vmp"
        output_path = self.cwd / "protected.exe"
        sentinel = b"existing protected program"
        output_path.write_bytes(sentinel)
        cases = (
            ("", b"[backend-not-ready]"),
            ("member:setNeedCompile(false)", b"[region-selection-conflict]"),
            ("member:destroy()", b"[region-selection-conflict]"),
            ("member:destroy()\nassert(functions:addByAddress(0x140001000))", b"[region-selection-conflict]"),
            ('error("staged hook failed")', b"staged hook failed"),
        )
        for mutation, reason in cases:
            with self.subTest(mutation=mutation):
                project.write_text(
                    '<Document><Protection InputFileName="app.exe" VMBackend="regionvm">'
                    '<Regions><Region Id="order"><Member RVA="0x1000"/></Region></Regions>'
                    '</Protection><Script><![CDATA[\n'
                    'function OnBeforeCompilation()\n'
                    '  local core = vmprotect.core()\n'
                    '  assert(core:outputFileName():match("%.tmp$"))\n'
                    '  assert(core:outputFile())\n'
                    '  local functions = core:outputArchitecture():functions()\n'
                    '  local member = assert(functions:itemByAddress(0x140001000))\n'
                    '  assert(member:needCompile())\n'
                    '  print("observed staged RegionVM member")\n' + mutation + '\nend\n'
                    ']]></Script></Document>', encoding="utf-8",
                )
                output = self.run_console(project.name, output_path.name, expected=1)
                self.assertIn(b"observed staged RegionVM member", output)
                self.assertIn(reason, output)
                self.assertEqual(output_path.read_bytes(), sentinel)
                self.assertEqual(list(self.cwd.glob(".~regionvm-*")), [])

    def test_regionvm_rejects_before_creating_stage_for_selection_conflicts(self):
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        shutil.copyfile(fixtures / "seh-x64", self.cwd / "app.exe")
        shutil.copyfile(fixtures / "seh-x86", self.cwd / "other.exe")
        project = self.cwd / "order.vmp"
        region = '<Regions><Region Id="order"><Member RVA="0x1000"/></Region></Regions>'
        cases = (
            ("app.exe", "", b"[empty-region-selection]"),
            ("other.exe", region, b"[unsupported-regionvm-input]"),
            ("app.exe", '<Procedures><Procedure Address="0x140001000" CompilationType="1"/>'
             '<Procedure Address="0x140001000" CompilationType="0"/></Procedures>' + region,
             b"[region-selection-conflict]"),
        )
        for source, children, reason in cases:
            with self.subTest(source=source, reason=reason):
                project.write_text('<Document><Protection InputFileName="' + source + '" VMBackend="regionvm">'
                                   + children + '</Protection></Document>', encoding="utf-8")
                output = self.run_console(project.name, "new.exe", expected=1)
                self.assertIn(reason, output)
                self.assertFalse((self.cwd / "new.exe").exists())
                self.assertEqual(list(self.cwd.glob(".~regionvm-*")), [])

    def test_malformed_regionvm_sidecar_fails_before_legacy_compilation(self):
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        input_path = self.cwd / "app.exe"
        shutil.copyfile(fixtures / "win64-app-msvc-amd64", input_path)
        sidecar = self.cwd / "app.exe.vmp"
        sidecar.write_text(
            '<Document><Protection Broken=><Regions><Region Id="order">'
            '<Member RVA="0x1000"/></Region></Regions></Protection></Document>', encoding="utf-8",
        )
        output = self.run_console(input_path.name, "new.exe", expected=1)
        self.assertIn(b"[invalid-project-xml]", output)
        self.assertIn(b"app.exe.vmp", output)
        self.assertFalse((self.cwd / "new.exe").exists())

    def test_regionvm_metadata_in_invalid_xml_placement_fails_closed(self):
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        shutil.copyfile(fixtures / "win64-app-msvc-amd64", self.cwd / "app.exe")
        project = self.cwd / "app.exe.vmp"
        strict = ('<Document><Protection InputFileName="app.exe" VMBackend="regionvm">'
                  '<Regions><Region Id="order"><Member RVA="0x1000"/></Region></Regions>'
                  '</Protection></Document>')
        cases = (
            ('<Document><Protection><Procedures VMBackend="regionvm"/></Protection></Document>',
             b"misplaced-regionvm-config"),
            ('<Document><Protection><Procedures><RegionVMInterfaces Version="1"/>'
             '</Procedures></Protection></Document>', b"misplaced-regionvm-config"),
            ("leading garbage" + strict, b"invalid-project-xml"),
            (strict + "trailing garbage", b"invalid-project-xml"),
            (strict + "<AnotherRoot/>", b"invalid-project-xml"),
            ('<Document><Protection VMBackend="legacy&#0;regionvm"/></Document>',
             b"invalid-project-xml"),
        )
        for project_xml, reason in cases:
            with self.subTest(project_xml=project_xml):
                project.write_text(project_xml, encoding="utf-8")
                output = self.run_console("app.exe", "new.exe", expected=1)
                self.assertIn(b"[" + reason + b"]", output)
                self.assertFalse((self.cwd / "new.exe").exists())

        project.write_text(strict, encoding="utf-16")
        output = self.run_console("app.exe", "new.exe", expected=1)
        self.assertIn(b"[invalid-project-xml]", output)
        self.assertFalse((self.cwd / "new.exe").exists())

    def test_regionvm_xml_references_are_validated_and_decoded(self):
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        shutil.copyfile(fixtures / "win64-app-msvc-amd64", self.cwd / "app.exe")
        project = self.cwd / "refs.vmp"
        start = '<Document><Protection InputFileName="app.exe" VMBackend="regionvm">'
        end = '</Protection></Document>'
        invalid = (
            '<Regions><Region Id="a&unknown;"><Member RVA="0x1000"/></Region></Regions>',
            '<Regions><Region Id="a& b"><Member RVA="0x1000"/></Region></Regions>',
            '<Regions><Region Id="a&amp"><Member RVA="0x1000"/></Region></Regions>',
            '<Regions><Region Id="a&AMP;"><Member RVA="0x1000"/></Region></Regions>',
            '<Regions><Region Id="a&#xD800;"><Member RVA="0x1000"/></Region></Regions>',
            '<Documentation>a&unknown;</Documentation>',
            '<Documentation>a& b</Documentation>',
        )
        for markup in invalid:
            with self.subTest(markup=markup):
                project.write_text(start + markup + end, encoding="utf-8")
                output = self.run_console(project.name, "new.exe", expected=1)
                self.assertIn(b"[invalid-project-xml]", output)
                self.assertFalse((self.cwd / "new.exe").exists())

        project.write_text(
            start + '<Regions><Region Id="a&amp;&lt;&gt;&quot;&apos;&#65;&#x42;&#x1f680;&amp;unknown;">'
            '<Member RVA="0x13ec"/></Region></Regions>'
            '<RegionVMInterfaces Version="1">'
            '<CallbackDescriptor Id="cb" Region="a&#38;&#60;&#62;&#34;&#39;AB\U0001f680&#x26;unknown;"'
            ' RVA="0x13ec" ABI="win64" VarArgs="false" Returns="void"/>'
            '</RegionVMInterfaces><Documentation><![CDATA[&unknown; &]]></Documentation>' + end,
            encoding="utf-8",
        )
        output = self.run_console(project.name, "new.exe", expected=1)
        reason = b"[backend-not-ready]" if sys.platform == "win32" else b"[unsupported-regionvm-host]"
        self.assertIn(reason, output)
        self.assertFalse((self.cwd / "new.exe").exists())

    def test_legacy_project_text_can_mention_regionvm(self):
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        input_name = "win32-app-test1-i386"
        shutil.copyfile(fixtures / input_name, self.cwd / input_name)
        (self.cwd / "legacy.vmp").write_text(
            '<Document Version="2"><Protection InputFileName="win32-app-test1-i386" Options="0">'
            '<!-- <Protection VMBackend="regionvm"/> -->'
            '<Documentation Note="VMBackend and RegionVMInterfaces &unknown;">&lt;Regions/&gt; &</Documentation>'
            '</Protection><Script><![CDATA[local example = [[<Regions> VMBackend="regionvm"]]]]>'
            '</Script></Document>', encoding="utf-8",
        )
        self.run_console("legacy.vmp", "legacy.exe", expected=0)
        self.assertEqual((self.cwd / "legacy.exe").read_bytes()[:2], b"MZ")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: python test_console.py PATH_TO_CONSOLE [unittest options]")
    executable = Path(sys.argv.pop(1)).resolve(strict=True)
    unittest.main()
