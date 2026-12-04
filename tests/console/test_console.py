"""Exercise the built console through its public command line."""

import hashlib
import json
import shutil
import signal
import subprocess
import sys
import tempfile
import time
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

    def run_regionvm_console(self, *args, expected, report_root=None):
        if report_root is None:
            report_root = self.cwd / "regionvm-reports"
        return self.run_console(*args, "-rvm-report", str(report_root), expected=expected)

    def test_usage(self):
        output = self.run_console(expected=1)
        for option in (b"-pf", b"-sf", b"-lf", b"-bd", b"-wm", b"-we", b"-rvm-report"):
            self.assertIn(option, output)

    def test_missing_option_arguments(self):
        for option in ("-pf", "-sf", "-wm", "-lf", "-bd", "-rvm-report"):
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
                                  "-bd", "2024-02-29", "-we", "-rvm-report", "legacy-report", expected=0)
        self.assertIn(b"checked project managers", output)
        self.assertFalse((self.cwd / "legacy-report").exists())
        with (self.cwd / "output.exe").open("rb") as output:
            self.assertEqual(output.read(2), b"MZ")

    def test_regionvm_public_project_forms_preserve_output(self):
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        input_path = self.cwd / "app.exe"
        shutil.copyfile(fixtures / "win64-app-msvc-amd64", input_path)
        project_path = self.cwd / "order.vmp"
        output_path = self.cwd / "protected.exe"
        sentinel = b"previously published output\x00\xff"
        if sys.platform == "win32":
            cases = (
                # The entry at 0x1150 calls KERNEL32!GetModuleHandleA at 0x1156.
                ("0x1150", (b"[missing-external-call-descriptor]", b"[Region=order, RVA=0x1156]")),
                ("0x1000", (b"[unmodeled-source-exception-metadata]",
                            b"[Region=order, RVA=0x1000, RVA=0x1000, related RVA=0x8be0]")),
            )
        else:
            cases = (("0x1000", (b"[unsupported-regionvm-host]",)),)
        for member_rva, diagnostics in cases:
            with self.subTest(member_rva=member_rva):
                project_path.write_text(
                    '<Document Version="2"><Protection InputFileName="app.exe" VMBackend="regionvm">'
                    f'<Regions><Region Id="order"><Member RVA="{member_rva}"/></Region></Regions>'
                    '</Protection><Script><![CDATA[local project_name = "order"]]>'
                    '</Script></Document>', encoding="utf-8",
                )
                output_path.write_bytes(sentinel)
                old_mtime = output_path.stat().st_mtime_ns
                for args in ((project_path.name, output_path.name),
                             (input_path.name, output_path.name, "-pf", project_path.name)):
                    with self.subTest(args=args):
                        output = self.run_regionvm_console(*args, expected=1)
                        for diagnostic in diagnostics:
                            self.assertIn(diagnostic, output)
                        self.assertNotIn(b"Compiled", output)
                        self.assertEqual(output_path.read_bytes(), sentinel)
                        self.assertEqual(output_path.stat().st_mtime_ns, old_mtime)
                output_path.unlink()
                output = self.run_regionvm_console(project_path.name, output_path.name, expected=1)
                for diagnostic in diagnostics:
                    self.assertIn(diagnostic, output)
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
            ("", b"[unmodeled-source-exception-metadata]"),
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
                    '  local stage = core:outputFileName()\n'
                    '  assert(stage:match("%.tmp$"))\n'
                    '  local function directory(path)\n'
                    '    return vmprotect.extractFilePath(path):lower():gsub("/", string.char(92))\n'
                    '  end\n'
                    '  local project_directory = directory(core:projectFileName())\n'
                    '  assert(directory(stage):sub(-#project_directory) == project_directory)\n'
                    '  local staged_file = assert(io.open(stage, "rb"))\n'
                    '  staged_file:close()\n'
                    '  local official = assert(io.open("protected.exe", "rb"))\n'
                    '  assert(official:read("*a") == "existing protected program")\n'
                    '  official:close()\n'
                    '  assert(core:outputFile())\n'
                    '  local functions = core:outputArchitecture():functions()\n'
                    '  local member = assert(functions:itemByAddress(0x140001000))\n'
                    '  assert(member:needCompile())\n'
                    '  print("observed staged RegionVM member")\n' + mutation + '\nend\n'
                    ']]></Script></Document>', encoding="utf-8",
                )
                output = self.run_regionvm_console(project.name, output_path.name, expected=1)
                self.assertIn(b"observed staged RegionVM member", output)
                self.assertIn(reason, output)
                if not mutation:
                    self.assertIn(b"[Region=order, RVA=0x1000, RVA=0x1000, related RVA=0x2820]", output)
                self.assertEqual(output_path.read_bytes(), sentinel)
                self.assertEqual(list(self.cwd.glob(".~regionvm-*")), [])

    @unittest.skipUnless(sys.platform == "win32", "RegionVM console control events require Windows")
    def test_regionvm_ctrl_break_cancels_staged_compile(self):
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        shutil.copyfile(fixtures / "seh-x64", self.cwd / "app.exe")
        project = self.cwd / "order.vmp"
        project.write_text(
            '<Document><Protection InputFileName="app.exe" VMBackend="regionvm">'
            '<Regions><Region Id="order"><Member RVA="0x1000"/></Region></Regions>'
            '</Protection><Script><![CDATA[function OnBeforeCompilation()\n'
            '  assert(vmprotect.core():outputFileName():match("%.tmp$"))\n'
            '  local marker = assert(io.open("hook-ready", "w"))\n'
            '  marker:close()\n'
            '  local deadline = os.clock() + 10\n'
            '  repeat\n'
            '    local ready = io.open("hook-release", "r")\n'
            '    if ready then ready:close(); return end\n'
            '  until os.clock() > deadline\n'
            '  error("The control-event driver did not release the hook")\n'
            'end]]></Script></Document>', encoding="utf-8",
        )
        output_path = self.cwd / "protected.exe"
        output_path.write_bytes((self.cwd / "app.exe").read_bytes())
        old_hash = hashlib.sha256(output_path.read_bytes()).hexdigest()
        old_attributes = output_path.stat().st_file_attributes

        # The driver owns a hidden console so the product receives a real control event
        # even when unittest itself runs detached, and only the product receives it.
        startup = subprocess.STARTUPINFO()
        startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        driver = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "--drive-ctrl-break", str(executable)],
            cwd=self.cwd, creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=startup,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=25,
        )
        self.assertEqual(driver.returncode, 0, driver.stderr)
        result = json.loads(driver.stdout)
        self.assertEqual(result, {"exit_code": 1, "cancellation_reported": True, "compiled": False})
        self.assertEqual(hashlib.sha256(output_path.read_bytes()).hexdigest(), old_hash)
        self.assertEqual(output_path.stat().st_file_attributes, old_attributes)
        self.assertEqual(list(self.cwd.glob(".~regionvm-*.tmp")), [])
        report, = (self.cwd / "regionvm-reports").glob("*/evidence.json")
        evidence = json.loads(report.read_bytes())
        self.assertEqual(evidence["observed_hooks"], ["top-level", "OnBeforeCompilation"])
        self.assertEqual(evidence["stage"], "before-compilation")
        self.assertEqual(evidence["status"], "error")
        self.assertEqual(evidence["reason"], "regionvm-cancelled")
        self.assertFalse((report.parent / "publication.json").exists())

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
        for index, (source, children, reason) in enumerate(cases):
            with self.subTest(source=source, reason=reason):
                project.write_text('<Document><Protection InputFileName="' + source + '" VMBackend="regionvm">'
                                   + children + '</Protection></Document>', encoding="utf-8")
                report_root = self.cwd / f"selection-report-{index}"
                output = self.run_regionvm_console(project.name, "new.exe", expected=1, report_root=report_root)
                self.assertIn(reason, output)
                if sys.platform == "win32":
                    report = next(report_root.glob("*/evidence.json"))
                    evidence = json.loads(report.read_text(encoding="utf-8"))
                    self.assertEqual(evidence["input_sha256"], hashlib.sha256((self.cwd / source).read_bytes()).hexdigest())
                    self.assertEqual(evidence["project_sha256"], hashlib.sha256(project.read_bytes()).hexdigest())
                    self.assertIsNone(evidence["output_sha256"])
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
        output = self.run_regionvm_console(input_path.name, "new.exe", expected=1)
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
                output = self.run_regionvm_console("app.exe", "new.exe", expected=1)
                self.assertIn(b"[" + reason + b"]", output)
                self.assertFalse((self.cwd / "new.exe").exists())

        project.write_text(strict, encoding="utf-16")
        output = self.run_regionvm_console("app.exe", "new.exe", expected=1)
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
                output = self.run_regionvm_console(project.name, "new.exe", expected=1)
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
        output = self.run_regionvm_console(project.name, "new.exe", expected=1)
        reason = b"[missing-external-call-descriptor]" if sys.platform == "win32" else b"[unsupported-regionvm-host]"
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

    @unittest.skipUnless(sys.platform == "win32", "RegionVM evidence publication requires Windows")
    def test_regionvm_external_script_report_records_actual_hooks_and_inputs(self):
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        input_path = self.cwd / "app.exe"
        shutil.copyfile(fixtures / "win64-app-msvc-amd64", input_path)
        project = self.cwd / "order.vmp"
        entry_rva = 0x4C80
        seed = "0123456789abcdef" * 4
        project.write_text(
            '<Document Version="2"><Protection InputFileName="app.exe" VMCodeSectionName=".text" '
            'VMBackend="regionvm" RegionVMSeed="' + seed + '">'
            f'<Regions><Region Id="order"><Member RVA="{entry_rva:#x}"/></Region></Regions>'
            '</Protection><Script><![CDATA[error("embedded source ran")]]></Script></Document>',
            encoding="utf-8",
        )
        script = self.cwd / "override.lua"
        script.write_text(
            'print("external-top")\nfunction OnBeforeCompilation()\n'
            '  assert(vmprotect.core():outputFileName():match("%.tmp$"))\n'
            '  print("external-before")\nend\n', encoding="utf-8",
        )
        report_root = self.cwd / "evidence"
        invocations = ((project.name, "out.exe"), (input_path.name, "out.exe", "-pf", project.name))
        for args in invocations:
            output = self.run_regionvm_console(*args, "-sf", script.name, "-we", expected=1, report_root=report_root)
            self.assertIn(b"[unsupported-regionvm-code-section]", output)
            self.assertLess(output.index(b"external-top"), output.index(b"external-before"))
            self.assertNotIn(b"embedded source ran", output)
            self.assertFalse((self.cwd / "out.exe").exists())
        directories = list(report_root.iterdir())
        self.assertEqual(len(directories), 2)
        for run in directories:
            raw = (run / "evidence.json").read_text(encoding="utf-8")
            self.assertNotIn(seed, raw)
            evidence = json.loads(raw)
            coverage = json.loads((run / "coverage.json").read_text(encoding="utf-8"))
            self.assertEqual(evidence["run_id"], run.name)
            self.assertEqual(evidence["run_id"], coverage["run_id"])
            self.assertEqual(evidence["schema_version"], 1)
            self.assertEqual(evidence["scope"], "build")
            self.assertNotEqual(evidence["schema_kind"], coverage["schema_kind"])
            self.assertEqual(evidence["status"], "unsupported")
            self.assertEqual(evidence["reason"], "unsupported-regionvm-code-section")
            self.assertEqual(evidence["stage"], "policy")
            self.assertIsNone(coverage["build_seed"])
            self.assertIsNone(coverage["build_seed_mode"])
            self.assertTrue(evidence["effective_policy"]["flags"] & 0x100)
            self.assertEqual(evidence["effective_policy"]["code_section_name"], ".text")
            self.assertIsNone(evidence["publication_file"])
            self.assertFalse((run / "publication.json").exists())
            self.assertEqual(evidence["input_sha256"], hashlib.sha256(input_path.read_bytes()).hexdigest())
            self.assertEqual(evidence["project_sha256"], hashlib.sha256(project.read_bytes()).hexdigest())
            self.assertEqual(evidence["script_sha256"], hashlib.sha256(script.read_bytes()).hexdigest())
            self.assertRegex(evidence["configuration_sha256"], r"^[0-9a-f]{64}$")
            self.assertIsNone(evidence["output_sha256"])
            self.assertEqual(evidence["observed_hooks"], ["top-level", "OnBeforeCompilation"])
            source = json.loads((run / evidence["source_analysis_file"]).read_text(encoding="utf-8"))
            self.assertEqual(source["run_id"], run.name)
            self.assertTrue(source["accepted"])
            self.assertEqual(source["input_sha256"], evidence["input_sha256"])
            entry = next(row for row in source["instructions"] if row["rva"] == entry_rva)
            source_bytes = bytes.fromhex(entry["bytes"])
            offset = entry["file_offset"]
            self.assertEqual(entry["region_id"], "order")
            self.assertEqual(source_bytes, input_path.read_bytes()[offset:offset + len(source_bytes)])
            self.assertEqual(len(entry["operands"]), 3)
            lift = json.loads((run / evidence["source_lift_file"]).read_text(encoding="utf-8"))
            self.assertEqual(lift["run_id"], run.name)
            self.assertTrue(lift["complete"])
            self.assertEqual(lift["owned_instruction_count"], lift["lifted_instruction_count"])
            lifted_entry = next(block for region in lift["regions"] for block in region["blocks"] if block["rva"] == entry_rva)
            self.assertIsInstance(lifted_entry["input"]["rflags_rest"], int)
            self.assertIsInstance(lifted_entry["output"]["rflags_rest"], int)
            binding = json.loads((run / evidence["call_binding_file"]).read_text(encoding="utf-8"))
            self.assertEqual(binding["run_id"], run.name)
            self.assertTrue(binding["targets_matched"])
            self.assertEqual(binding["calls"], [])
            self.assertIsNone(binding["callee_signatures_verified"])
            self.assertEqual(coverage["denominator"]["frozen"], 1)
            self.assertIsNone(coverage["denominator"]["verified"])
            self.assertEqual(coverage["records"][0]["source_rva"], entry_rva)

    @unittest.skipUnless(sys.platform == "win32", "RegionVM staged publishing requires Windows")
    def test_regionvm_frozen_settings_and_report_failure_preserve_output(self):
        fixtures = Path(__file__).resolve().parents[1] / "fixtures"
        shutil.copyfile(fixtures / "seh-x64", self.cwd / "app.exe")
        project = self.cwd / "order.vmp"
        old_output = self.cwd / "protected.exe"
        old_output.write_bytes(b"unchanged despite hook failure")
        project.write_text(
            '<Document><Protection InputFileName="app.exe" VMBackend="regionvm">'
            '<Regions><Region Id="order"><Member RVA="0x1000"/></Region></Regions>'
            '</Protection><Script><![CDATA[function OnBeforeCompilation()\n'
            '  vmprotect.core():setOutputFileName("wrong.exe")\nend]]></Script></Document>',
            encoding="utf-8",
        )
        output = self.run_regionvm_console(project.name, old_output.name, expected=1)
        self.assertIn(b"[frozen-regionvm-config]", output)
        report = next((self.cwd / "regionvm-reports").glob("*/evidence.json"))
        self.assertEqual(json.loads(report.read_text(encoding="utf-8"))["reason"], "frozen-regionvm-config")
        self.assertFalse((self.cwd / "wrong.exe").exists())
        self.assertEqual(old_output.read_bytes(), b"unchanged despite hook failure")
        self.assertEqual(list(self.cwd.glob(".~regionvm-*")), [])

        unavailable_root = self.cwd / "not-a-directory"
        unavailable_root.write_bytes(b"preserve this report path")
        output = self.run_regionvm_console(project.name, old_output.name, expected=1, report_root=unavailable_root)
        self.assertIn(b"[regionvm-report-write-failed]", output)
        self.assertEqual(unavailable_root.read_bytes(), b"preserve this report path")
        self.assertEqual(old_output.read_bytes(), b"unchanged despite hook failure")

    @unittest.skipUnless(sys.platform == "win32", "RegionVM evidence publication requires Windows")
    def test_regionvm_configuration_failure_reports_only_observed_inputs(self):
        project = self.cwd / "order.vmp"
        project.write_bytes(b'<Document><Protection VMBackend="regionvm" RegionVMProfile="bootstrap"/></Document>')
        output = self.run_regionvm_console(project.name, "new.exe", expected=1)
        self.assertIn(b"[invalid-regionvm-profile]", output)
        report = next((self.cwd / "regionvm-reports").iterdir())
        evidence = json.loads((report / "evidence.json").read_text(encoding="utf-8"))
        coverage = json.loads((report / "coverage.json").read_text(encoding="utf-8"))
        self.assertEqual(evidence["project_sha256"], hashlib.sha256(project.read_bytes()).hexdigest())
        self.assertIsNone(evidence["input_sha256"])
        self.assertIsNone(evidence["script_sha256"])
        self.assertIsNone(evidence["output_sha256"])
        self.assertIsNone(coverage["requested_profile"])
        self.assertIsNone(coverage["denominator"]["requested"])
        self.assertFalse((self.cwd / "new.exe").exists())


def drive_ctrl_break(console):
    with subprocess.Popen(
        [console, "order.vmp", "protected.exe", "-rvm-report", "regionvm-reports"],
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    ) as child:
        try:
            deadline = time.monotonic() + 10
            while not Path("hook-ready").exists():
                if child.poll() is not None or time.monotonic() > deadline:
                    raise RuntimeError("The product did not reach the staged compilation hook")
                time.sleep(0.01)
            child.send_signal(signal.CTRL_BREAK_EVENT)
            # Windows dispatches console control events on another thread.
            time.sleep(0.25)
            Path("hook-release").touch()
            output, _ = child.communicate(timeout=10)
        finally:
            if child.poll() is None:
                child.kill()
    print(json.dumps({
        "exit_code": child.returncode,
        "cancellation_reported": b"[regionvm-cancelled]" in output,
        "compiled": b"Compiled" in output,
    }))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--drive-ctrl-break":
        drive_ctrl_break(sys.argv[2])
        sys.exit()
    if len(sys.argv) < 2:
        sys.exit("usage: python test_console.py PATH_TO_CONSOLE [unittest options]")
    executable = Path(sys.argv.pop(1)).resolve(strict=True)
    unittest.main()
