"""Regression tests for engineering evidence decisions that do not require MSBuild."""

import argparse
from pathlib import Path
import tempfile
import unittest

from engineering_evidence import artifact, verified_artifact, write_json
from engineering_product import mechanism_coverage, request_coverage
from run import run_id, status, suite_records


class EngineeringEvidenceTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_gtest_requires_matching_executed_cases(self):
        xml = self.root / "core.xml"
        xml.write_text(
            '<testsuites tests="3"><testsuite name="RegionVMUnitPrivateMemory">'
            '<testcase name="Pass" status="run"/>'
            '<testcase name="Skipped" status="run" result="skipped"><skipped/></testcase>'
            '<testcase name="Failure" status="run"><failure/></testcase>'
            '</testsuite></testsuites>', encoding="utf-8",
        )
        mixed = suite_records(xml, "RegionVMUnit*.*")
        self.assertEqual((mixed["matched"], mixed["executed"], mixed["passed"], mixed["status"]), (3, 2, 1, "fail"))
        zero = suite_records(xml, "RegionVMProduct*.*")
        self.assertEqual((zero["matched"], zero["executed"], zero["passed"], zero["status"]), (0, 0, 0, "fail"))

    def test_rejects_reused_ids_and_modified_artifacts(self):
        for rejected in ("", "..", "sub/run", "foo\\bar", "NUL", "Lpt1.other", "trailing.", "white space"):
            with self.subTest(rejected=rejected):
                with self.assertRaises(argparse.ArgumentTypeError):
                    run_id(rejected)
        report = self.root / "record.json"
        write_json(report, {"status": "pass"})
        identity = artifact(report, self.root)
        with self.assertRaises(FileExistsError):
            write_json(report, {"status": "fail"})
        self.assertEqual(verified_artifact(identity, self.root), report)
        report.write_text('{"status": "fail"}', encoding="utf-8")
        with self.assertRaises(ValueError):
            verified_artifact(identity, self.root)

    def test_single_request_requires_exact_report_identity_and_members(self):
        output = self.root / "product"
        report = output / "request" / "ID"
        report.mkdir(parents=True)
        row = {"report_count": 1, "report_dir": "request/ID", "build": {"run_id": "ID"}}
        records = [{"region_id": "valid", "input_selector": "MapAddress=Exit"},
                   {"region_id": "missing", "input_selector": "MapAddress=Unknown"}]
        coverage = {"schema_version": 1, "scope": "build", "schema_kind": "regionvm-build-request-coverage",
                    "run_id": "ID", "actual_profile": None, "records": records,
                    "denominator": dict.fromkeys(("requested", "parsed", "resolved", "frozen", "materialized", "linked", "verified"))}
        coverage["denominator"].update(requested=2, parsed=2, resolved=0)
        evidence = {"schema_version": 1, "scope": "build", "schema_kind": "regionvm-build-result",
                    "run_id": "ID", "configuration_sha256": None}
        write_json(report / "evidence.json", evidence)
        write_json(report / "coverage.json", coverage)
        declared = [(item["region_id"], item["input_selector"]) for item in records]
        self.assertEqual(request_coverage(row, output, declared)["records"], records)
        with self.assertRaises(ValueError):
            request_coverage(row, output, declared[:1])
        (report / "evidence.json").unlink()
        with self.assertRaises(FileNotFoundError):
            request_coverage(row, output, declared)
        write_json(report / "evidence.json", {**evidence, "run_id": "other"})
        with self.assertRaises(ValueError):
            request_coverage(row, output, declared)

    def test_business_result_does_not_supply_a_mechanism_trajectory(self):
        rows = [{"name": f"{kind}-multiple-output-circuit", "outcome": "published", "format": kind,
                 "status": "blocked", "native_execution_status": "pass",
                 "protected_execution": {"behavior_matches": True}} for kind in ("exe", "dll")]
        result = {record["kind"]: record for record in mechanism_coverage(rows, {})}
        checked = result["multiple-output-circuit"]
        self.assertEqual(len(checked["loaded_requests"]), 2)
        self.assertEqual(checked["status"], "blocked")
        self.assertIn("executed-consumer-locations", checked["missing_native_witnesses"])
        self.assertEqual(status("pass", checked["status"]), "blocked")
        self.assertEqual(status("pass", "blocked", "fail"), "fail")
        self.assertTrue(all(sample["status"] == "blocked" for sample in checked["native_samples"]))

        disagreement = {"required_product_mechanisms": {"multiple-output-circuit": {"native_cases": ["wrong-sample"]}}}
        result = {record["kind"]: record for record in mechanism_coverage(rows, disagreement)}
        self.assertEqual(result["multiple-output-circuit"]["status"], "fail")


if __name__ == "__main__":
    unittest.main()
