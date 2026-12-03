"""Regression tests for engineering evidence decisions that do not require MSBuild."""

import argparse
from pathlib import Path
import tempfile
import unittest

from engineering_evidence import artifact, verified_artifact, write_json
from engineering_product import mechanism_coverage, registered_business_case, request_coverage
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

    def test_circuit_families_consume_only_observed_publications(self):
        def observed(kind, family, *, source="original", window="window-a", run=None, product=None):
            return {
                "name": f"{kind}-multiple-output-circuit", "format": kind, "outcome": "published",
                "status": "pass", "native_execution_status": "pass",
                "arithmetic_selection": {
                    "format": kind, "run_id": run or kind, "product_pe_sha256": product or kind,
                    "input_pe_sha256": source, "region_id": "multiple-output-circuit",
                    "selected_candidate": 6, "carry_family": family, "local_circuit": "shannon",
                    "window_graph_sha256": window, "selected_native_sha256": family,
                    "source_arithmetic_windows": [{"source_window_sha256": window}],
                },
            }

        def circuit(requests):
            return next(item for item in mechanism_coverage(requests, {}) if item["kind"] == "multiple-output-circuit")

        original = observed("exe", "ripple")
        same_family = circuit([original, observed("dll", "ripple"), original])["arithmetic_selection"]
        self.assertEqual(same_family["selection_count"], 2)
        self.assertEqual(same_family["observed_carry_families"], ["ripple"])
        self.assertEqual(same_family["missing_carry_families"], ["grouped"])
        same_pe = circuit([original, observed("exe", "ripple", run="replay")])["arithmetic_selection"]
        group = same_pe["same_source_window_groups"][0]
        self.assertEqual(group["selected_products_by_family"], {"ripple": ["exe"]})
        self.assertFalse(group["two_families_selected"])
        both = circuit([original, observed("exe", "grouped", run="second", product="second")])
        self.assertEqual(both["native_witness_checks"][0]["status"], "pass")
        self.assertEqual(both["native_witness_checks"][1]["status"], "blocked")
        self.assertEqual(both["status"], "blocked")

        for alternate in (observed("exe", "grouped", run="second", product="second", window="window-b"),
                          observed("exe", "grouped", run="second", product="second", source="other-original"),
                          observed("dll", "grouped")):
            result = circuit([original, alternate])
            self.assertEqual(result["arithmetic_selection"]["observed_carry_families"], ["grouped", "ripple"])
            self.assertEqual(result["native_witness_checks"][0]["status"], "blocked")
        conflict = circuit([original, observed("dll", "grouped", product="exe")])
        self.assertEqual(conflict["arithmetic_selection"]["conflicting_product_pe_sha256"], ["exe"])
        self.assertEqual(conflict["native_witness_checks"][0]["status"], "fail")
        conflict = circuit([original, observed("dll", "grouped", run="exe")])
        self.assertEqual(conflict["arithmetic_selection"]["conflicting_run_ids"], ["exe"])
        self.assertEqual(conflict["arithmetic_selection"]["selection_count"], 0)
        self.assertEqual(conflict["native_witness_checks"][0]["status"], "fail")

    def test_historical_business_project_must_match_its_xml_declarations(self):
        circuit = {"id": "multiple-output-circuit", "members": ["FixtureCircuit"]}
        declared = [("multiple-output-circuit", "MapAddress=FixtureCircuit")]
        self.assertEqual(registered_business_case(circuit, declared), "multiple-output-circuit")
        with self.assertRaises(ValueError):
            registered_business_case({**circuit, "business_case": "pure-window-two-arms"}, declared)
        with self.assertRaises(ValueError):
            registered_business_case(circuit, [("other-region", "MapAddress=FixtureCircuit")])
        negative = {"id": "c07-record-stream-missing-callback-evidence", "members": ["FixtureProcessBatch"],
                    "expected_rejection": "unverified-effect-claim"}
        batch = [("c07-record-stream", "MapAddress=FixtureProcessBatch")]
        self.assertEqual(registered_business_case(negative, batch), "c07-record-stream")
        with self.assertRaises(ValueError):
            registered_business_case({**negative, "expected_rejection": "wrong-reason"}, batch)


if __name__ == "__main__":
    unittest.main()
