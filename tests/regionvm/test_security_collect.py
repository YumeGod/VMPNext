"""Software-only tests. Modeled custody records do not represent an evaluation."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout
import hashlib
import io
import json
from pathlib import Path, PureWindowsPath
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4
from zipfile import ZipFile

from engineering_evidence import artifact
from security_blind_package import MissingPackageInput, canonical_bytes
from security_collect import batch_input, collect, load_prepared, read_preparation, verify_history
from security_custody_trust import windows_local_volume


REPOSITORY = Path(__file__).resolve().parents[2]
RUNNER = REPOSITORY / "tests/regionvm/run.py"
SPEC = REPOSITORY / "docs/regionvm/IMPLEMENTATION_SPEC.md"
DRAFT = REPOSITORY / "docs/regionvm/VALIDATION_PROTOCOL.json"


def encode(path, value):
    path.write_bytes(canonical_bytes(value))


def load(path):
    return json.loads(path.read_bytes())


def digest(value):
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


class SecurityCollectTest(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory(prefix="regionvm-collect-test-")
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        self.runs = self.root / "runs"
        self.room = self.root / "custodian"
        self.input = self.root / "incoming"
        self.run = self.runs / "modeled"
        for directory in (self.room, self.input, self.run / "intake"):
            directory.mkdir(parents=True)

    def command(self, run_id="modeled", **kwargs):
        args = [sys.executable, str(RUNNER), "--phase", "security", "--action", "collect", "--run-id", run_id,
                "--out-root", str(self.runs), "--submissions", str(self.input)]
        for key, value in kwargs.items():
            args.extend(("--" + key.replace("_", "-"), str(value)))
        process = subprocess.run(args, capture_output=True, cwd=REPOSITORY, timeout=20)
        outcome = json.loads(process.stdout)
        self.assertEqual(outcome["exit_code"], process.returncode, process.stderr)
        return outcome

    def prepare_model(self, material_scope="software-fixture"):
        """Model consumed evidence and use only inert text as package contents."""
        self.material_scope = material_scope
        value = load(DRAFT)
        value["freeze"].update(status="frozen", primary_B="Virtualization")
        domains = [{"id": str(i), "held_out": i < 2} for i in range(6)]
        roster = [{"id": f"analyst-{i}"} for i in range(5)]
        workloads = [{"id": f"w-{i}", "domain": str(i // 4), "source_sha256": digest(i)} for i in range(24)]
        corpus = {"domains": domains, "workloads": workloads}
        tasks, assignments, approvals, payloads, blobs = [], [], [], [], []
        for i, workload in enumerate(workloads):
            arms = ["N", "B", "R", "F", "M", "F", "F"]
            if not i:
                arms += ["A_rewrite", "A_circuit", "A_predication", "A_scan"]
            for slot, arm in enumerate(arms):
                blind = f"opaque-{i}-{slot}"
                raw = f"Software fixture for {blind} only.".encode()
                identity = {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
                uri = f"payload/{blind}.bin"
                actor = f"analyst-{(i + slot) % 5}" if slot < 5 else None
                assigned = {"blind_id": blind, "artifact_id": blind}
                task = {**assigned, "workload": workload["id"], "arm": arm, "artifact_sha256": identity["sha256"],
                        "source_sha256": workload["source_sha256"], "analyst_id": actor,
                        "seed": digest([i, slot]) if arm == "F" else None}
                tasks.append(task)
                assignments.append(assigned)
                approvals.append({"id": blind, **identity})
                payloads.append({"blind_id": blind, "uri": uri, **identity})
                blobs.append((uri, raw))
        with ZipFile(self.run / "blind-package.zip", "w") as packed:
            manifest = {"scope": "regionvm-blind-package", "schema_version": 1, "entries": payloads}
            packed.writestr("manifest.json", canonical_bytes(manifest))
            for uri, raw in blobs:
                packed.writestr(uri, raw)
        assignment = {"scope": "regionvm-blind-assignment", "schema_version": 1, "assignments": assignments}
        assignment_sha = digest(assignment)
        handoff = {"scope": "regionvm-blind-handoff", "schema_version": 1, "assignment_sha256": assignment_sha,
                   "approved_artifacts": approvals}
        index = {"scope": "regionvm-evaluation-index", "schema_version": 1, "assignment_sha256": assignment_sha,
                 "corpus": corpus, "analysts": roster, "tasks": tasks}
        custody = {"scope": "regionvm-independent-data-custody", "schema_version": 1, "custodian_id": "test-custodian",
                   "custodian_principal": {"kind": "windows-sid", "id": "S-1-5-21-1-2-3-1001"},
                   "material_scope": material_scope, "collection_ledger": "custodian",
                   "environment_retry": {"allowed_previous_states": ["environment_error"], "max_retries": 1}}
        roles = {"blind_assignment_manifest": assignment, "blind_handoff_record": handoff,
                 "evaluation_index": index, "independent_data_custody": custody}
        value["freeze"].update(hidden_corpus_commitment=digest(corpus), analyst_roster_commitment=digest(roster),
                               allocation_commitment=assignment_sha)
        references, materials = {}, {}
        for name, instance in roles.items():
            path = self.root / (name + ".json")
            encode(path, instance)
            ref = artifact(path, self.root)
            references[name] = ref
            materials[name] = {"source_uri": ref["uri"], "identity": {k: ref[k] for k in ("bytes", "sha256")},
                               "role_binding": "declared-by-protocol", "entry": None, "expected_entry_sha256": None}
        value["freeze"]["evidence_refs"] = references
        encode(self.run / "intake/protocol.json", value)
        protocol = artifact(self.run / "intake/protocol.json", self.run)
        common = {"run_id": self.run.name, "schema_version": 1, "git_commit": "f" * 40,
                  "spec_sha256": hashlib.sha256(SPEC.read_bytes()).hexdigest()}
        package = artifact(self.run / "blind-package.zip", self.run)
        prepared = {**common, "action": "prepare", "scope": "independent-security-protocol-prepare",
                    "status": "pass", "exit_code": 0, "protocol_sha256": protocol["sha256"],
                    "prepare": {"receipt": protocol, "materials": materials, "missing": []},
                    "blind_package_eligibility": {"status": "pass"},
                    "blind_package": {"status": "pass", "disposition": "prepared", "artifact": package, "assignment_sha256": assignment_sha,
                                      "manifest_sha256": digest(manifest)}}
        encode(self.run / "security-report.json", prepared)
        encode(self.run / "evidence.json", {**common, "status": "pass", "exit_code": 0, "action": "prepare", "phase": "security",
                                           "security_report": artifact(self.run / "security-report.json", self.run)})
        encode(self.run / "coverage.json", {**common, "scope": "protocol-receipt"})
        encode(self.run / "replay.json", {**common, "protocol_snapshot": protocol, "protocol_sha256": protocol["sha256"],
                                         "protocol_reference_directory": str(self.root),
                                         "argv": ["python", "run.py", "--protocol", str(self.root / "protocol.json"),
                                                  "--protocol-sha256", protocol["sha256"]]})
        self.binding = {"run_id": self.run.name, "protocol_sha256": protocol["sha256"],
                        "assignment_sha256": assignment_sha, "package_sha256": package["sha256"]}
        self.tasks = tasks

    def attempt(self, task, name="attempt-01", state="submitted"):
        for file, raw in (("content.txt", b"Non-executable software fixture"), ("environment.json", b"{}"),
                          ("audit.txt", b"Modeled observation only")):
            target = self.input / file
            if not target.exists():
                target.write_bytes(raw)
        return {"blind_id": task["blind_id"], "artifact_sha256": task["artifact_sha256"],
                "analyst_id": task["analyst_id"] or "test-automation", "attempt_id": name,
                "channel": "analyst with tools", "goal": "independent_reconstruction", "state": state,
                "started_at": "2026-12-01T01:00:00+00:00", "finished_at": "2026-12-01T01:01:00Z",
                "submitted_at": "2026-12-01T01:01:02Z" if state == "submitted" else None,
                "wall_s": 60, "environment": artifact(self.input / "environment.json", self.input),
                "audit_log": artifact(self.input / "audit.txt", self.input),
                "submission": artifact(self.input / "content.txt", self.input) if state == "submitted" else None}

    def batch(self, attempts, authorize=True):
        data = {**self.binding, "scope": "regionvm-submission-batch", "schema_version": 1,
                "material_scope": self.material_scope, "attempts": attempts}
        encode(self.input / "submissions.json", data)
        manifest_hash = artifact(self.input / "submissions.json", self.input)["sha256"]
        if authorize:
            encode(self.room / (manifest_hash + ".json"), {**self.binding, "scope": "regionvm-authorized-collection-batch",
                                                          "schema_version": 1, "material_scope": self.material_scope,
                                                          "custodian_id": "test-custodian", "issued_at": "2026-12-01T02:00:00Z",
                                                          "authorized_analyst_ids": sorted({row["analyst_id"] for row in attempts}),
                                                          "manifest_sha256": manifest_hash})
        return manifest_hash

    def receipt(self, outcome):
        return load(self.run / "collect" / outcome["step_id"] / "security-report.json")

    def test_missing_original_run_or_prepare_never_creates_a_replacement(self):
        response = self.command("missing-original")
        self.assertEqual(response["reason"], "existing-prepare-run-unavailable")
        self.assertFalse((self.runs / "missing-original").exists())
        existing = self.command()
        self.assertEqual(existing["exit_code"], 3)
        self.assertEqual(self.receipt(existing)["assessment_status"], "not_run")

    def test_authorized_partial_batch_is_retained_and_expected_replay_is_idempotent(self):
        self.prepare_model()
        first = self.attempt(self.tasks[0])
        self.batch([first], authorize=False)
        absent = self.command()
        self.assertIn("custodian-receipt-for-submission-batch-unavailable",
                      {row["reason"] for row in self.receipt(absent)["collection"]["missing"]})
        original = (self.run / "security-report.json").read_bytes()
        sha = self.batch([first])
        result = self.command(submissions_sha256=sha)
        report = self.receipt(result)
        self.assertEqual(result["exit_code"], 3)
        self.assertEqual(report["collection"]["material_scope"], "software-fixture")
        self.assertEqual(report["collection"]["receipt_status"], "accepted")
        row = report["collection"]["attempts"][0]
        self.assertEqual(row["attempt_hash"], first["submission"]["sha256"])
        self.assertIsNone(row["outcome"])
        self.assertEqual((self.run / "collect" / result["step_id"] / row["files"]["submission"]["uri"]).read_bytes(),
                         (self.input / "content.txt").read_bytes())
        replay = self.command()
        self.assertTrue(replay["idempotent_replay"])
        self.assertEqual(replay["step_id"], result["step_id"])
        self.assertEqual((self.run / "security-report.json").read_bytes(), original)
        self.batch([{**first, "attempt_id": "next-attempt"}])
        self.assertEqual(self.command(submissions_sha256=sha)["exit_code"], 2)

    def test_attempt_conflict_and_wrong_assignment_preserve_prior_receipt(self):
        self.prepare_model()
        first = self.attempt(self.tasks[0])
        self.batch([first])
        self.assertEqual(self.command()["exit_code"], 3)
        (self.input / "content.txt").write_bytes(b"Different inert submission")
        changed = self.attempt(self.tasks[0])
        bad = {**self.attempt(self.tasks[1]), "artifact_sha256": self.tasks[2]["artifact_sha256"]}
        self.batch([changed, bad])
        result = self.command()
        rows = self.receipt(result)["collection"]["attempts"]
        self.assertEqual(result["exit_code"], 2)
        self.assertEqual([row["reason"] for row in rows], ["conflicting-attempt-identity", "invalid-attempt-or-file-identity"])
        self.assertEqual(self.receipt(result)["collection"]["accepted_attempts_total"], 1)

    def test_frozen_environment_retry_and_full_software_collection(self):
        self.prepare_model()
        failure = self.attempt(self.tasks[0], "failed-environment", "environment_error")
        retry = {**self.attempt(self.tasks[0], "fixed-environment"), "retry_of": "failed-environment",
                 "started_at": "2026-12-01T01:02:00Z", "finished_at": "2026-12-01T01:03:00Z",
                 "submitted_at": "2026-12-01T01:03:02Z"}
        self.batch([retry])
        blocked = self.receipt(self.command())
        self.assertEqual(blocked["collection"]["attempts"][0]["reason"], "prior-attempt-for-authorized-retry-unavailable")
        self.batch([retry, failure, *(self.attempt(task) for task in self.tasks[1:])])
        outcome = self.command()
        report = self.receipt(outcome)
        self.assertEqual(outcome["exit_code"], 0)
        self.assertEqual(report["collection"]["accepted_attempts_total"], len(self.tasks) + 1)
        self.assertEqual(report["assessment_status"], "not_run")
        self.assertIsNone(report["decision"])
        self.assertEqual(report["collection"]["material_scope"], "software-fixture")

    def test_changed_package_or_raw_submission_cannot_be_accepted(self):
        self.prepare_model()
        first = self.attempt(self.tasks[0])
        self.batch([first])
        (self.input / "content.txt").write_bytes(b"Changed after the custodian issued the receipt")
        result = self.command()
        self.assertEqual(result["exit_code"], 2)
        self.assertEqual(self.receipt(result)["collection"]["attempts"][0]["receipt_status"], "invalid")
        with (self.run / "blind-package.zip").open("ab") as package:
            package.write(b"changed")
        invalid = self.command()
        self.assertEqual(invalid["exit_code"], 2)
        self.assertIn("invalid-prepared-run-package-or-assignment",
                      {row["reason"] for row in self.receipt(invalid)["collection"]["invalid"]})

    def test_replay_detects_missing_or_changed_preserved_material(self):
        self.prepare_model()
        self.batch([self.attempt(self.tasks[0])])
        first = self.command()
        reference = self.receipt(first)["collection"]["attempts"][0]["files"]["submission"]
        retained = self.run / "collect" / first["step_id"] / reference["uri"]
        retained.write_bytes(b"Changed retained copy")
        altered = self.command()
        self.assertEqual(altered["exit_code"], 2)
        self.assertIn("retained-collection-file-identity-mismatch",
                      {row["reason"] for row in self.receipt(altered)["collection"]["invalid"]})
        retained.unlink()
        absent = self.command()
        self.assertEqual(absent["exit_code"], 3)
        self.assertIn("retained-collection-file-unavailable",
                      {row["reason"] for row in self.receipt(absent)["collection"]["missing"]})

    def test_two_collectors_do_not_accept_the_same_attempt_twice(self):
        self.prepare_model()
        self.batch([self.attempt(self.tasks[0])])
        with ThreadPoolExecutor(max_workers=2) as workers:
            first, second = [call.result() for call in (workers.submit(self.command), workers.submit(self.command))]
        self.assertEqual(first["exit_code"], 3)
        self.assertEqual(second["exit_code"], 3)
        self.assertEqual(first["step_id"], second["step_id"])
        self.assertNotEqual(first["idempotent_replay"], second["idempotent_replay"])

    def test_same_local_material_cannot_become_independently_authorized_by_relabelling(self):
        self.prepare_model()
        rows = [self.attempt(task) for task in self.tasks]
        self.batch(rows)
        software = self.command()
        self.assertEqual(software["exit_code"], 0)
        self.assertEqual(self.receipt(software)["collection"]["material_scope"], "software-fixture")
        self.run = self.runs / f"untrusted-local-{uuid4().hex}"
        (self.run / "intake").mkdir(parents=True)
        self.prepare_model("independent-evaluation")
        self.assertEqual(rows, [self.attempt(task) for task in self.tasks])
        self.batch(rows)
        claimed = self.command(run_id=self.run.name)
        report = self.receipt(claimed)
        self.assertEqual(claimed["exit_code"], 3)
        self.assertIn("independent-preparation-trust-unavailable",
                      {item["reason"] for item in report["collection"]["missing"]})
        self.assertEqual(report["collection"]["accepted_attempts_total"], 0)
        self.assertIsNone(report["collection"]["material_scope"])
        self.assertIsNone(report["independent_authority_verified"])
        self.assertEqual(report["collection"]["file_receipt"]["scope"], "unverified-file-receipt")
        self.assertTrue(report["collection"]["file_receipt"]["files"])
        self.assertFalse((self.run / "collect" / claimed["step_id"] / "raw").exists())

    def modeled_trust(self, sha, include_batch=True):
        record = self.root / "outside-custody-fixed-values.json"
        document = {**self.binding, "custodian_id": "test-custodian",
                    "custodian_principal": {"kind": "windows-sid", "id": "S-1-5-21-1-2-3-1001"},
                    "preparation_evidence_sha256": artifact(self.run / "evidence.json", self.run)["sha256"],
                    "custody_receipt_sha256_by_manifest": {}}
        if include_batch:
            document["custody_receipt_sha256_by_manifest"][sha] = artifact(self.room / (sha + ".json"), self.room)["sha256"]
        encode(record, document)
        return record

    def test_provider_must_authenticate_both_the_preparation_and_the_custody_batch(self):
        # Stand-in for independently delivered pins, exercised only inside this unit test.
        self.prepare_model("independent-evaluation")
        sha = self.batch([self.attempt(self.tasks[0])])
        raw = self.room / (sha + ".json")
        preparatory = read_preparation(self.run, {"spec_sha256": hashlib.sha256(SPEC.read_bytes()).hexdigest()})
        local_custody = self.modeled_trust(sha, include_batch=False)
        with patch("security_custody_trust.independently_read_only", return_value=True):
            context = load_prepared(self.run, REPOSITORY, preparatory, local_custody)
            self.assertEqual(context["preparation_trust"]["sha256"], preparatory[-1])
            with self.assertRaisesRegex(MissingPackageInput, "independent-batch-authorization-unavailable"):
                batch_input(self.input, context, sha)
            local_custody = self.modeled_trust(sha)
            context = load_prepared(self.run, REPOSITORY, preparatory, local_custody)
            authorized = artifact(raw, self.room)["sha256"]
            self.assertEqual(batch_input(self.input, context, sha)[-1]["sha256"], authorized)
            original = load(raw)
            encode(raw, {**original, "issued_at": "2026-12-01T03:00:00Z"})
            with self.assertRaisesRegex(ValueError, "independently fixed hash"):
                batch_input(self.input, context, sha)

    def test_custody_record_must_match_the_named_frozen_custodian_and_assignment(self):
        self.prepare_model("independent-evaluation")
        sha = self.batch([self.attempt(self.tasks[0])])
        protected = self.modeled_trust(sha)
        prepared = read_preparation(self.run, {"spec_sha256": hashlib.sha256(SPEC.read_bytes()).hexdigest()})
        original = load(protected)
        with patch("security_custody_trust.independently_read_only", return_value=True) as check:
            for override in ({"custodian_id": "different-holder"}, {"assignment_sha256": "a" * 64},
                             {"custodian_principal": {"kind": "windows-sid", "id": "S-1-5-21-9-9-9-1004"}}):
                encode(protected, {**original, **override})
                with self.assertRaisesRegex(ValueError, "frozen run, package and role"):
                    load_prepared(self.run, REPOSITORY, prepared, protected)
            self.assertEqual(check.call_args.args[1], original["custodian_principal"])

    def test_an_ordinary_file_with_exact_hashes_is_not_an_independent_trust_source(self):
        self.prepare_model("independent-evaluation")
        sha = self.batch([self.attempt(self.tasks[0])])
        result = self.command(custody_record=self.modeled_trust(sha))
        report = self.receipt(result)
        self.assertEqual(result["exit_code"], 3)
        self.assertIn("custody-trust-source-not-independently-read-only",
                      {item["reason"] for item in report["collection"]["missing"]})
        self.assertIsNone(report["custody_source_verified"])
        self.assertEqual(report["collection"]["receipt_status"], "unverified")

    def test_unc_path_cannot_act_as_local_custody_trust(self):
        self.assertFalse(windows_local_volume(PureWindowsPath(r"\\untrusted\share\custody.json")))

    def test_prior_receipt_claim_cannot_replace_the_authorized_attempt_row(self):
        # Only the read-only authority boundary is modeled; all inputs are inert.
        self.prepare_model("independent-evaluation")
        sha = self.batch([self.attempt(self.tasks[0])])
        custody = self.modeled_trust(sha)
        current = {"run_id": self.run.name, "schema_version": 1, "git_commit": "0" * 40,
                   "spec_sha256": hashlib.sha256(SPEC.read_bytes()).hexdigest()}
        with patch("security_custody_trust.independently_read_only", return_value=True):
            with redirect_stdout(io.StringIO()) as stdout:
                code = collect(self.run, self.input, REPOSITORY, current, {}, ["python", str(RUNNER)], sha, custody)
            self.assertEqual(code, 3)
            step = json.loads(stdout.getvalue())
            report = self.receipt(step)
            self.assertEqual(report["collection"]["accepted_attempts_total"], 1)
            context = load_prepared(self.run, REPOSITORY, read_preparation(self.run, current), custody)
            directory = self.run / "collect" / step["step_id"]
            self.assertTrue(verify_history(context, directory, report))
            report["collection"]["attempts"][0]["wall_s"] = 7
            with self.assertRaisesRegex(ValueError, "authorized attempt"):
                verify_history(context, directory, report)


if __name__ == "__main__":
    unittest.main()
