"""Normal-entry checks for offline receipt of the RegionVM protocol."""

import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile

from security_blind_package import ASSIGNMENT_ROLE, HANDOFF_ROLE, MissingPackageInput, canonical_bytes
from security_experiment_origins import MODE_CHANGES, compare_resources, mode_record, observed_switch_difference, resource_ratios, verify_experimental_origin
from security_prepare import DIGEST_FIELDS, EVALUATION_INDEX, EXTERNAL_ROLES, FROZEN_FIELDS
from security_task_origins import FUNCTIONAL_MECHANISMS


REPOSITORY = Path(__file__).resolve().parents[2]
RUNNER = REPOSITORY / "tests/regionvm/run.py"
DRAFT = REPOSITORY / "docs/regionvm/VALIDATION_PROTOCOL.json"


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def identity(path):
    raw = path.read_bytes()
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


class SecurityPrepareTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="regionvm-prepare-")
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()

    def invoke(self, name, action="prepare", protocol=DRAFT, **options):
        command = [sys.executable, str(RUNNER), "--phase", "security", "--action", action, "--run-id", name,
                   "--out-root", str(self.root / "runs")]
        if action == "prepare":
            command.extend(("--protocol", str(protocol)))
        for flag, value in options.items():
            command.extend(("--" + flag.replace("_", "-"), str(value)))
        env = {**os.environ, "PYTHONIOENCODING": "utf-8"}
        return subprocess.run(command, cwd=REPOSITORY, env=env, text=True, encoding="utf-8", capture_output=True, timeout=15)

    def protocol(self, value):
        path = self.root / "protocol.json"
        path.write_text(json.dumps(value, indent=2), encoding="utf-8")
        return path

    def report(self, name):
        return load(self.root / "runs" / name / "security-report.json")

    def evidence_ref(self, name, value):
        path = self.root / name
        path.write_bytes(canonical_bytes(value))
        return {"uri": name, **identity(path)}

    def test_real_draft_is_received_without_claiming_a_frozen_evaluation(self):
        process = self.invoke("actual-draft")
        self.assertEqual(process.returncode, 3, process.stdout + process.stderr)
        report = self.report("actual-draft")
        self.assertEqual(report["prepare"]["receipt_status"], "accepted")
        self.assertEqual(report["declared_freeze_status"], "not_frozen")
        self.assertEqual(report["assessment_status"], "not_run")
        self.assertIsNone(report["decision"])
        self.assertIsNone(report["point_estimates"])
        self.assertIsNone(report["training_manifest_hash"])
        self.assertEqual(report["tasks"], [])
        root = self.root / "runs" / "actual-draft"
        receipt = report["prepare"]["receipt"]
        raw = (root / receipt["uri"]).read_bytes()
        self.assertEqual(raw, DRAFT.read_bytes())
        self.assertEqual(report["protocol_sha256"], hashlib.sha256(raw).hexdigest())
        self.assertEqual(load(root / "coverage.json")["denominator"]["executed"], None)
        self.assertEqual(load(root / "evidence.json")["build_targets"], [])
        self.assertEqual({check["id"] for check in report["prepare"]["missing"]} & {
            "protocol-freeze", "analyst_roster_commitment", "engineering_acceptance",
        }, {"protocol-freeze", "analyst_roster_commitment", "engineering_acceptance"})

    def test_duplicate_json_field_and_mismatched_digest_are_invalid(self):
        path = self.root / "duplicate.json"
        blob = b'{"schema_version": 1, "schema_version": 1}'
        path.write_bytes(blob)
        self.assertEqual(self.invoke("duplicate", protocol=path).returncode, 2)
        report = self.report("duplicate")
        self.assertEqual(report["prepare"]["receipt_status"], "rejected")
        self.assertEqual(report["protocol_sha256"], hashlib.sha256(blob).hexdigest())
        value = load(DRAFT)
        value["public_development"]["cases_sha256"] = "0" * 64
        self.assertEqual(self.invoke("wrong-case-digest", protocol=self.protocol(value)).returncode, 2)
        report = self.report("wrong-case-digest")
        self.assertIn("public-cases", {row["id"] for row in report["prepare"]["invalid"]})
        self.assertIsNone(report["decision"])

    def test_frozen_words_and_plausible_digests_do_not_establish_independent_readiness(self):
        value = load(DRAFT)
        value["protocol_version"] = "1.0"
        role_path = self.root / "opaque-commitment.txt"
        role_path.write_text("An opaque sample for testing receipt mechanics.", encoding="utf-8")
        digest = hashlib.sha256(role_path.read_bytes()).hexdigest()
        value["freeze"].update(status="frozen", primary_B="Virtualization", hidden_corpus_commitment=digest,
                               allocation_commitment="a" * 64, evidence_refs={"hidden_corpus_commitment": {
                                   "uri": role_path.name, "sha256": digest, "bytes": role_path.stat().st_size,
                               }})
        self.assertEqual(self.invoke("declared-frozen", protocol=self.protocol(value)).returncode, 3)
        report = self.report("declared-frozen")
        witness = report["prepare"]["materials"]["hidden_corpus_commitment"]
        self.assertEqual(witness["identity"]["sha256"], digest)
        self.assertIsNone(witness["snapshot"])
        self.assertIsNone(report["corpus_commitment"])
        self.assertIn("blind_handoff_record", {row["id"] for row in report["prepare"]["missing"]})

    def test_path_escape_and_conflicting_commitment_are_rejected(self):
        value = load(DRAFT)
        one = self.root / "first.txt"
        one.write_bytes(b"Opaque fixture")
        digest = hashlib.sha256(one.read_bytes()).hexdigest()
        for name, refs, declarations, invalid in (
            ("traversal", {"training_manifest": {"uri": "../first.txt", "sha256": digest}}, {}, "training_manifest"),
            ("commitment", {"hidden_corpus_commitment": {"uri": one.name, "sha256": digest}},
             {"hidden_corpus_commitment": "f" * 64}, "hidden_corpus_commitment"),
        ):
            with self.subTest(name=name):
                value["freeze"] = {**load(DRAFT)["freeze"], "evidence_refs": refs, **declarations}
                self.assertEqual(self.invoke(name, protocol=self.protocol(value)).returncode, 2)
                self.assertIn(invalid, {row["id"] for row in self.report(name)["prepare"]["invalid"]})

    def test_shared_inventory_needs_distinct_matching_role_entries(self):
        value = load(DRAFT)
        shared = self.root / "shared.receipt"
        commitment = "a" * 64
        shared.write_text(json.dumps({"entries": [
            {"id": "corpus", "role": "hidden_corpus_commitment", "sha256": commitment},
            {"id": "training", "role": "training_manifest"},
        ]}), encoding="utf-8")
        file_ref = {"uri": shared.name, "sha256": hashlib.sha256(shared.read_bytes()).hexdigest()}
        refs = {"hidden_corpus_commitment": {**file_ref, "entry": "corpus"}, "training_manifest": {**file_ref, "entry": "training"}}
        value["freeze"].update(hidden_corpus_commitment=commitment, evidence_refs=refs)
        self.assertEqual(self.invoke("shared", protocol=self.protocol(value)).returncode, 3)
        report = self.report("shared")
        self.assertTrue(all(row["role_binding"] == "matching-inventory-entry" for row in report["prepare"]["materials"].values()
                            if row["anchor"] == "protocol-directory"))
        refs["training_manifest"] = file_ref
        self.assertEqual(self.invoke("shared-unresolved", protocol=self.protocol(value)).returncode, 3)
        self.assertIn("training_manifest-role-binding", {row["id"] for row in self.report("shared-unresolved")["prepare"]["missing"]})
        refs["training_manifest"] = {**file_ref, "entry": "corpus"}
        self.assertEqual(self.invoke("conflicting-role", protocol=self.protocol(value)).returncode, 2)
        self.assertIn("training_manifest-role-binding", {row["id"] for row in self.report("conflicting-role")["prepare"]["invalid"]})

    def test_replay_rejects_changed_protocol_and_preserves_original_reference_anchor(self):
        path = self.protocol(load(DRAFT))
        original = path.read_bytes()
        self.assertEqual(self.invoke("source-receipt", protocol=path).returncode, 3)
        root = self.root / "runs" / "source-receipt"
        replay = load(root / "replay.json")
        digest = hashlib.sha256(original).hexdigest()
        self.assertEqual(replay["protocol_sha256"], digest)
        self.assertEqual(Path(replay["protocol_reference_directory"]), path.parent)
        self.assertEqual(replay["argv"][-4:], ["--protocol", str(path), "--protocol-sha256", digest])
        path.write_bytes(original + b"\n")
        self.assertEqual(self.invoke("changed-replay", protocol=path, protocol_sha256=digest).returncode, 2)
        report = self.report("changed-replay")
        self.assertEqual(report["protocol_sha256"], digest)
        self.assertIsNone(report["prepare"]["receipt"])
        self.assertEqual(report["prepare"]["invalid"][0]["reason"], "protocol-digest-mismatch")
        self.assertEqual((root / replay["protocol_snapshot"]["uri"]).read_bytes(), original)
        path.unlink()
        self.assertEqual(self.invoke("unavailable-replay", protocol=path, protocol_sha256=digest).returncode, 3)
        self.assertEqual(self.report("unavailable-replay")["prepare"]["receipt_status"], "unavailable")

    def complete_protocol(self, instances=None):
        # Only this test's metadata and inert PE header are synthetic.
        temporary_root = REPOSITORY / "tmp"
        temporary_root.mkdir(exist_ok=True)
        directory = tempfile.TemporaryDirectory(prefix="protocol-unit-baseline-", dir=temporary_root)
        self.addCleanup(directory.cleanup)
        fixture = Path(directory.name)
        value = load(DRAFT)
        public = value["public_development"]

        image = fixture / "synthetic-native"
        header = bytearray(128)
        header[:2] = b"MZ"
        header[0x3c] = 0x40
        header[0x40:0x46] = b"PE\0\0\x64\x86"
        header[0x58:0x5a] = b"\x0b\x02"
        image.write_bytes(header)
        baseline = fixture / "synthetic-record"
        baseline.write_text(json.dumps({
            "source_commit": value["baseline_git"], "development_set": public["id"], "configuration": "Debug",
            "development_set_files": {"native.cpp": identity(REPOSITORY / public["source"]),
                                      "cases.json": identity(REPOSITORY / public["inputs"])},
            "native": {**identity(image), "case_count": public["cases"], "passed_cases": public["cases"],
                       "pe": {"machine": "AMD64", "format": "PE32+"}},
        }), encoding="utf-8")
        public.update(native_pe=image.relative_to(REPOSITORY).as_posix(), native_pe_sha256=identity(image)["sha256"],
                      baseline_report=baseline.relative_to(REPOSITORY).as_posix(), baseline_report_sha256=identity(baseline)["sha256"])
        value["protocol_version"] = "1.0"
        freeze = value["freeze"]
        freeze.update(status="frozen", primary_B="Virtualization", evaluation_toolchain_hashes={"fixture": "a" * 64},
                      hardware_and_concurrency={"fixture": "synthetic"})
        commitments = {FROZEN_FIELDS[field]: hashlib.sha256(field.encode()).hexdigest() for field in DIGEST_FIELDS}
        if instances:
            commitments["allocation_commitment"] = hashlib.sha256(canonical_bytes(instances[ASSIGNMENT_ROLE])).hexdigest()
        roles = list(EXTERNAL_ROLES)
        if instances and EVALUATION_INDEX in instances:
            roles.append(EVALUATION_INDEX)
            for field, key in (("hidden_corpus_commitment", "corpus"), ("analyst_roster_commitment", "analysts")):
                commitments[field] = hashlib.sha256(canonical_bytes(instances[EVALUATION_INDEX][key])).hexdigest()
        for field in DIGEST_FIELDS:
            freeze[field] = commitments[FROZEN_FIELDS[field]]
        shared = self.root / "shared-receipt"
        shared.write_text(json.dumps({"entries": [
            {"id": role, "role": role, "sha256": commitments.get(role), "instance": (instances or {}).get(role)}
            for role in roles
        ]}), encoding="utf-8")
        freeze["evidence_refs"] = {role: {"uri": shared.name, "sha256": identity(shared)["sha256"], "entry": role}
                                   for role in roles}
        return value

    def test_complete_offline_receipt_without_a_real_package_exits_blocked(self):
        self.assertEqual(self.invoke("offline-only", protocol=self.protocol(self.complete_protocol())).returncode, 3)
        report = self.report("offline-only")
        self.assertEqual(report["prepare"]["receipt_status"], "accepted")
        self.assertEqual(report["prepare"]["offline_receipt"]["status"], "pass")
        self.assertEqual(report["blind_package"]["reason"], "blind-package-instances-missing")
        self.assertEqual(report["blind_handoff"]["missing_instance_evidence"], [ASSIGNMENT_ROLE, HANDOFF_ROLE])
        self.assertFalse((self.root / "runs" / "offline-only" / "blind-package.zip").exists())
        self.assertEqual(report["assessment_status"], "not_run")
        self.assertEqual(report["blind_handoff"]["status"], "not_run")
        self.assertIsNone(report["blind_handoff"]["independent_authority_verified"])
        self.assertIsNone(report["decision"])

    def package_fixture(self):
        release = self.root / "approved-distribution"
        release.mkdir()
        source = release / "original-public-filename.txt"
        source.write_bytes(b"Ordinary fixture for the archive software path.\n")
        (release / "unassigned.txt").write_text("This material was left unassigned.", encoding="utf-8")
        plan = {"schema_version": 1, "scope": "regionvm-blind-assignment",
                "assignments": [{"blind_id": "opaque-01", "artifact_id": "private-catalogue-link",
                                 "identity_mapping": "identity withheld from the package"}]}
        handoff = {"schema_version": 1, "scope": "regionvm-blind-handoff",
                   "assignment_sha256": hashlib.sha256(canonical_bytes(plan)).hexdigest(),
                   "distribution_root": release.name,
                   "approved_artifacts": [{"id": "private-catalogue-link", "uri": source.name, **identity(source)}]}
        return source, plan, handoff

    def test_candidate_package_uses_opaque_names_but_cannot_pass_full_preparation(self):
        source, plan, handoff = self.package_fixture()
        protocol = self.protocol(self.complete_protocol({ASSIGNMENT_ROLE: plan, HANDOFF_ROLE: handoff}))
        run = self.invoke("package", protocol=protocol)
        self.assertEqual(run.returncode, 3, run.stdout + run.stderr)
        report = self.report("package")
        self.assertEqual(report["blind_package"]["status"], "pass")
        self.assertEqual(report["blind_package"]["disposition"], "local-candidate")
        self.assertEqual(report["blind_package_eligibility"]["status"], "blocked")
        self.assertEqual({row["id"] for row in report["prepare"]["missing"]},
                         {"package-evaluation-denominator", "package-engineering-evidence", "package-task-origins",
                          "blind-package-eligibility"})
        self.assertEqual(report["assessment_status"], "not_run")
        self.assertEqual(report["blind_handoff"]["status"], "not_run")
        output = self.root / "runs" / "package" / report["blind_package"]["artifact"]["uri"]
        self.assertEqual(identity(output)["sha256"], report["blind_package"]["artifact"]["sha256"])
        with zipfile.ZipFile(output) as archive:
            self.assertEqual(archive.namelist(), ["manifest.json", "payload/opaque-01.bin"])
            raw = archive.read("manifest.json")
            self.assertNotIn(b"private-catalogue-link", raw)
            self.assertNotIn(b"identity withheld", raw)
            self.assertNotIn(source.name.encode(), raw)
            self.assertEqual(archive.read("payload/opaque-01.bin"), source.read_bytes())
        source.write_bytes(b"A replacement observed after approval.")
        self.assertEqual(self.invoke("changed-payload", protocol=protocol).returncode, 2)
        report = self.report("changed-payload")
        self.assertEqual(report["prepare"]["offline_receipt"]["status"], "pass")
        self.assertFalse((self.root / "runs" / "changed-payload" / "blind-package.zip").exists())
        source.unlink()
        self.assertEqual(self.invoke("missing-payload", protocol=protocol).returncode, 3)
        self.assertEqual(self.report("missing-payload")["blind_package"]["reason"], "an-approved-artifact-is-unavailable")

    def test_index_with_one_workload_cannot_meet_the_preregistered_denominator(self):
        source, plan, handoff = self.package_fixture()
        source_sha = "c" * 64
        index = {"schema_version": 1, "scope": "regionvm-evaluation-index",
                 "assignment_sha256": handoff["assignment_sha256"],
                 "corpus": {"domains": [{"id": "one-domain", "held_out": True}],
                            "workloads": [{"id": "one-workload", "domain": "one-domain", "source_sha256": source_sha}]},
                 "analysts": [{"id": "one-opaque-analyst"}],
                 "tasks": [{"blind_id": "opaque-01", "workload": "one-workload", "arm": "N",
                            "analyst_id": "one-opaque-analyst", "artifact_id": "private-catalogue-link",
                            "artifact_sha256": identity(source)["sha256"], "source_sha256": source_sha}]}
        protocol = self.protocol(self.complete_protocol({ASSIGNMENT_ROLE: plan, HANDOFF_ROLE: handoff, EVALUATION_INDEX: index}))
        self.assertEqual(self.invoke("subminimum", protocol=protocol).returncode, 3)
        report = self.report("subminimum")
        self.assertEqual(report["blind_package"]["status"], "pass")
        self.assertEqual(report["blind_package_eligibility"]["status"], "blocked")
        self.assertIn("registered-workload-or-domain-minimum-not-met", {row["reason"] for row in report["prepare"]["missing"]})
        origins = next(row for row in report["prepare"]["checks"] if row["id"] == "package-task-origins")
        self.assertEqual(origins["rows"], [{"blind_id": "opaque-01", "arm": "N", "status": "blocked",
                                            "reason": "task-provenance-references-unavailable"}])
        self.assertFalse((self.root / "runs" / "subminimum" / "blind-package.zip").exists())

    def test_registered_private_material_cannot_become_a_payload(self):
        source, plan, handoff = self.package_fixture()
        value = self.complete_protocol({ASSIGNMENT_ROLE: plan, HANDOFF_ROLE: handoff})
        sealed = identity(source)
        value["freeze"]["independent_scoring_oracle_sha256"] = sealed["sha256"]
        value["freeze"]["evidence_refs"]["independent_scoring_oracle"] = {
            "uri": source.relative_to(self.root).as_posix(), **sealed,
        }
        self.assertEqual(self.invoke("private-payload", protocol=self.protocol(value)).returncode, 2)
        report = self.report("private-payload")
        self.assertEqual(report["blind_package"]["status"], "fail")
        self.assertFalse((self.root / "runs" / "private-payload" / "blind-package.zip").exists())

    def test_relabelling_the_same_text_cannot_establish_an_arm_origin(self):
        source, plan, handoff = self.package_fixture()
        arms = ["N", "B", "R", "F", "M", "A_rewrite", "A_circuit", "A_predication", "A_scan"]
        plan["assignments"] = [{"blind_id": f"task-{i}", "artifact_id": "private-catalogue-link"}
                               for i, _ in enumerate(arms)]
        handoff["assignment_sha256"] = hashlib.sha256(canonical_bytes(plan)).hexdigest()
        source_sha = "b" * 64
        index = {"scope": "regionvm-evaluation-index", "schema_version": 1,
                 "assignment_sha256": handoff["assignment_sha256"],
                 "corpus": {"domains": [{"id": "domain", "held_out": True}],
                            "workloads": [{"id": "workload", "domain": "domain", "source_sha256": source_sha}]},
                 "analysts": [],
                 "tasks": [{**assignment, "workload": "workload", "arm": arm, "artifact_sha256": identity(source)["sha256"],
                            "source_sha256": source_sha, "seed": "a" * 64 if arm == "F" else None, "origin": {}}
                           for arm, assignment in zip(arms, plan["assignments"])]}
        protocol = self.protocol(self.complete_protocol({ASSIGNMENT_ROLE: plan, HANDOFF_ROLE: handoff, EVALUATION_INDEX: index}))
        run = self.invoke("mislabelled-arms", protocol=protocol)
        self.assertEqual(run.returncode, 2, run.stdout + run.stderr)
        report = self.report("mislabelled-arms")
        self.assertEqual(report["blind_package"]["status"], "pass")
        origins = next(row for row in report["prepare"]["checks"] if row["id"] == "package-task-origins")
        self.assertEqual(origins["status"], "fail")
        self.assertEqual(origins["counts_by_arm"], {arm: {"fail": 1} for arm in arms})
        self.assertEqual(report["assessment_status"], "not_run")

    def test_existing_receipt_is_immutable_and_other_actions_remain_not_run(self):
        self.assertEqual(self.invoke("immutable").returncode, 3)
        report = self.root / "runs" / "immutable" / "security-report.json"
        before = report.read_bytes()
        self.assertEqual(self.invoke("immutable").returncode, 2)
        for action, options in (("collect", {"submissions": self.root / "unused-private-directory"}), ("score", {})):
            with self.subTest(action=action):
                run = self.invoke("immutable", action, **options)
                self.assertEqual(run.returncode, 3)
                result = json.loads(run.stdout)
                self.assertEqual(result["status"], "blocked" if action == "collect" else "not_run")
                if action == "collect":
                    self.assertEqual(result["assessment_status"], "not_run")
        self.assertEqual(report.read_bytes(), before)

    def test_experimental_switch_check_accepts_only_the_observed_registered_change(self):
        # Model inputs exercise the verifier, not an experimental product or assessment.
        for arm, switches in MODE_CHANGES.items():
            with self.subTest(arm=arm):
                before = {name: values[0] for edits in MODE_CHANGES.values() for name, values in edits.items()}
                changed = {name: values[1] for name, values in switches.items()}
                full = {"effective_settings": {**before, "layout-padding": "common"}}
                experiment = {"effective_settings": {**full["effective_settings"], **changed},
                              "changed_switches": changed, "forced_changes": {}}
                self.assertEqual(observed_switch_difference(full, experiment, arm)["changed_switch_count"], len(changed))
                experiment["effective_settings"]["layout-padding"] = "different"
                with self.assertRaises(ValueError):
                    observed_switch_difference(full, experiment, arm)
                experiment["forced_changes"] = {"layout-padding": {"values": ["common", "different"],
                                                                   "reason": "Separately recorded build constraint"}}
                self.assertEqual(observed_switch_difference(full, experiment, arm)["forced_change_count"], 1)
                experiment["effective_settings"].update(switches={})
                with self.assertRaises(ValueError):
                    observed_switch_difference(full, experiment, arm)

    def test_resource_match_is_recomputed_and_preserves_an_outside_ratio(self):
        full = {"executable_code_bytes": 100, "batch_wall_seconds": 10, "trace_bytes_per_batch": 1000}
        candidate = {"executable_code_bytes": 125, "batch_wall_seconds": 8, "trace_bytes_per_batch": 1000}
        ratios, matches = resource_ratios(candidate, full, 0.8, 1.25)
        self.assertEqual(ratios, {"executable_code_bytes": 1.25, "batch_wall_seconds": 0.8, "trace_bytes_per_batch": 1})
        self.assertTrue(matches)
        ratios, matches = resource_ratios({**candidate, "trace_bytes_per_batch": 1251}, full, 0.8, 1.25)
        self.assertEqual(ratios["trace_bytes_per_batch"], 1.251)
        self.assertFalse(matches)

    def test_experimental_comparison_reads_bound_mode_records(self):
        # This models the external receipt contract. Neither file is a product or measurement.
        original, project, seed, source, config = (letter * 64 for letter in "abcd1")
        common = {"input_pe_sha256": original, "source_sha256": source, "project_sha256": project, "seed": seed,
                  "case_ids": ["case-1"], "targets": [{"source_rva": 16}]}
        policy = {"flags": 0, "vm_flags": 0, "sdk_flags": 0, "code_section_name": ".region", "registration": "registered"}
        observations = {}
        refs = {}
        for arm, name in (("F", "full"), ("A_scan", "experiment")):
            changes = {} if arm == "F" else {"private_object_access": "encoded-direct"}
            product = ("e" if arm == "F" else "f") * 64
            mode = {"schema_version": 1, "scope": "build", "schema_kind": "regionvm-experiment-configuration",
                    "run_id": name, "artifact_sha256": product, "input_pe_sha256": original, "project_sha256": project,
                    "configuration_sha256": config, "source_sha256": source, "seed": seed,
                    "effect_contract_sha256": "2" * 64, "configuration_base_sha256": "3" * 64, "seed_domains": ["public"],
                    "effective_settings": {"private_object_access": "full-capacity-scan", **changes},
                    "changed_switches": changes, "forced_changes": {}}
            refs[name] = self.evidence_ref(name + "-configuration.json", mode)
            evidence = self.evidence_ref(name + "-build.json", {"configuration_sha256": config, "effective_policy": policy,
                                                               "effective_configuration_sha256": refs[name]["sha256"]})
            observations[name] = ({**common, "arm": arm, "origin": {"build_evidence": evidence}}, {"sha256": product}, name)
        registration = {"full_blind_id": "full", "full_configuration": refs["full"],
                        "effective_configuration": refs["experiment"]}
        result = verify_experimental_origin(self.root, {}, observations["experiment"], observations, registration, None, None)
        self.assertEqual(result, {"changed_switch_count": 1, "forced_change_count": 0})
        with self.assertRaisesRegex(ValueError, "effective-mode-file-differs"):
            verify_experimental_origin(self.root, {}, observations["experiment"], observations,
                                       {**registration, "effective_configuration": refs["full"]}, None, None)
        replacement = load(self.root / refs["full"]["uri"])
        replacement["effective_settings"]["private_object_access"] = "encoded-direct"
        altered = self.evidence_ref("replacement-full-configuration.json", replacement)
        with self.assertRaisesRegex(ValueError, "effective-mode-file-differs"):
            verify_experimental_origin(self.root, {}, observations["experiment"], observations,
                                       {**registration, "full_configuration": altered}, None, None)

    def test_historical_full_configuration_requires_same_build_functional_evidence(self):
        # These inert records exercise compatibility with an older modeled receipt.
        project = self.root / "fixture.vmp"
        project.write_text('<Document><Protection VMBackend="regionvm" RegionVMProfile="max"/></Document>', encoding="utf-8")
        project_ref = {"uri": project.name, **identity(project)}
        config, product, original, source, seed = [character * 64 for character in "abcde"]
        mode = {"schema_version": 1, "scope": "build", "schema_kind": "regionvm-experiment-configuration", "run_id": "full",
                "artifact_sha256": product, "input_pe_sha256": original, "source_sha256": source, "project_sha256": project_ref["sha256"],
                "configuration_sha256": config, "seed": seed, "effective_settings": {"private_object_access": "full-capacity-scan"},
                "configuration_base_sha256": "1" * 64, "effect_contract_sha256": "2" * 64, "seed_domains": ["fixture"]}
        settings = self.evidence_ref("full-mode.json", mode)
        build = self.evidence_ref("old-build.json", {"configuration_sha256": config})
        origin = {"project": project_ref, "build_evidence": build}
        task = {"arm": "F", "input_pe_sha256": original, "source_sha256": source, "project_sha256": project_ref["sha256"],
                "seed": seed, "origin": origin}
        observation = (task, {"sha256": product}, "full")
        with self.assertRaisesRegex(MissingPackageInput, "no-original-capture-or-equivalent-functional-witness"):
            mode_record(self.root, observation, {"full": settings}, "full")
        observed = {key: mode[key] for key in ("effective_settings", "configuration_base_sha256",
                                               "effect_contract_sha256", "seed_domains", "configuration_sha256")}
        refs = []
        for mechanism in sorted(FUNCTIONAL_MECHANISMS):
            raw = {"product_pe_sha256": product, "build_run_id": "full", "kind": mechanism, "observed_addresses_or_pcs": [8],
                   **observed}
            witness = self.evidence_ref(mechanism + ".json", raw)
            refs.append({"kind": mechanism, "status": "pass", "evidence_refs": [witness]})
        coverage = {"schema_version": 1, "scope": "engineering", "product_pe_sha256": [product], "mechanisms": refs}
        origin["functional_coverage"] = self.evidence_ref("functional.json", coverage)
        validated, _ = mode_record(self.root, observation, {"full": settings}, "full")
        self.assertEqual(validated["effective_settings"], mode["effective_settings"])
        replacement = self.evidence_ref("changed-settings.json",
                                        {**mode, "effective_settings": {"private_object_access": "encoded-direct"}})
        with self.assertRaisesRegex(ValueError, "same-build-functional-witnesses"):
            mode_record(self.root, observation, {"full": replacement}, "full")

    def test_resource_pair_checks_retained_files_and_calibrated_bounds_offline(self):
        # Inert files and modeled measurements validate only the receipt reader.
        collector, original, project, legacy_commit = "a" * 64, "b" * 64, "c" * 64, "d" * 40
        policy = {"observables": ["executable_code_bytes", "batch_wall_seconds", "trace_bytes_per_batch"],
                  "min_ratio": 0.8, "max_ratio": 1.25}
        protocol = {"acceptance": {"resource_match": policy},
                    "freeze": {"primary_B": "Virtualization", "evaluation_toolchain_hashes": {"collector": collector}}}
        calibration = self.evidence_ref("calibration.json", {"schema_version": 1, "scope": "regionvm-resource-calibration",
                                                             "primary_B": "Virtualization", "thresholds": policy,
                                                             "collector_sha256": collector, "legacy_source_commit": legacy_commit})
        legacy = self.evidence_ref("legacy-build.json", {"source_commit": legacy_commit})
        trace = self.root / "inert-trace"
        trace.write_bytes(b"Modeled trace")
        trace_ref = {"uri": trace.name, **identity(trace)}
        archive_path = self.root / "inert-payloads.zip"
        observations = {}
        refs = {}
        with zipfile.ZipFile(archive_path, "w") as archive:
            for arm, time in (("M", 100), ("F", 80)):
                image = bytearray(512)
                image[:2] = b"MZ"
                struct.pack_into("<I", image, 60, 64)
                struct.pack_into("<4sHH12xH", image, 64, b"PE\0\0", 0x8664, 1, 112)
                struct.pack_into("<H", image, 88, 0x20b)
                struct.pack_into("<II", image, 216, 64, 300)
                struct.pack_into("<I", image, 236, 0x20000000)
                image[-1] = ord(arm)
                digest = hashlib.sha256(image).hexdigest()
                archive.writestr(arm, image)
                task = {"input_pe_sha256": original, "project_sha256": project, "case_ids": ["case-1"], "origin": {"execution": legacy}}
                observations[arm] = (task, {"uri": arm, "sha256": digest, "bytes": len(image)}, arm)
                refs[arm] = self.evidence_ref(arm + "-record.json", {
                    "schema_version": 1, "scope": "regionvm-resource-observations", "artifact_sha256": digest,
                    "input_pe_sha256": original, "project_sha256": project, "build_run_id": arm,
                    "policy_sha256": calibration["sha256"], "collector_sha256": collector,
                    "batches": [{"case_id": "case-1", "sample_id": "sample", "exit_code": 0, "batch_arguments": ["3"],
                                 "wall_ms": time, "trace": trace_ref}],
                })
        registration = {"matched_observations": refs["M"], "full_observations": refs["F"]}
        with zipfile.ZipFile(archive_path) as archive:
            result = compare_resources(self.root, observations["M"], observations["F"], observations["M"], registration,
                                       calibration, protocol, archive)
            self.assertTrue(result["matched"])
            self.assertEqual(result["resource_ratios"], {"executable_code_bytes": 1, "batch_wall_seconds": 1.25,
                                                         "trace_bytes_per_batch": 1})
            trace.write_bytes(b"Changed trace")
            with self.assertRaisesRegex(ValueError, "reference differs"):
                compare_resources(self.root, observations["M"], observations["F"], observations["M"], registration,
                                  calibration, protocol, archive)


if __name__ == "__main__":
    unittest.main()
