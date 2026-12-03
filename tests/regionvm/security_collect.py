"""Append offline collection receipts to an existing, independently prepared run.

The frozen independent_data_custody role can carry a version 1
regionvm-independent-data-custody instance with custodian_id, material_scope,
and the protocol-relative collection_ledger. The custodian retains that ledger
separately from the incoming directory and publishes <manifest_sha256>.json.
That version 1 regionvm-authorized-collection-batch receipt binds the exact
submissions.json bytes, actor codes, package, assignment, protocol and run.

The incoming version 1 regionvm-submission-batch manifest declares the same
run, protocol, assignment, package and material scope, and lists attempts.
Each attempt identifies a blind task, actor, original artifact, channel, goal,
state and observation times. submission, environment, audit_log and optional
trace refer to incoming files by portable URI, byte count and SHA-256.
An environment retry references an earlier attempt ID and follows the
environment_retry rule already recorded by the frozen custodian.

An existing independently protected custody record may provide externally
fixed preparation and batch hashes through --custody-record. An ordinary
incoming file receipt remains available without either authorization.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import tempfile
from uuid import uuid4
from zipfile import BadZipFile, ZipFile

from engineering_evidence import artifact, write_json
from security_blind_package import (ASSIGNMENT_ROLE, HANDOFF_ROLE, MissingPackageInput, canonical_bytes, contained,
                                    read_instance, verify_archive)
from security_custody_trust import BATCH_PIN_PREFIX, PREPARATION_PIN, read_trust_record, verify_custody_pin
from security_package_readiness import indexed, verify_denominator
from security_prepare import EVALUATION_INDEX, Receipt, check_digest, check_protocol, record, relative_uri, strict_json
from security_submissions import intake_attempts, opaque_id, registry, timestamp, verify_attempt, verify_replay_files


CUSTODY_ROLE = "independent_data_custody"


def read_ref(root, reference):
    path = contained(root, reference["uri"])
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if (digest, len(raw)) != (reference["sha256"], reference["bytes"]):
        raise ValueError("The prepared file differs from its immutable receipt")
    return strict_json(raw)


def frozen_roles(root, repository, protocol, report, replay):
    base = Path(replay["protocol_reference_directory"])
    if not base.is_absolute():
        raise ValueError("Prepared protocol has no fixed reference directory")
    source = Path(replay["argv"][-3])
    if (replay["argv"][-4] != "--protocol" or replay["argv"][-2:] != ["--protocol-sha256", report["protocol_sha256"]] or
            source.parent != base):
        raise ValueError("Prepared protocol reference directory contradicts its replay")
    receipt = Receipt(root, repository, source)
    for role in (ASSIGNMENT_ROLE, HANDOFF_ROLE, EVALUATION_INDEX, CUSTODY_ROLE):
        reference = protocol["freeze"]["evidence_refs"].get(role)
        prior = report["prepare"]["materials"].get(role)
        if reference is None or prior is None or not prior["role_binding"]:
            raise MissingPackageInput(f"{role}-not-bound-during-prepare")
        if (reference["uri"], reference["sha256"], reference.get("entry")) != (
                prior["source_uri"], prior["identity"]["sha256"], prior["entry"]):
            raise ValueError("A frozen collection role contradicts the preparation receipt")
        receipt.receive(role, prior["source_uri"], expected=prior["identity"]["sha256"],
                        optional_size=prior["identity"]["bytes"], entry_id=prior["entry"],
                        entry_digest=prior["expected_entry_sha256"])
    receipt.bind_external_roles()
    if any(row["status"] == "fail" for row in receipt.checks):
        raise ValueError("A frozen collection role changed or no longer identifies its entry")
    if any(row["status"] == "blocked" for row in receipt.checks):
        raise MissingPackageInput("frozen-collection-role-files-unavailable")
    return receipt


def read_preparation(root, current):
    raw = contained(root, "evidence.json").read_bytes()
    evidence = strict_json(raw)
    if evidence.get("phase") != "security" or evidence.get("action") != "prepare":
        raise ValueError("This run is not a security preparation")
    report = read_ref(root, evidence["security_report"])
    replay = strict_json(contained(root, "replay.json").read_bytes())
    coverage = strict_json(contained(root, "coverage.json").read_bytes())
    common = {key: evidence[key] for key in ("schema_version", "run_id", "git_commit", "spec_sha256")}
    if (common["schema_version"], common["run_id"], common["spec_sha256"], report.get("action"), report.get("scope"),
            coverage.get("scope")) != (
            1, root.name, current["spec_sha256"], "prepare", "independent-security-protocol-prepare", "protocol-receipt") or any(
            any(document.get(key) != value for key, value in common.items()) for document in (report, coverage, replay)):
        raise ValueError("The prerequisite records do not identify this run and specification")
    if evidence["status"] != report["status"] or evidence["exit_code"] != report["exit_code"]:
        raise ValueError("The preparation outcome contradicts its evidence")
    return evidence, report, replay, common, hashlib.sha256(raw).hexdigest()


def load_prepared(root, repository, prerequisite, trusted_custody=None):
    evidence, report, replay, common, evidence_sha = prerequisite
    if (report["status"], report["exit_code"], report["blind_package_eligibility"]["status"]) != ("pass", 0, "pass"):
        missing = [row["id"] for row in report["prepare"]["missing"]]
        raise MissingPackageInput("existing-run-did-not-complete-blind-preparation", missing)

    reference = report["prepare"]["receipt"]
    if reference != replay["protocol_snapshot"] or reference["sha256"] != report["protocol_sha256"] or (
            replay["protocol_sha256"] != report["protocol_sha256"]):
        raise ValueError("Frozen protocol identity differs between prerequisite records")
    protocol = read_ref(root, reference)
    check_protocol(protocol, common["spec_sha256"])
    if protocol["freeze"]["status"] != "frozen":
        raise ValueError("A prepared run has no frozen protocol")
    receipt = frozen_roles(root, repository, protocol, report, replay)
    assignment = read_instance(receipt, ASSIGNMENT_ROLE, "regionvm-blind-assignment")
    handoff = read_instance(receipt, HANDOFF_ROLE, "regionvm-blind-handoff")
    custody = read_instance(receipt, CUSTODY_ROLE, "regionvm-independent-data-custody")
    opaque_id(custody["custodian_id"])
    if custody["material_scope"] not in ("independent-evaluation", "software-fixture"):
        raise ValueError("Unknown collection material scope")
    assignment_sha = hashlib.sha256(canonical_bytes(assignment)).hexdigest()
    package = report["blind_package"]
    trust = None
    preparation_trust = None
    if custody["material_scope"] == "independent-evaluation":
        binding = {"run_id": root.name, "protocol_sha256": report["protocol_sha256"], "assignment_sha256": assignment_sha,
                   "package_sha256": package["artifact"]["sha256"], "custodian_id": custody["custodian_id"],
                   "custodian_principal": custody.get("custodian_principal")}
        try:
            trust = read_trust_record(trusted_custody, binding)
        except OSError as error:
            raise MissingPackageInput("independent-custody-trust-record-unavailable") from error
        preparation_trust = verify_custody_pin(trust, PREPARATION_PIN, evidence_sha)
    if (assignment_sha != protocol["freeze"]["allocation_commitment"] or assignment_sha != package["assignment_sha256"] or
            assignment_sha != handoff["assignment_sha256"] or package["disposition"] != "prepared" or
            package["status"] != "pass" or package["artifact"]["uri"] != "blind-package.zip"):
        raise ValueError("Assignment, custody handoff and frozen package disagree")
    path = contained(root, package["artifact"]["uri"])
    if artifact(path, root) != package["artifact"]:
        raise ValueError("The frozen package bytes differ from the preparation receipt")
    with ZipFile(path) as archive:
        manifest = strict_json(archive.read("manifest.json"))
    if (manifest.get("scope"), manifest.get("schema_version")) != ("regionvm-blind-package", 1) or (
            hashlib.sha256(canonical_bytes(manifest)).hexdigest() != package["manifest_sha256"]):
        raise ValueError("The package manifest is not the frozen dispatch manifest")
    verify_archive(path, manifest)
    assignments = indexed(assignment["assignments"], "blind_id")
    approvals = indexed(handoff["approved_artifacts"], "id")
    for payload in manifest["entries"]:
        blind = opaque_id(payload["blind_id"])
        approved = approvals[assignments[blind]["artifact_id"]]
        if (payload["sha256"], payload["bytes"], payload["uri"]) != (approved["sha256"], approved["bytes"], f"payload/{blind}.bin"):
            raise ValueError("A frozen package artifact differs from its assignment or handoff approval")
    _, gaps, tasks = verify_denominator(receipt, protocol, assignment, manifest)
    if gaps:
        raise MissingPackageInput("prepared-allocation-denominator-incomplete", gaps)
    return {"common": common, "protocol": protocol, "protocol_sha256": report["protocol_sha256"],
            "assignment_sha256": assignment_sha, "package": package["artifact"], "assignments": assignments,
            "tasks": {task["blind_id"]: task for task, _, _ in tasks}, "custody": custody,
            "protocol_directory": receipt.protocol.parent, "prepare_report": evidence["security_report"],
            "preparation_trust": preparation_trust, "trusted_custody": trust}


def batch_input(submissions, context, expected):
    if submissions is None or not submissions.is_dir():
        raise MissingPackageInput("authorized-submissions-directory-unavailable")
    manifest = contained(submissions, "submissions.json")
    raw = manifest.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if expected is not None and expected != digest:
        raise ValueError("The submission manifest differs from the pinned replay")
    directory = contained(context["protocol_directory"], context["custody"]["collection_ledger"])
    if (directory.is_relative_to(submissions) or submissions.is_relative_to(directory)):
        raise ValueError("Submitted files and the trusted custody ledger must be separate")
    seal_path = contained(directory, digest + ".json")
    if not seal_path.is_file():
        raise MissingPackageInput("custodian-receipt-for-submission-batch-unavailable")
    seal_raw = seal_path.read_bytes()
    return authorize_batch(context, raw, seal_raw, expected)


def authorize_batch(context, raw, seal_raw, expected=None):
    digest = hashlib.sha256(raw).hexdigest()
    if expected is not None and expected != digest:
        raise ValueError("The submission manifest differs from the pinned replay")
    seal = strict_json(seal_raw)
    batch = strict_json(raw)
    binding = {"run_id": context["common"]["run_id"], "protocol_sha256": context["protocol_sha256"],
               "assignment_sha256": context["assignment_sha256"], "package_sha256": context["package"]["sha256"]}
    if ((seal.get("schema_version"), seal.get("scope")) != (1, "regionvm-authorized-collection-batch") or
            (batch.get("schema_version"), batch.get("scope")) != (1, "regionvm-submission-batch") or
            any(item.get(key) != value for key, value in binding.items() for item in (seal, batch)) or
            seal["custodian_id"] != context["custody"]["custodian_id"] or seal["manifest_sha256"] != digest or
            seal["material_scope"] != context["custody"]["material_scope"] or batch["material_scope"] != seal["material_scope"]):
        raise ValueError("The submission batch does not identify the frozen run and its authorized custodian")
    timestamp(seal["issued_at"])
    actors = seal["authorized_analyst_ids"]
    if (not isinstance(actors, list) or not actors or len({opaque_id(actor) for actor in actors}) != len(actors) or
            not isinstance(batch["attempts"], list)):
        raise ValueError("The custody receipt has no valid actor authorization or attempt inventory")
    seal_sha = hashlib.sha256(seal_raw).hexdigest()
    batch_trust = (verify_custody_pin(context["trusted_custody"], BATCH_PIN_PREFIX + digest, seal_sha)
                   if context["custody"]["material_scope"] == "independent-evaluation" else None)
    return batch, raw, {"uri": "submissions.json", "bytes": len(raw), "sha256": digest}, seal, seal_raw, {
        "uri": f"{context['custody']['collection_ledger']}/{digest}.json", "bytes": len(seal_raw),
        "sha256": seal_sha,
    }, batch_trust


def retained_file(root, _stage, reference):
    relative_uri(reference["uri"])
    check_digest(reference["sha256"], "retained attempt file")
    path = contained(root, "raw/" + reference["sha256"] + ".bin")
    identity = artifact(path, root)
    if (identity["sha256"], identity["bytes"]) != (reference["sha256"], reference["bytes"]):
        raise ValueError("A retained attempt file disagrees with its authorized manifest")
    return identity


def verify_history(context, directory, report):
    collection = report["collection"]
    scope = context["custody"]["material_scope"]
    if collection["material_scope"] != scope:
        return False
    if scope == "software-fixture":
        return True
    if collection.get("preparation_trust") != context["preparation_trust"] or collection.get("batch_trust") is None:
        return False
    raw = contained(directory, "submissions.json").read_bytes()
    seal_raw = contained(directory, "custody-receipt.json").read_bytes()
    batch, _, manifest, seal, _, custody, trust = authorize_batch(context, raw, seal_raw)
    if (manifest, custody, trust) != (collection["batch"], collection["custody_receipt"], collection["batch_trust"]):
        raise ValueError("Prior collection receipt disagrees with independently authorized bytes")
    for prior in collection["attempts"]:
        if prior["receipt_status"] != "accepted":
            continue
        row = prior["row"]
        if type(row) is not int or not 0 <= row < len(batch["attempts"]):
            raise ValueError("Prior collection row has no independently authorized attempt")
        observed = verify_attempt(batch["attempts"][row], directory, directory, context, seal, retained_file)
        if observed != {key: prior.get(key) for key in observed}:
            raise ValueError("Prior collection row differs from its independently authorized attempt")
    return True


def receive_file_identities(submissions, stage):
    """Record received bytes separately from any claim of authority or assignment."""
    if submissions is None or not submissions.is_dir():
        return None
    incoming = contained(submissions, "submissions.json")
    if not incoming.is_file():
        return None
    raw = incoming.read_bytes()
    stored = stage / "incoming-manifest.json"
    stored.write_bytes(raw)
    receipt = {"scope": "unverified-file-receipt", "manifest": artifact(stored, stage), "files": [], "missing": []}
    try:
        attempts = strict_json(raw).get("attempts")
    except ValueError:
        return receipt
    if not isinstance(attempts, list):
        return receipt
    seen = set()
    for attempt in attempts:
        if not isinstance(attempt, dict):
            continue
        for role in ("submission", "environment", "audit_log", "trace"):
            ref = attempt.get(role)
            if not isinstance(ref, dict) or not isinstance(ref.get("uri"), str) or ref["uri"] in seen:
                continue
            uri = ref["uri"]
            seen.add(uri)
            try:
                source = contained(submissions, uri)
                if source.is_file():
                    receipt["files"].append(artifact(source, submissions))
                else:
                    receipt["missing"].append(uri)
            except OSError:
                receipt["missing"].append(uri)
            except ValueError:
                continue
    return receipt


@contextmanager
def journal_lock(journal):
    with contained(journal, ".lock").open("a+b") as handle:
        if os.name == "nt":
            import msvcrt
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            yield
        finally:
            if os.name == "nt":
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(handle, fcntl.LOCK_UN)


def announce(run_id, step, code, reason, *, reused=False):
    print(json.dumps({"phase": "security", "action": "collect", "run_id": run_id, "step_id": step,
                      "status": {0: "pass", 2: "invalid", 3: "blocked"}[code], "reason": reason, "exit_code": code,
                      "assessment_status": "not_run", "idempotent_replay": reused}))
    return code


def store_step(stage, common, current, repository, original, replay, step, checks, batch, seal, rows, attempts, context,
               batch_trust, file_receipt):
    invalid = [row for row in checks if row["status"] == "fail"]
    blocked = [row for row in checks if row["status"] == "blocked"]
    code = 2 if invalid else 3 if blocked else 0
    status = {0: "pass", 2: "invalid", 3: "blocked"}[code]
    declared_materials = context["custody"]["material_scope"] if context is not None else None
    materials = declared_materials if declared_materials == "software-fixture" or batch_trust is not None else None
    raw_refs = [artifact(stage / name, stage) for name in ("submissions.json", "custody-receipt.json", "incoming-manifest.json")
                if (stage / name).exists()]
    accepted = any(row["receipt_status"] in ("accepted", "duplicate") for row in rows)
    collection = {"receipt_status": "accepted" if accepted else "rejected" if invalid else "unverified" if file_receipt else "unavailable",
                  "file_receipt": file_receipt,
                  "material_scope": materials, "prepared_material_scope": declared_materials,
                  "preparation_trust": context["preparation_trust"] if context else None, "batch_trust": batch_trust,
                  "prepare_report": context["prepare_report"] if context else None,
                  "package": context["package"] if context else None, "batch": batch, "custody_receipt": seal,
                  "checks": checks, "invalid": invalid, "missing": blocked, "attempts": rows,
                  "accepted_attempts_total": len(attempts)}
    report = {**original, **common, "scope": "independent-security-submission-collection", "action": "collect", "step_id": step,
              "recorded_at": datetime.now(timezone.utc).isoformat(), "status": status, "exit_code": code, "assessment_status": "not_run",
              "custody_source_verified": True if batch_trust is not None else None, "independent_authority_verified": None,
              "protocol_sha256": context["protocol_sha256"] if context else None, "collection": collection, "raw_refs": raw_refs,
              "tasks": [row for row in rows if row["receipt_status"] == "accepted"],
              "limitations": ["Collection retains authorized files and recorded attempt observations offline. Independent scoring has not run."]}
    write_json(stage / "security-report.json", report)
    report_ref = artifact(stage / "security-report.json", stage)
    state = "Blocked" if blocked else "Pending" if invalid else "In Progress"
    write_json(stage / "evidence.json", {
        **common, "step_id": step, "collector_git_commit": current["git_commit"], "task_id": "M8.2", "task_state": state,
        "scope": "offline-submission-collection", "maturity": "Bootstrap", "phase": "security", "action": "collect",
        "status": status, "exit_code": code, "requirements": checks, "implementation_paths": [
            artifact(repository / "tests/regionvm" / name, repository)
            for name in ("run.py", "security_collect.py", "security_submissions.py", "security_custody_trust.py")],
        "config": {"material_scope": materials}, "environment": None, "tool_versions": None, "commands": [], "build_targets": [],
        "input_pe_sha256": None, "product_pe_sha256": None, "proof": [],
        "gates": [{"id": row["id"], "status": row["status"], "reason": row["reason"], "evidence_refs": [report_ref]}
                  for row in checks],
        "replay_argv": replay, "unverified": [row["id"] for row in blocked], "first_counterexample_ref": report_ref if invalid else None,
        "security_report": report_ref,
    })
    expected = len(context["tasks"]) if context is not None else None
    write_json(stage / "coverage.json", {
        **common, "step_id": step, "scope": "submission-receipt", "requested_profile": None, "actual_profile": None, "build_seed": None,
        "product_pe_sha256": None, "fixture": None, "protected_targets": [], "regions": [],
        "denominator": {"requested": expected, "eligible": expected, "selected": None, "materialized": None, "executed": None},
        "collected_attempts": len(attempts),
        "cases": [{"case_id": str(row["row"]), "blind_id": row.get("blind_id"), "attempt_id": row.get("attempt_id"),
                   "capability": "offline-attempt-receipt", "expectation": "authorized-hash-bound-artifact",
                   "outcome": row["receipt_status"], "evidence_refs": [report_ref]} for row in rows],
        "mechanisms": [], "unmatched": [], "exclusions": [],
        "effect_counts": {"expected": None, "observed": None},
    })
    write_json(stage / "replay.json", {**common, "step_id": step, "scope": "collection-replay", "argv": replay,
                                     "submission_manifest_sha256": batch["sha256"] if batch else None})
    return code


def collect(root, submissions, repository, current, report, runner, expected, trusted_custody=None):
    if not root.is_dir():
        return announce(current["run_id"], None, 3, "existing-prepare-run-unavailable")
    try:
        journal = contained(root, "collect")
        if journal != root / "collect":
            raise ValueError("Collection journal is not in the original run directory")
        journal.mkdir(exist_ok=True)
        with journal_lock(journal):
            return collect_locked(root, journal, submissions, repository, current, report, runner, expected, trusted_custody)
    except OSError:
        return announce(current["run_id"], None, 3, "collection-journal-unavailable-or-busy")
    except (KeyError, TypeError, AttributeError, ValueError):
        return announce(current["run_id"], None, 2, "collection-journal-inconsistent")


def collect_locked(root, journal, submissions, repository, current, report, runner, expected, trusted_custody):
    common, checks, context = current, [], None
    try:
        prerequisite = read_preparation(root, current)
        common = prerequisite[3]
        context = load_prepared(root, repository, prerequisite, trusted_custody)
        record(checks, "prepared-run", "pass", "prepared-package-assignment-and-custody-verified")
    except MissingPackageInput as error:
        record(checks, "prepared-run", "blocked", error.reason, prerequisites=error.missing_instances)
    except OSError:
        record(checks, "prepared-run", "blocked", "prepared-run-required-file-unavailable")
    except (BadZipFile, KeyError, TypeError, AttributeError, ValueError, IndexError):
        record(checks, "prepared-run", "fail", "invalid-prepared-run-package-or-assignment")

    history_ready = False
    if context is None:
        prior, contents, batches = {}, {}, {}
    else:
        try:
            prior, contents, batches = registry(journal, lambda directory, receipt: verify_history(context, directory, receipt),
                                                 context["custody"].get("environment_retry"))
            history_ready = True
        except (MissingPackageInput, OSError):
            record(checks, "collection-history", "blocked", "prior-custody-or-attempt-files-unavailable")
            prior, contents, batches = {}, {}, {}
        except (IndexError, KeyError, TypeError, AttributeError, ValueError):
            record(checks, "collection-history", "fail", "prior-attempt-not-linked-to-authorized-custody")
            prior, contents, batches = {}, {}, {}
    new = []
    manifest_ref = seal_ref = batch_trust = None
    step = "step-" + uuid4().hex
    with tempfile.TemporaryDirectory(prefix=".collect-", dir=journal) as temporary:
        stage = Path(temporary) / step
        stage.mkdir()
        file_receipt = None
        try:
            file_receipt = receive_file_identities(submissions, stage)
        except (OSError, ValueError):
            record(checks, "submission-file-receipt", "blocked", "incoming-manifest-unavailable")
        changed_manifest = expected is not None and file_receipt is not None and file_receipt["manifest"]["sha256"] != expected
        if changed_manifest:
            record(checks, "submission-file-receipt", "fail", "submission-manifest-differs-from-pinned-replay")
        if submissions is None or not submissions.is_dir():
            record(checks, "authorized-submissions", "blocked", "authorized-submissions-directory-unavailable")
        elif changed_manifest:
            record(checks, "authorized-submissions", "not_run", "submission-manifest-digest-mismatch")
        elif context is None:
            record(checks, "authorized-submissions", "not_run", "frozen-prepare-and-custody-required")
        elif not history_ready:
            record(checks, "authorized-submissions", "not_run", "retained-collection-history-verification-required")
        else:
            try:
                batch, raw, manifest_ref, seal, seal_raw, seal_ref, batch_trust = batch_input(submissions, context, expected)
                (stage / "submissions.json").write_bytes(raw)
                (stage / "custody-receipt.json").write_bytes(seal_raw)
                duplicate = batches.get((manifest_ref["sha256"], seal_ref["sha256"]))
                recorded = prior.copy()
                new = intake_attempts(batch["attempts"], stage, submissions, context, seal, prior, contents)
                if duplicate is not None and new and all(row["receipt_status"] == "duplicate" for row in new) and len(prior) == len(recorded):
                    try:
                        verify_replay_files(journal, duplicate)
                    except OSError:
                        record(checks, "retained-collection-replay", "blocked", "retained-collection-file-unavailable")
                    except ValueError:
                        record(checks, "retained-collection-replay", "fail", "retained-collection-file-identity-mismatch")
                    else:
                        covered = {row["blind_id"] for row in prior.values()
                                   if row["source_attempt_state"] not in ("environment_error", "unavailable")}
                        code = 0 if context["tasks"].keys() <= covered else 3
                        return announce(root.name, duplicate["step_id"], code, "unchanged-authorized-submission-batch",
                                        reused=True)
                if any(row["receipt_status"] == "invalid" for row in new):
                    record(checks, "authorized-submissions", "fail", "invalid-attempts-retained",
                           rows=[row["row"] for row in new if row["receipt_status"] == "invalid"])
                elif not new or any(row["receipt_status"] == "blocked" for row in new):
                    record(checks, "authorized-submissions", "blocked", "authorized-batch-has-incomplete-or-no-attempts")
                else:
                    record(checks, "authorized-submissions", "pass", "authorized-batch-bytes-verified")
            except MissingPackageInput as error:
                record(checks, "authorized-submissions", "blocked", error.reason)
            except OSError:
                record(checks, "authorized-submissions", "blocked", "submission-manifest-or-custody-receipt-unavailable")
            except (KeyError, TypeError, AttributeError, ValueError):
                record(checks, "authorized-submissions", "fail", "invalid-submission-batch-or-custody-receipt")

        if context is not None:
            covered = {row["blind_id"] for row in prior.values() if row["source_attempt_state"] not in ("environment_error", "unavailable")}
            missing = sorted(context["tasks"].keys() - covered)
            record(checks, "allocated-attempt-coverage", "blocked" if missing else "pass",
                   "allocated-task-attempt-records-unavailable" if missing else "all-allocated-tasks-have-recorded-attempts",
                   requested=len(context["tasks"]), collected=len(covered), missing_blind_ids=missing)
        replay = [*runner, "--phase", "security", "--action", "collect", "--run-id", root.name, "--out-root", str(root.parent)]
        if submissions is not None:
            replay.extend(("--submissions", str(submissions)))
        if trusted_custody is not None:
            replay.extend(("--custody-record", str(trusted_custody)))
        digest = expected or (manifest_ref["sha256"] if manifest_ref else file_receipt["manifest"]["sha256"] if file_receipt else None)
        if digest is not None:
            replay.extend(("--submissions-sha256", digest))
        code = store_step(stage, common, current, repository, report, replay, step, checks, manifest_ref, seal_ref, new, prior,
                          context, batch_trust, file_receipt)
        stage.rename(journal / step)
    return announce(root.name, step, code, next((row["reason"] for row in checks if row["status"] == (
        "fail" if code == 2 else "blocked")), "offline-collection-complete"))
