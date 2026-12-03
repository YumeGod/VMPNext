"""Receive a RegionVM protocol and check its evidence without running the evaluation.

Public artifact paths are repository-relative. The archived Debug baseline has
default paths for public_development.native_pe and public_development.baseline_report.
Optional freeze.evidence_refs map a role to {uri, sha256, bytes?, entry?}. These
URIs are relative to the supplied protocol directory. A shared JSON inventory
uses entries[{id, role, ...}] to distinguish roles without copying the contents
to the intake directory.

Package preparation additionally requires the assignment and handoff instances.
The assignment's canonical JSON SHA-256 binds the frozen commitment and the
handoff's approval list. An inventory entry can carry a nested instance object.
The private evaluation index records original PE digests in each frozen
workload's input_pe_sha256 array. Each task supplies one input_pe_sha256,
case_ids and hash-checked origin references relative to the protocol directory.
Protected tasks also identify project_sha256 and original targets. Ordinary
RegionVM uses the original build, coverage, publication and execution files.
Native and primary B can use retained native or legacy fixture recordings.
Private task references are independent of the public engineering acceptance.
An effective_inventory_and_matching instance can bind experiment comparisons
by blind_id to full_blind_id and, for M, primary_B_blind_id. Experimental
builds cross-reference their effective_configuration SHA-256 from the raw
build receipt. A historical Full counterpart may instead corroborate those
settings from its original max project and same-build Functional witnesses.
Resource comparisons refer to retained recordings and the
frozen resource_policy. Their batch traces are checked from the supplied bytes.
"""

import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess

from engineering_evidence import artifact, sha256, write_json


FROZEN_FIELDS = {
    "primary_B": "primary_B_selection",
    "hidden_corpus_commitment": "hidden_corpus_commitment",
    "allocation_commitment": "allocation_commitment",
    "independent_scoring_oracle_sha256": "independent_scoring_oracle",
    "evaluation_toolchain_hashes": "evaluation_toolchain",
    "hardware_and_concurrency": "hardware_and_concurrency",
    "analyst_roster_commitment": "analyst_roster_commitment",
}
DIGEST_FIELDS = {
    "hidden_corpus_commitment", "allocation_commitment", "independent_scoring_oracle_sha256", "analyst_roster_commitment",
}
HANDOFF_ROLES = ("blind_assignment_manifest", "blind_handoff_record")
EVALUATION_INDEX = "evaluation_index"
EXTERNAL_ROLES = tuple(FROZEN_FIELDS.values()) + (
    "training_manifest", "channel_calibration", "effective_inventory_and_matching", "independent_data_custody",
    "engineering_acceptance",
) + HANDOFF_ROLES
ARCHIVED_DEBUG_BASELINE = "tmp/regionvm/m02-legacy-debug-01"
MAIN_ARMS = {"N", "B", "R", "F", "M"}
ABLATIONS = {"A_rewrite", "A_circuit", "A_predication", "A_scan"}


def strict_json(blob):
    def distinct(items):
        values = {}
        for key, value in items:
            if key in values:
                raise ValueError("JSON contains a duplicate field")
            values[key] = value
        return values

    def reject_constant(_):
        raise ValueError("JSON contains a non-finite number")

    value = json.loads(blob.decode("utf-8"), object_pairs_hook=distinct, parse_constant=reject_constant)
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object")
    return value


def record(checks, identifier, status, reason=None, **details):
    checks.append({"id": identifier, "status": status, "reason": reason, **details})


def check_digest(value, field, length=64):
    if not isinstance(value, str) or not re.fullmatch(rf"[0-9a-f]{{{length}}}", value):
        raise ValueError(f"{field} must be a lowercase {length}-digit hexadecimal digest")


def relative_uri(value):
    if not isinstance(value, str) or not value or any(c in value for c in "\\:\x00"):
        raise ValueError("Artifact URI must be a portable relative path")
    path = PurePosixPath(value)
    if (path.is_absolute() or path.as_posix() != value or
            any(part in (".", "..") or part.rstrip(" .") != part for part in path.parts)):
        raise ValueError("Artifact URI must be a canonical relative path")
    return Path(*path.parts)


def check_protocol(protocol, spec_sha):
    if type(protocol.get("schema_version")) is not int or protocol["schema_version"] != 1:
        raise ValueError("Unsupported validation protocol schema")
    version = protocol["protocol_version"]
    if not isinstance(version, str) or not re.fullmatch(r"1\.\d+(?:-draft)?", version):
        raise ValueError("Unsupported validation protocol version")
    if protocol["task_id"] not in ("M0.3", "M8.2") or protocol["task_state"] not in (
            "Pending", "In Progress", "Blocked", "Completed"):
        raise ValueError("Invalid protocol task identity or state")
    check_digest(protocol["baseline_git"], "baseline_git", 40)
    check_digest(protocol["spec_sha256"], "spec_sha256")
    if protocol["spec_sha256"] != spec_sha:
        raise ValueError("The protocol specifies a different implementation specification")
    if protocol.get("security_decision") is not None:
        raise ValueError("A prepare protocol cannot import an assessment decision")
    for field in ("public_development", "freeze", "arms", "ablations", "information", "corpus", "allocation",
                  "outcomes", "acceptance"):
        if not isinstance(protocol[field], dict) or not protocol[field]:
            raise ValueError(f"{field} must be a nonempty object")
    if set(protocol["arms"]) != MAIN_ARMS or not ABLATIONS <= protocol["ablations"].keys():
        raise ValueError("The required protocol arms or separate controls are missing")
    clauses = protocol["required_before_blinding"]
    if not isinstance(clauses, list) or not clauses or any(not isinstance(v, str) or not v.strip() for v in clauses):
        raise ValueError("required_before_blinding must contain the documented prerequisites")
    for group, values in {
        "corpus": {"min_workloads": 24, "min_business_domains": 6, "min_workloads_per_domain": 4,
                   "min_entirely_held_out_domains": 2, "min_new_F_seeds_per_workload": 3},
        "allocation": {"min_independent_analysts_or_groups": 5},
    }.items():
        for field, minimum in values.items():
            value = protocol[group][field]
            if type(value) is not int or value < minimum:
                raise ValueError(f"{group}.{field} is below the specification minimum")
    freeze = protocol["freeze"]
    if freeze["status"] not in ("not_frozen", "frozen"):
        raise ValueError("Invalid freeze status")
    for field in DIGEST_FIELDS:
        if freeze.get(field) is not None:
            check_digest(freeze[field], f"freeze.{field}")
    if freeze.get("primary_B") not in (None, "Virtualization", "Ultra"):
        raise ValueError("Invalid primary B selection")
    for field in ("hardware_and_concurrency", "evaluation_toolchain_hashes"):
        value = freeze.get(field)
        if value is not None and (not isinstance(value, dict) or not value):
            raise ValueError(f"freeze.{field} must be an object or null")
        if field == "evaluation_toolchain_hashes" and value is not None:
            for tool, digest in value.items():
                check_digest(digest, f"freeze.evaluation_toolchain_hashes.{tool}")
    refs = freeze.get("evidence_refs", {})
    if not isinstance(refs, dict) or refs.keys() - (set(EXTERNAL_ROLES) | {EVALUATION_INDEX}):
        raise ValueError("Unknown or malformed freeze.evidence_refs roles")
    return refs


class Receipt:
    def __init__(self, root, repository, protocol):
        self.root = root
        self.repository = repository
        self.protocol = protocol
        self.checks = []
        self.materials = {}
        self.documents = {}
        self.opaque_roles = {}

    def receive(self, identifier, uri, *, expected=None, public=False, optional_size=None, entry_id=None, entry_digest=None):
        base = self.repository if public else self.protocol.parent
        anchor = "repository" if public else "protocol-directory"
        if uri is None:
            record(self.checks, identifier, "blocked", "missing-artifact-reference")
            return
        try:
            relative = relative_uri(uri)
            if expected is not None:
                check_digest(expected, identifier)
            resolved = (base / relative).resolve()
            if not resolved.is_relative_to(base):
                raise ValueError("Artifact resolves outside its reference directory")
            if resolved == self.protocol:
                raise ValueError("A supporting artifact cannot refer to the protocol itself")
            if not resolved.is_file():
                if resolved.exists():
                    raise ValueError("Artifact reference is not a regular file")
                raise FileNotFoundError(relative.as_posix())
            stat = resolved.stat()
            file_id = (stat.st_dev, stat.st_ino)
            if public:
                data = resolved.read_bytes()
                observed = {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            else:
                observed = {"bytes": stat.st_size, "sha256": sha256(resolved)}
            if (stat.st_size, stat.st_mtime_ns) != (resolved.stat().st_size, resolved.stat().st_mtime_ns):
                raise OSError("Artifact changed during verification")
            if (expected is not None and expected != observed["sha256"] or
                    optional_size is not None and optional_size != observed["bytes"]):
                record(self.checks, identifier, "fail", "artifact-identity-mismatch",
                       expected_sha256=expected, observed_sha256=observed["sha256"], uri=uri)
                return
            if not observed["bytes"]:
                raise ValueError("An evidence reference cannot be an empty file")
            entry = {"source_uri": uri, "anchor": anchor, "identity": observed, "snapshot": None}
            if public:
                target = self.root / "intake" / identifier
                target.mkdir()
                with (target / resolved.name).open("xb") as stream:
                    stream.write(data)
                entry["snapshot"] = artifact(target / resolved.name, self.root)
                self.documents[identifier] = data
            else:
                entry["entry"] = entry_id
                entry["expected_entry_sha256"] = entry_digest
                entry["role_binding"] = None
                self.opaque_roles[identifier] = (resolved, file_id if stat.st_ino else resolved)
            self.materials[identifier] = entry
            record(self.checks, identifier, "pass", "bytes-verified", material=identifier)
        except FileNotFoundError:
            record(self.checks, identifier, "blocked", "referenced-artifact-unavailable", uri=uri, anchor=anchor)
        except OSError:
            record(self.checks, identifier, "blocked", "referenced-artifact-unreadable-or-unstable", uri=uri, anchor=anchor)
        except (TypeError, ValueError) as error:
            record(self.checks, identifier, "fail", "invalid-artifact-reference", detail=str(error))

    def bind_external_roles(self):
        by_file = {}
        manifests = {}
        for role, (_, file_id) in self.opaque_roles.items():
            by_file.setdefault(file_id, []).append(role)
        for role, (path, file_id) in self.opaque_roles.items():
            material = self.materials[role]
            entry = material["entry"]
            check = f"{role}-role-binding"
            if len({self.materials[name]["identity"]["sha256"] for name in by_file[file_id]}) != 1:
                record(self.checks, check, "fail", "conflicting-shared-artifact-identities", material=role)
                continue
            if entry is None and len(by_file[file_id]) == 1:
                material["role_binding"] = "declared-by-protocol"
                record(self.checks, check, "pass", "single-role-file-received", material=role)
                continue
            if entry is None:
                record(self.checks, check, "blocked", "shared-reference-requires-an-identified-role-entry", material=role)
                continue
            try:
                if file_id not in manifests:
                    raw = path.read_bytes()
                    if hashlib.sha256(raw).hexdigest() != material["identity"]["sha256"]:
                        raise ValueError("Referenced inventory changed during role verification")
                    rows = strict_json(raw)["entries"]
                    entries = {row["id"]: row for row in rows}
                    if len(rows) != len(entries):
                        raise ValueError("Referenced inventory contains repeated entry identities")
                    manifests[file_id] = entries
                matches = manifests[file_id].get(entry)
                if matches is None or matches.get("role") != role:
                    raise ValueError("Referenced inventory entry does not identify the requested role")
                if (material["expected_entry_sha256"] is not None and
                        matches.get("sha256") != material["expected_entry_sha256"]):
                    raise ValueError("The inventory entry contradicts the protocol commitment")
                material["role_binding"] = "matching-inventory-entry"
                record(self.checks, check, "pass", "role-entry-received", material=role)
            except OSError:
                record(self.checks, check, "blocked", "role-inventory-unavailable")
            except (KeyError, TypeError, ValueError) as error:
                record(self.checks, check, "fail", "invalid-role-inventory", detail=str(error))


def windows_x64_pe(blob):
    if len(blob) < 0x40 or blob[:2] != b"MZ":
        return False
    header = int.from_bytes(blob[0x3c:0x40], "little")
    return (header >= 0x40 and header + 26 <= len(blob) and blob[header:header + 4] == b"PE\0\0" and
            int.from_bytes(blob[header + 4:header + 6], "little") == 0x8664 and
            int.from_bytes(blob[header + 24:header + 26], "little") == 0x20b)


def check_public_baseline(receipt, protocol):
    public = protocol["public_development"]
    archived = public.get("id") == "m0.2-engineering-v1" and public.get("configuration") == "Debug|x64"
    defaults = (f"{ARCHIVED_DEBUG_BASELINE}/baseline-native.exe", f"{ARCHIVED_DEBUG_BASELINE}/legacy-baseline.json") if archived else (None, None)
    for key, uri, digest_field in (
        ("public-source", public.get("source"), "source_sha256"),
        ("public-cases", public.get("inputs"), "cases_sha256"),
        ("public-native-pe", public.get("native_pe", defaults[0]), "native_pe_sha256"),
        ("public-baseline-report", public.get("baseline_report", defaults[1]), "baseline_report_sha256"),
    ):
        expected = public.get(digest_field)
        if expected is None and key != "public-source":
            record(receipt.checks, key, "blocked", "missing-declared-artifact-digest")
            continue
        receipt.receive(key, uri, expected=expected, public=True)
    if "public-cases" in receipt.documents:
        try:
            manifest = strict_json(receipt.documents["public-cases"])
            cases = manifest["cases"]
            ids = [row["id"] for row in cases]
            workloads = {row["argv"][0] for row in cases}
            if not ids or len(ids) != len(set(ids)) or len(ids) != public["cases"] or (
                    manifest["version"], len(workloads)) != (public["id"], public["source_workloads"]):
                raise ValueError("Public development cases do not match the protocol identity or counts")
            record(receipt.checks, "public-case-inventory", "pass", case_count=len(ids), workload_count=len(workloads))
        except (IndexError, KeyError, TypeError, ValueError) as error:
            record(receipt.checks, "public-case-inventory", "fail", "invalid-public-case-inventory", detail=str(error))
    else:
        record(receipt.checks, "public-case-inventory", "blocked", "public-case-manifest-unavailable")

    required = {"public-source", "public-cases", "public-native-pe", "public-baseline-report"}
    if not required <= receipt.documents.keys():
        record(receipt.checks, "public-baseline-linkage", "blocked", "public-development-artifacts-incomplete")
        return
    try:
        baseline = strict_json(receipt.documents["public-baseline-report"])
        source_files = baseline["development_set_files"]
        native = baseline["native"]
        files = receipt.materials
        expected = (protocol["baseline_git"], public["id"], public["configuration"],
                    files["public-source"]["identity"], files["public-cases"]["identity"],
                    files["public-native-pe"]["identity"]["sha256"], public["cases"])
        source_name = PurePosixPath(files["public-source"]["source_uri"]).name
        cases_name = PurePosixPath(files["public-cases"]["source_uri"]).name
        linked = (baseline["source_commit"], baseline["development_set"], baseline["configuration"] + "|x64",
                  source_files.get(source_name, source_files.get("native.cpp")), source_files.get(cases_name, source_files.get("cases.json")),
                  native["sha256"], native["case_count"])
        if (expected != linked or native["bytes"] != files["public-native-pe"]["identity"]["bytes"] or
                native["pe"]["machine"] != "AMD64" or native["pe"]["format"] != "PE32+" or
                not windows_x64_pe(receipt.documents["public-native-pe"])):
            raise ValueError("Baseline report does not identify the received native PE and public development inputs")
        if native["passed_cases"] != native["case_count"]:
            record(receipt.checks, "public-baseline-linkage", "blocked", "archived-native-case-coverage-incomplete",
                   archived_cases=native["case_count"], archived_passed_cases=native["passed_cases"])
            return
        record(receipt.checks, "public-baseline-linkage", "pass", "archived-native-case-record-verified",
               archived_cases=native["case_count"], archived_passed_cases=native["passed_cases"])
    except (KeyError, TypeError, ValueError) as error:
        record(receipt.checks, "public-baseline-linkage", "fail", "inconsistent-public-baseline-report", detail=str(error))


def check_freeze(receipt, protocol, refs):
    freeze = protocol["freeze"]
    if freeze["status"] == "frozen" and not protocol["protocol_version"].endswith("-draft"):
        record(receipt.checks, "protocol-freeze", "pass", "non-draft-freeze-declared")
    else:
        record(receipt.checks, "protocol-freeze", "blocked", "protocol-not-frozen")
    declared_by_role = {role: freeze.get(field) for field, role in FROZEN_FIELDS.items()}
    pinned_by_role = {FROZEN_FIELDS[field]: freeze.get(field) for field in DIGEST_FIELDS}
    roles = (*EXTERNAL_ROLES, EVALUATION_INDEX) if EVALUATION_INDEX in refs else EXTERNAL_ROLES
    for role in roles:
        item = refs.get(role)
        if role in declared_by_role and declared_by_role[role] is None:
            record(receipt.checks, f"{role}-declaration", "blocked", "required-freeze-field-is-null")
        if item is None:
            record(receipt.checks, role, "blocked", "no-external-evidence-reference")
            continue
        try:
            expected = item["sha256"]
            check_digest(expected, role)
            size = item.get("bytes")
            entry = item.get("entry")
            if size is not None and (type(size) is not int or size < 1):
                raise ValueError("Reference byte count must be a positive integer")
            if entry is not None and (not isinstance(entry, str) or not entry.strip()):
                raise ValueError("A role entry identifier must be a nonempty string")
            pinned = pinned_by_role.get(role)
            if entry is None and pinned is not None and pinned != expected:
                raise ValueError("Reference digest does not match the protocol commitment")
            receipt.receive(role, item["uri"], expected=expected, optional_size=size,
                            entry_id=entry, entry_digest=pinned if entry is not None else None)
        except (KeyError, TypeError, ValueError) as error:
            record(receipt.checks, role, "fail", "invalid-sealed-evidence-reference", detail=str(error))
    receipt.bind_external_roles()


def pinned_replay(replay, protocol, expected):
    if expected is None:
        return replay
    pinned = replay[:2]
    args = iter(replay[2:])
    for token in args:
        if token in ("--protocol", "--protocol-sha256"):
            next(args)
        elif not token.startswith(("--protocol=", "--protocol-sha256=")):
            pinned.append(token)
    return [*pinned, "--protocol", str(protocol), "--protocol-sha256", expected]


def receive_protocol(path, root, checks, expected, spec_sha):
    try:
        raw = path.read_bytes()
    except OSError:
        record(checks, "protocol-identity", "blocked" if expected else "fail", "protocol-file-unavailable",
               expected_sha256=expected)
        return None, None, None
    observed = hashlib.sha256(raw).hexdigest()
    if expected is not None and observed != expected:
        record(checks, "protocol-identity", "fail", "protocol-digest-mismatch",
               expected_sha256=expected, observed_sha256=observed)
        return None, None, None
    snapshot = root / "intake" / "protocol.json"
    with snapshot.open("xb") as stream:
        stream.write(raw)
    registered = artifact(snapshot, root)
    try:
        protocol = strict_json(raw)
        refs = check_protocol(protocol, spec_sha)
    except (KeyError, TypeError, ValueError) as error:
        record(checks, "protocol-schema-and-spec", "fail", "invalid-protocol-input", detail=str(error))
        return None, None, registered
    record(checks, "protocol-schema-and-spec", "pass", "protocol-received")
    return protocol, refs, registered


def assess_package(receipt, protocol, package, assignment, manifest):
    from zipfile import BadZipFile

    from security_blind_package import MissingPackageInput
    from security_package_readiness import verify_denominator, verify_public_engineering
    from security_task_origins import verify_task_origins

    tasks = []
    floor_ok = engineering_ok = origins_ok = False
    candidate = receipt.root / package["artifact"]["uri"]
    try:
        counts, gaps, tasks = verify_denominator(receipt, protocol, assignment, manifest)
        floor_ok = not gaps
        record(receipt.checks, "package-evaluation-denominator", "pass" if floor_ok else "blocked",
               gaps[0] if gaps else "committed-private-index-and-payloads-linked", remaining=gaps, **counts)
    except MissingPackageInput as error:
        record(receipt.checks, "package-evaluation-denominator", "blocked", error.reason)
    except OSError:
        record(receipt.checks, "package-evaluation-denominator", "blocked", "evaluation-index-unavailable")
    except (KeyError, TypeError, ValueError) as error:
        record(receipt.checks, "package-evaluation-denominator", "fail", "invalid-evaluation-index", detail=str(error))
    try:
        counts = verify_public_engineering(receipt, protocol)
        record(receipt.checks, "package-engineering-evidence", "pass", "recorded-public-M8.1-execution-verified", **counts)
        engineering_ok = True
    except MissingPackageInput as error:
        record(receipt.checks, "package-engineering-evidence", "blocked", error.reason)
    except OSError:
        record(receipt.checks, "package-engineering-evidence", "blocked", "M8.1-evidence-or-product-unavailable")
    except (KeyError, TypeError, ValueError) as error:
        record(receipt.checks, "package-engineering-evidence", "fail", "invalid-M8.1-product-evidence", detail=str(error))
    if tasks:
        try:
            status, origins = verify_task_origins(receipt, protocol, tasks, candidate)
            origins_ok = status == "pass"
            record(receipt.checks, "package-task-origins", status,
                   "assigned-artifact-origins-linked" if origins_ok else "assigned-artifact-origin-evidence-incomplete", **origins)
        except (BadZipFile, OSError):
            record(receipt.checks, "package-task-origins", "blocked", "candidate-archive-unavailable")
    else:
        record(receipt.checks, "package-task-origins", "blocked", "verified-indexed-tasks-unavailable")
    if floor_ok and engineering_ok and origins_ok:
        final = receipt.root / "blind-package.zip"
        if final.exists() or artifact(candidate, receipt.root) != package["artifact"]:
            record(receipt.checks, "blind-package-eligibility", "fail", "candidate-archive-changed-or-final-name-occupied")
            return
        candidate.rename(final)
        package.update(artifact={**package["artifact"], "uri": final.name}, disposition="prepared")
        record(receipt.checks, "blind-package-eligibility", "pass", "ready-with-recorded-evaluation-and-engineering-evidence")
    else:
        record(receipt.checks, "blind-package-eligibility", "blocked", "archive-byte-validation-is-not-evaluation-readiness")


def prepare_protocol(path, root, repository, common, report, replay, expected=None):
    path = path.resolve()
    intake = root / "intake"
    intake.mkdir()
    receipt = Receipt(root, repository, path)
    protocol, refs, registered = receive_protocol(path, root, receipt.checks, expected, common["spec_sha256"])
    if protocol is not None:
        try:
            git = subprocess.run(["git", "cat-file", "-t", protocol["baseline_git"]], cwd=repository, text=True, capture_output=True)
            if git.returncode:
                record(receipt.checks, "baseline-commit", "blocked", "baseline-commit-unavailable")
            elif git.stdout.strip() != "commit":
                record(receipt.checks, "baseline-commit", "fail", "baseline-object-is-not-a-commit")
            else:
                record(receipt.checks, "baseline-commit", "pass")
            check_public_baseline(receipt, protocol)
            check_freeze(receipt, protocol, refs)
        except OSError:
            record(receipt.checks, "protocol-evidence", "blocked", "evidence-environment-unavailable")
        except (KeyError, TypeError, ValueError) as error:
            record(receipt.checks, "protocol-evidence", "fail", "invalid-protocol-evidence", detail=str(error))
    offline_invalid = [row["id"] for row in receipt.checks if row["status"] == "fail"]
    offline_missing = [row["id"] for row in receipt.checks if row["status"] == "blocked"]
    offline_status = "invalid" if offline_invalid else "blocked" if offline_missing else "pass"
    package = None
    if offline_status == "pass":
        from security_blind_package import MissingPackageInput, create_blind_package

        try:
            package, assignment, plan = create_blind_package(receipt, protocol)
            assess_package(receipt, protocol, package, assignment, plan)
            record(receipt.checks, "blind-package", "pass", "archive-payload-bytes-verified", **package)
        except MissingPackageInput as error:
            record(receipt.checks, "blind-package", "blocked", error.reason, missing_instances=error.missing_instances)
        except OSError:
            record(receipt.checks, "blind-package", "blocked", "package-artifact-unavailable-or-unwritable")
        except (KeyError, TypeError, ValueError) as error:
            record(receipt.checks, "blind-package", "fail", "invalid-blind-package-input", detail=str(error))
    else:
        record(receipt.checks, "blind-package", "not_run", "offline-receipt-not-complete")
    invalid = [row for row in receipt.checks if row["status"] == "fail"]
    missing = [row for row in receipt.checks if row["status"] == "blocked"]
    package_ready = package is not None and package["disposition"] == "prepared"
    code = 2 if invalid else 0 if not missing and package_ready else 3
    status = {0: "pass", 2: "invalid", 3: "blocked"}[code]
    protocol_sha = registered["sha256"] if registered else expected
    replay = pinned_replay(replay, path, protocol_sha)
    receipt_status = "rejected" if offline_invalid else "accepted" if registered else "unavailable"
    summary = {"status": status, "exit_code": code,
               "task_state": {"invalid": "Pending", "blocked": "Blocked", "pass": "In Progress"}[status],
               "receipt_status": receipt_status, "receipt": registered, "checks": receipt.checks,
               "offline_receipt": {"status": offline_status, "missing": offline_missing, "invalid": offline_invalid},
               "missing": missing, "invalid": invalid, "materials": receipt.materials}
    package_check = next(row for row in receipt.checks if row["id"] == "blind-package")
    eligibility = next((row for row in receipt.checks if row["id"] == "blind-package-eligibility"),
                       {"id": "blind-package-eligibility", "status": "not_run", "reason": "no-byte-verified-archive"})
    pending_handoff = {role for role in HANDOFF_ROLES if receipt.materials.get(role, {}).get("role_binding") is None}
    pending_handoff.update(row["role"] for row in package_check.get("missing_instances", ()))
    prepared = {
        **report, "scope": "independent-security-protocol-prepare", "action": "prepare", "status": status, "exit_code": code,
        "protocol_sha256": protocol_sha,
        "protocol_version": protocol["protocol_version"] if protocol is not None else None,
        "declared_freeze_status": protocol["freeze"]["status"] if protocol is not None else None,
        "prepare": summary, "assessment_status": "not_run",
        "blind_package": package_check,
        "blind_package_eligibility": eligibility,
        "blind_handoff": {"status": "not_run", "missing_instance_evidence": sorted(pending_handoff),
                          "independent_authority_verified": None},
        "raw_refs": ([registered] if registered else []) + [row["snapshot"] for row in receipt.materials.values() if row["snapshot"]] +
        ([package["artifact"]] if package else []),
        "limitations": ["Preparation registers supplied evidence and packages approved files offline.",
                        "Distribution, independent authority, acquisition and scoring require separate evidence."],
    }
    write_json(root / "security-report.json", prepared)
    security_report = artifact(root / "security-report.json", root)
    write_json(root / "evidence.json", {
        **common, "task_id": "M8.2", "task_state": summary["task_state"], "maturity": "Bootstrap", "phase": "security",
        "action": "prepare", "status": status, "exit_code": code, "requirements": receipt.checks,
        "implementation_paths": [artifact(repository / "tests/regionvm" / name, repository) for name in
                                 ("run.py", "security_prepare.py", "security_blind_package.py",
                                  "security_package_readiness.py", "security_task_origins.py", "security_experiment_origins.py")],
        "config": {"scope": "offline-protocol-prepare"}, "environment": None, "tool_versions": None, "commands": [],
        "build_targets": [], "input_pe_sha256": None, "product_pe_sha256": None, "proof": [],
        "gates": [{"id": row["id"], "status": row["status"], "reason": row["reason"], "evidence_refs": [security_report]}
                  for row in receipt.checks],
        "replay_argv": replay, "unverified": [row["id"] for row in missing],
        "first_counterexample_ref": security_report if invalid else None, "security_report": security_report,
    })
    write_json(root / "coverage.json", {
        **common, "scope": "protocol-receipt", "requested_profile": None, "actual_profile": None, "build_seed": None,
        "product_pe_sha256": None, "fixture": None, "protected_targets": [], "regions": [],
        "denominator": dict.fromkeys(("requested", "eligible", "selected", "materialized", "executed")),
        "effect_counts": {"expected": None, "observed": None}, "cases": [], "mechanisms": [], "unmatched": [], "exclusions": [],
    })
    write_json(root / "replay.json", {**common, "scope": "local-replay", "argv": replay, "cwd": str(Path.cwd()),
                                     "protocol_snapshot": registered, "protocol_sha256": protocol_sha,
                                     "protocol_reference_directory": str(path.parent)})
    print(json.dumps({"phase": "security", "action": "prepare", "run_id": root.name, "status": status,
                      "receipt_status": summary["receipt_status"], "missing": [row["id"] for row in missing],
                      "invalid": [row["id"] for row in invalid], "exit_code": code}, ensure_ascii=False))
    return code
