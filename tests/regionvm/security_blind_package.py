"""Materialize only externally assigned, explicitly approved payloads."""

import hashlib
import json
from pathlib import Path
import re
import tempfile
import zipfile

from engineering_evidence import artifact
from security_prepare import check_digest, relative_uri, strict_json


ASSIGNMENT_ROLE = "blind_assignment_manifest"
HANDOFF_ROLE = "blind_handoff_record"


class MissingPackageInput(ValueError):
    def __init__(self, reason, missing_instances=()):
        super().__init__(reason)
        self.reason = reason
        self.missing_instances = list(missing_instances)


def canonical_bytes(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def read_instance(receipt, role, scope):
    material = receipt.materials.get(role)
    if not material or not material["role_binding"]:
        raise MissingPackageInput(f"{role}-not-bound")
    path, _ = receipt.opaque_roles[role]
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != material["identity"]["sha256"] or len(raw) != material["identity"]["bytes"]:
        raise ValueError(f"{role} changed after intake")
    value = strict_json(raw)
    if material["entry"] is not None:
        entries = [row for row in value["entries"] if row["id"] == material["entry"] and row["role"] == role]
        if len(entries) != 1:
            raise ValueError(f"{role} no longer identifies its inventory entry")
        value = entries[0].get("instance")
    if value is None or isinstance(value, dict) and "scope" not in value:
        raise MissingPackageInput(f"{role}-instance-missing")
    if not isinstance(value, dict) or value.get("scope") != scope or value.get("schema_version") != 1:
        raise ValueError(f"Invalid {role} instance")
    return value


def contained(root, uri):
    path = (root / relative_uri(uri)).resolve()
    if not path.is_relative_to(root):
        raise ValueError("Package input escapes its approved directory")
    return path


def private_paths(receipt):
    sealed = [receipt.protocol, *(path for path, _ in receipt.opaque_roles.values())]
    private_public_material = [
        row for role, row in receipt.materials.items()
        if row["anchor"] == "repository" and role != "public-native-pe"
    ]
    paths = [*sealed, *((receipt.repository / relative_uri(row["source_uri"])).resolve() for row in private_public_material)]
    digests = {
        row["identity"]["sha256"] for role, row in receipt.materials.items() if role != "public-native-pe"
    }
    digests.add(artifact(receipt.root / "intake" / "protocol.json", receipt.root)["sha256"])
    return sealed, paths, digests


def approved_entries(receipt, protocol):
    instances = {}
    missing = []
    for role, scope in ((ASSIGNMENT_ROLE, "regionvm-blind-assignment"), (HANDOFF_ROLE, "regionvm-blind-handoff")):
        try:
            instances[role] = read_instance(receipt, role, scope)
        except MissingPackageInput as error:
            missing.append({"role": role, "reason": error.reason})
    if missing:
        raise MissingPackageInput("blind-package-instances-missing", missing)
    assignment, handoff = instances[ASSIGNMENT_ROLE], instances[HANDOFF_ROLE]
    plan_sha = hashlib.sha256(canonical_bytes(assignment)).hexdigest()
    if plan_sha != protocol["freeze"]["allocation_commitment"] or plan_sha != handoff["assignment_sha256"]:
        raise ValueError("The approved handoff, allocation commitment and assignment do not identify one plan")
    payload_root = contained(receipt.protocol.parent, handoff["distribution_root"])
    if not payload_root.is_dir():
        raise MissingPackageInput("approved-distribution-directory-unavailable")
    sealed_paths, excluded_paths, sealed_digests = private_paths(receipt)
    if any(path.is_relative_to(payload_root) for path in sealed_paths):
        raise ValueError("The approved distribution directory contains registered private or oracle material")
    excluded_ids = set()
    for path in excluded_paths:
        if path.is_file():
            stat = path.stat()
            if stat.st_ino:
                excluded_ids.add((stat.st_dev, stat.st_ino))

    approvals = handoff["approved_artifacts"]
    assignments = assignment["assignments"]
    if not isinstance(approvals, list) or not isinstance(assignments, list):
        raise ValueError("Assignment and approval entries must be arrays")
    if not assignments or not approvals:
        raise MissingPackageInput("assigned-distributable-artifacts-missing")
    allowlist = {}
    for row in approvals:
        identifier = row["id"]
        if not isinstance(identifier, str) or not identifier.strip() or identifier in allowlist:
            raise ValueError("Duplicate or invalid approved artifact identity")
        allowlist[identifier] = row

    requested = []
    used = set()
    for assignment_row in assignments:
        identifier = assignment_row["blind_id"]
        if (not isinstance(identifier, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}", identifier) or
                re.fullmatch(r"CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9]", identifier, re.IGNORECASE)):
            raise ValueError("Invalid portable blind identifier")
        folded = identifier.casefold()
        if folded in used:
            raise ValueError("Duplicate blind identifier")
        used.add(folded)
        approved = allowlist.get(assignment_row["artifact_id"])
        if approved is None:
            raise MissingPackageInput("an-assigned-artifact-is-not-approved-for-distribution")
        source = contained(payload_root, approved["uri"])
        digest, size = approved["sha256"], approved["bytes"]
        check_digest(digest, "approved_artifact.sha256")
        if type(size) is not int or size <= 0:
            raise ValueError("Approved artifact byte count must be positive")
        if not source.is_file():
            if source.exists():
                raise ValueError("An approved artifact is not a regular file")
            raise MissingPackageInput("an-approved-artifact-is-unavailable")
        stat = source.stat()
        if source in excluded_paths or digest in sealed_digests or (stat.st_dev, stat.st_ino) in excluded_ids:
            raise ValueError("An approved payload aliases registered private or oracle material")
        requested.append((source, {"blind_id": identifier, "uri": f"payload/{identifier}.bin",
                                   "sha256": digest, "bytes": size}))
    return requested, assignment, plan_sha


def stream_identity(source, writer=None):
    digest, size = hashlib.sha256(), 0
    for block in iter(lambda: source.read(1024 * 1024), b""):
        digest.update(block)
        size += len(block)
        if writer is not None:
            writer.write(block)
    return digest.hexdigest(), size


def verify_archive(path, manifest):
    expected = manifest["entries"]
    with zipfile.ZipFile(path) as archive:
        if archive.namelist() != ["manifest.json", *(row["uri"] for row in expected)]:
            raise ValueError("Blind package directory does not match the dispatch manifest")
        if archive.read("manifest.json") != canonical_bytes(manifest):
            raise ValueError("Blind package dispatch manifest changed")
        for row in expected:
            with archive.open(row["uri"]) as payload:
                if stream_identity(payload) != (row["sha256"], row["bytes"]):
                    raise ValueError("Blind package payload does not match the approval")


def create_blind_package(receipt, protocol):
    requested, assignment, assignment_sha = approved_entries(receipt, protocol)
    manifest = {"schema_version": 1, "scope": "regionvm-blind-package", "entries": [row for _, row in requested]}
    final = receipt.root / "blind-package-candidate.zip"
    if final.exists():
        raise ValueError("A blind package already exists for this intake")
    with tempfile.TemporaryDirectory(prefix="package-", dir=receipt.root) as temporary:
        staged = Path(temporary) / final.name
        with zipfile.ZipFile(staged, "x") as archive:
            archive.writestr(zipfile.ZipInfo("manifest.json"), canonical_bytes(manifest))
            for source, row in requested:
                with source.open("rb") as file, archive.open(zipfile.ZipInfo(row["uri"]), "w", force_zip64=True) as payload:
                    if stream_identity(file, payload) != (row["sha256"], row["bytes"]):
                        raise ValueError("Approved artifact bytes do not match their registered identity")
        try:
            verify_archive(staged, manifest)
        except zipfile.BadZipFile as error:
            raise ValueError("Generated blind package cannot be reopened") from error
        staged.rename(final)
    evidence = {"artifact": artifact(final, receipt.root), "assignment_sha256": assignment_sha,
                "payload_count": len(requested), "manifest_sha256": hashlib.sha256(canonical_bytes(manifest)).hexdigest(),
                "disposition": "local-candidate"}
    return evidence, assignment, manifest
