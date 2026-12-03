"""Reconcile externally recorded experimental modes and matching, without executing them."""

import math
import statistics
import struct
import xml.etree.ElementTree as ET

from security_blind_package import MissingPackageInput, canonical_bytes, read_instance, stream_identity
from security_prepare import check_digest
from security_task_origins import InconsistentOrigin, read_record, referenced_file, required, verify_functional_coverage, verify_identity


MODE_CHANGES = {
    "R": {"state_encoding": ("encoded", "identity"), "continuations": ("encoded", "direct")},
    "A_rewrite": {"whole_region_reconstruction_search": (True, False)},
    "A_circuit": {"cross_source_gate_fusion": (True, False), "circuit_family_selection": (True, False)},
    "A_predication": {"pure_window_execution": ("all-arms", "selected-arm")},
    "A_scan": {"private_object_access": ("full-capacity-scan", "encoded-direct")},
}

OBSERVABLES = ("executable_code_bytes", "batch_wall_seconds", "trace_bytes_per_batch")


def task_comparisons(receipt):
    inventory = read_instance(receipt, "effective_inventory_and_matching", "regionvm-effective-inventory-and-matching")
    rows = inventory["comparisons"]
    if not isinstance(rows, list):
        raise ValueError("Expected an array of registered experiment comparisons")
    results = {}
    for row in rows:
        blind_id = row["blind_id"]
        if not isinstance(blind_id, str) or not blind_id or blind_id in results:
            raise ValueError("A task has more than one registered experiment comparison")
        results[blind_id] = row
    return results, inventory.get("resource_policy")


def matched_task(observations, task, blind_id, arm, *, same_seed=False):
    comparison = observations.get(blind_id)
    if comparison is None:
        raise MissingPackageInput(f"verified-{arm}-comparison-task-unavailable")
    other, _, _ = comparison
    if (other["arm"] != arm or other["source_sha256"] != task["source_sha256"] or
            other["input_pe_sha256"] != task["input_pe_sha256"] or
            {row["source_rva"] for row in other["targets"]} != {row["source_rva"] for row in task["targets"]} or
            set(other["case_ids"]) != set(task["case_ids"]) or (same_seed and other["seed"] != task["seed"])):
        raise InconsistentOrigin("paired-arm-original-seed-or-coverage-mismatch")
    return comparison


def verify_legacy_full_configuration(root, observation, original, declared):
    task, payload, build_run = observation
    try:
        project_sha, _, project = read_record(root, task["origin"], "project", ET.fromstring)
        witnesses = verify_functional_coverage(root, task["origin"], payload, build_run)
    except MissingPackageInput as error:
        raise MissingPackageInput("full-configuration-has-no-original-capture-or-equivalent-functional-witness") from error
    protection = project.find("Protection")
    if (project_sha != task["project_sha256"] or protection is None or protection.get("VMBackend") != "regionvm" or
            protection.get("RegionVMProfile", "max") != "max"):
        raise InconsistentOrigin("legacy-full-configuration-does-not-match-the-frozen-max-project")

    effective, contract = {}, {}
    bound_fields = ("configuration_base_sha256", "effect_contract_sha256", "seed_domains")
    for records in witnesses.values():
        for witness in records:
            if witness.get("configuration_sha256") != original["configuration_sha256"]:
                continue
            settings = witness.get("effective_settings", {})
            if not isinstance(settings, dict):
                raise InconsistentOrigin("functional-witness-has-invalid-effective-settings")
            for observed, retained in ((settings, effective), ({key: witness[key] for key in bound_fields if key in witness}, contract)):
                for key, value in observed.items():
                    if key in retained and canonical_bytes(retained[key]) != canonical_bytes(value):
                        raise InconsistentOrigin("functional-witnesses-record-conflicting-full-settings")
                    retained[key] = value
    if not effective or contract.keys() != set(bound_fields):
        raise MissingPackageInput("full-configuration-has-no-original-capture-or-equivalent-functional-witness")
    if (canonical_bytes(declared["effective_settings"]) != canonical_bytes(effective) or any(
            canonical_bytes(declared.get(key)) != canonical_bytes(value) for key, value in contract.items())):
        raise InconsistentOrigin("full-configuration-differs-from-the-same-build-functional-witnesses")


def mode_record(root, observation, comparison, field):
    task, payload, build_run = observation
    _, _, origin = read_record(root, task["origin"], "build_evidence")
    digest, _, observed = read_record(root, comparison, field)
    captured = origin.get("effective_configuration_sha256")
    if captured is None and task["arm"] != "F":
        raise MissingPackageInput("experimental-build-did-not-record-its-effective-configuration")
    if captured is not None and captured != digest:
        raise InconsistentOrigin("effective-mode-file-differs-from-the-original-build-record")
    run = (1, "build", "regionvm-experiment-configuration", build_run)
    if (observed.get("schema_version"), observed.get("scope"), observed.get("schema_kind"), observed.get("run_id")) != run or any(
            observed.get(key) != expected for key, expected in {
                "artifact_sha256": payload["sha256"], "input_pe_sha256": task["input_pe_sha256"],
                "project_sha256": task["project_sha256"], "configuration_sha256": origin["configuration_sha256"],
                "source_sha256": task["source_sha256"], "seed": task["seed"],
            }.items()):
        raise InconsistentOrigin("effective-mode-record-identifies-another-build")
    if captured is None:
        verify_legacy_full_configuration(root, observation, origin, observed)
    return observed, origin


def observed_switch_difference(baseline, actual, arm):
    expected = MODE_CHANGES[arm]
    before, after = baseline["effective_settings"], actual["effective_settings"]
    if not isinstance(before, dict) or not isinstance(after, dict) or before.keys() != after.keys():
        raise InconsistentOrigin("experimental-and-full-settings-are-not-comparable")
    missing = expected.keys() - before.keys()
    if missing:
        raise MissingPackageInput("required-effective-experiment-switches-unavailable")
    difference = {key: (value, after[key]) for key, value in before.items() if value != after[key]}
    for key, values in expected.items():
        if (type(before[key]) is not type(values[0]) or type(after[key]) is not type(values[1]) or
                difference.get(key) != values):
            raise InconsistentOrigin("effective-settings-do-not-identify-the-registered-ablation")
    changed, forced = actual["changed_switches"], actual["forced_changes"]
    experimental_keys = set().union(*MODE_CHANGES.values())
    if changed != {key: values[1] for key, values in expected.items()} or not isinstance(forced, dict):
        raise InconsistentOrigin("declared-switches-do-not-match-the-actual-changes")
    if forced.keys() != difference.keys() - expected.keys() or forced.keys() & experimental_keys:
        raise InconsistentOrigin("an-unregistered-mechanism-or-policy-change-was-observed")
    for key, record in forced.items():
        if (tuple(record["values"]) != difference[key] or not isinstance(record.get("reason"), str) or
                not record["reason"].strip()):
            raise InconsistentOrigin("a-forced-setting-change-has-no-matching-record")
    return {"changed_switch_count": len(changed), "forced_change_count": len(forced)}


def compare_mode(root, observation, reference, registration):
    task, _, _ = observation
    actual, actual_build = mode_record(root, observation, registration, "effective_configuration")
    full, full_build = mode_record(root, reference, registration, "full_configuration")
    for key in ("effect_contract_sha256", "configuration_base_sha256", "seed_domains"):
        if not actual.get(key) or actual[key] != full.get(key):
            raise InconsistentOrigin("experimental-and-full-build-contracts-differ")
    for key in ("effect_contract_sha256", "configuration_base_sha256"):
        check_digest(actual[key], key)
    # Packing offsets and output sizes may change. The effective common runtime policy must agree.
    keys = ("flags", "vm_flags", "sdk_flags", "code_section_name", "registration")
    for build in (actual_build, full_build):
        if not isinstance(build.get("effective_policy"), dict) or not all(key in build["effective_policy"] for key in keys):
            raise MissingPackageInput("effective-common-runtime-policy-unavailable")
    if (any(actual_build["effective_policy"][key] != full_build["effective_policy"][key] for key in keys) or
            actual_build.get("script_sha256") != full_build.get("script_sha256")):
        raise InconsistentOrigin("experiment-changed-the-common-runtime-policy")
    return observed_switch_difference(full, actual, task["arm"])


def executable_code_bytes(stream, length):
    """Count the file-backed bytes of executable PE sections in the retained payload."""
    def read_at(offset, size):
        if offset < 0 or offset + size > length:
            raise InconsistentOrigin("resource-PE-metadata-exceeds-the-artifact")
        stream.seek(offset)
        raw = stream.read(size)
        if len(raw) != size:
            raise InconsistentOrigin("resource-PE-metadata-is-truncated")
        return raw

    if read_at(0, 2) != b"MZ":
        raise InconsistentOrigin("resource-artifact-is-not-PE")
    (offset,) = struct.unpack("<I", read_at(60, 4))
    image = read_at(offset, 24)
    if image[:6] != b"PE\0\0\x64\x86":
        raise InconsistentOrigin("resource-artifact-is-not-AMD64-PE")
    section_count, optional_size = struct.unpack_from("<H12xH", image, 6)
    if optional_size < 2 or read_at(offset + 24, 2) != b"\x0b\x02":
        raise InconsistentOrigin("resource-artifact-is-not-PE32-plus")
    table = read_at(offset + 24 + optional_size, section_count * 40)
    sections = []
    for at in range(0, len(table), 40):
        size, start = struct.unpack_from("<II", table, at + 16)
        (flags,) = struct.unpack_from("<I", table, at + 36)
        if size and flags & 0x20000000:
            if not start or start + size > length:
                raise InconsistentOrigin("an-executable-section-exceeds-the-resource-artifact")
            sections.append((start, start + size))
    sections.sort()
    if not sections or any(last > following for (_, last), (following, _) in zip(sections, sections[1:])):
        raise InconsistentOrigin("the-resource-image-has-no-disjoint-executable-file-bytes")
    return sum(end - start for start, end in sections)


def observed_batch_seconds(sample):
    wall_ms = sample.get("wall_ms")
    if type(wall_ms) not in (int, float) or not math.isfinite(wall_ms) or wall_ms <= 0:
        raise InconsistentOrigin("resource-batch-time-is-not-a-positive-finite-measurement")
    return wall_ms / 1000


def resource_totals(root, comparison, field, observation, archive, policy_sha, collector_sha):
    task, payload, build_run = observation
    _, _, recording = read_record(root, comparison, field)
    if ((recording.get("schema_version"), recording.get("scope")) != (1, "regionvm-resource-observations") or
            recording["artifact_sha256"] != payload["sha256"] or recording["input_pe_sha256"] != task["input_pe_sha256"] or
            recording["project_sha256"] != task["project_sha256"] or recording.get("build_run_id") != build_run or
            recording["policy_sha256"] != policy_sha or recording["collector_sha256"] != collector_sha):
        raise InconsistentOrigin("resource-record-names-different-build-or-policy")
    times, trace_sizes, batches = [], [], {}
    for sample in recording["batches"]:
        case = sample["case_id"]
        identity = sample["sample_id"]
        if (not isinstance(identity, str) or not identity or identity in batches or
                case not in task["case_ids"] or type(sample["exit_code"]) is not int or sample["exit_code"] != 0):
            raise InconsistentOrigin("resource-record-has-an-unregistered-or-unsuccessful-batch")
        argv = sample["batch_arguments"]
        if not isinstance(argv, list) or any(not isinstance(arg, str) for arg in argv):
            raise InconsistentOrigin("resource-batch-inputs-are-unavailable")
        batches[identity] = (case, argv)
        times.append(observed_batch_seconds(sample))
        trace, ref = referenced_file(root, sample, "trace")
        with trace.open("rb") as source:
            digest, size = stream_identity(source)
        verify_identity(ref, digest, size)
        trace_sizes.append(size)
    if not batches or {case for case, _ in batches.values()} != set(task["case_ids"]) or not any(trace_sizes):
        raise MissingPackageInput("actual-paired-resource-observations-incomplete")
    with archive.open(payload["uri"]) as image:
        code_bytes = executable_code_bytes(image, payload["bytes"])
    return dict(zip(OBSERVABLES, (code_bytes, statistics.median(times), statistics.median(trace_sizes)))), batches


def resource_ratios(candidate, full, low, high):
    if any(candidate[key] <= 0 or full[key] <= 0 for key in OBSERVABLES):
        raise MissingPackageInput("resource-ratio-has-no-positive-base-measurement")
    ratios = {key: candidate[key] / full[key] for key in OBSERVABLES}
    return ratios, all(low <= value <= high for value in ratios.values())


def compare_resources(root, observation, reference, primary, registration, frozen_policy, protocol, archive):
    task, _, _ = observation
    baseline_task, _, _ = primary
    if frozen_policy is None:
        raise MissingPackageInput("frozen-resource-matching-policy-unavailable")
    policy = protocol["acceptance"]["resource_match"]
    if (policy["min_ratio"], policy["max_ratio"]) != (0.8, 1.25) or set(policy["observables"]) != set(OBSERVABLES):
        raise InconsistentOrigin("resource-thresholds-do-not-match-the-registered-protocol")
    policy_sha, _, calibrated = read_record(root, {"policy": frozen_policy}, "policy")
    if ((calibrated.get("schema_version"), calibrated.get("scope")) != (1, "regionvm-resource-calibration") or
            calibrated["primary_B"] != protocol["freeze"]["primary_B"] or calibrated["thresholds"] != policy):
        raise InconsistentOrigin("resource-calibration-does-not-identify-the-frozen-primary-B-and-policy")
    collector = calibrated["collector_sha256"]
    check_digest(collector, "resource collector")
    if collector not in protocol["freeze"]["evaluation_toolchain_hashes"].values():
        raise InconsistentOrigin("resource-collector-is-not-in-the-frozen-toolchain")
    for arm in (task, baseline_task):
        _, _, execution = read_record(root, arm["origin"], "execution")
        if execution["source_commit"] != calibrated["legacy_source_commit"]:
            raise InconsistentOrigin("resource-matching-changed-the-frozen-legacy-compiler")
    candidate, batches = resource_totals(root, registration, "matched_observations", observation, archive, policy_sha, collector)
    full, full_batches = resource_totals(root, registration, "full_observations", reference, archive, policy_sha, collector)
    if batches != full_batches:
        raise InconsistentOrigin("resource-ratios-use-different-registered-business-batches")
    ratios, matched = resource_ratios(candidate, full, policy["min_ratio"], policy["max_ratio"])
    return {"resource_observations": {"candidate": candidate, "full": full}, "resource_ratios": ratios, "matched": matched}


def verify_experimental_origin(root, protocol, observation, observations, registration, policy, archive):
    task, _, _ = observation
    arm = task["arm"]
    reference = matched_task(observations, task, required(registration, "full_blind_id", "paired-F-task-unavailable"),
                             "F", same_seed=arm != "M")
    if arm != "M":
        return compare_mode(root, observation, reference, registration)
    primary = matched_task(observations, task, required(registration, "primary_B_blind_id", "paired-B-task-unavailable"), "B")
    return compare_resources(root, observation, reference, primary, registration, policy, protocol, archive)
