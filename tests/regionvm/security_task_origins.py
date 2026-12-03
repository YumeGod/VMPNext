"""Bind approved payloads to their original inputs and retained execution records."""

from collections import Counter, defaultdict
import hashlib
from pathlib import PureWindowsPath
import xml.etree.ElementTree as ET
from zipfile import ZipFile

from security_blind_package import MissingPackageInput, contained, stream_identity
from security_prepare import ABLATIONS, MAIN_ARMS, check_digest, strict_json


class InconsistentOrigin(ValueError):
    """A safe, fixed explanation of a checked identity conflict."""


def required(row, key, reason):
    value = row.get(key)
    if value is None:
        raise MissingPackageInput(reason)
    return value


def referenced_file(root, origin, role):
    ref = required(origin, role, f"task-{role}-reference-unavailable")
    path = contained(root, ref["uri"])
    check_digest(ref["sha256"], role)
    return path, ref


def verify_identity(ref, digest, size):
    if ref["sha256"] != digest or ("bytes" in ref and (type(ref["bytes"]) is not int or ref["bytes"] != size)):
        raise ValueError("A task evidence reference differs from its supplied file")


def read_record(root, origin, role, parser=strict_json):
    path, ref = referenced_file(root, origin, role)
    raw = path.read_bytes()
    verify_identity(ref, hashlib.sha256(raw).hexdigest(), len(raw))
    return ref["sha256"], len(raw), parser(raw)


def pe64(stream):
    dos = stream.read(64)
    if len(dos) < 64 or dos[:2] != b"MZ":
        return False
    offset = int.from_bytes(dos[60:64], "little")
    if offset < 64:
        return False
    stream.seek(offset)
    header = stream.read(26)
    return (len(header) == 26 and header[:6] == b"PE\0\0\x64\x86" and header[24:26] == b"\x0b\x02")


def same_file(observed, expected):
    return (observed.get("sha256"), observed.get("bytes")) == (expected["sha256"], expected["bytes"])


def member_key(record, keys):
    values = tuple(record[name] for name in keys)
    if any(not isinstance(value, str) or not value for value in values[:-1]):
        raise ValueError("An original selected target is missing its selector")
    if type(values[-1]) is not int or not 0 <= values[-1] <= 0xffffffff:
        raise ValueError("An original selected target has an invalid source RVA")
    return values


def target_set(records, keys):
    if not isinstance(records, list):
        raise ValueError("Task targets must be an array")
    targets = [member_key(row, keys) for row in records]
    if len(set(targets)) != len(targets):
        raise ValueError("A task repeats a selected target")
    return set(targets)


def recorded_cases(rows, wanted):
    if not isinstance(rows, list):
        raise ValueError("An execution record must contain case observations")
    records = {}
    for row in rows:
        case = row["case"]
        if not isinstance(case, str) or not case or case in records:
            raise ValueError("An execution record repeats a case or has an invalid case identity")
        records[case] = row
    if not wanted <= records.keys():
        raise MissingPackageInput("task-execution-does-not-cover-registered-cases")
    return [records[case] for case in sorted(wanted)]


def recorded_product_execution(record, payload, build_run):
    run_ids = [record.get("run_id"), record.get("build", {}).get("run_id"), record.get("evidence", {}).get("run_id")]
    if any(run_id not in (None, build_run) for run_id in run_ids):
        raise InconsistentOrigin("executed-product-or-run-mismatch")
    wrappers = [record[key] for key in ("public_execution", "protected_execution", "replay") if key in record]
    if wrappers:
        if len(wrappers) != 1 or "artifact" in record:
            raise InconsistentOrigin("ambiguous-product-execution-record")
        record = wrappers[0]
    if "run" in record:
        if (record.get("worker_exit_code") != 0 or record.get("behavior_matches") is not True or
                not same_file(record["artifact"], payload)):
            raise InconsistentOrigin("recorded-product-worker-did-not-execute-the-assigned-artifact")
        record = record["run"]
    if not same_file(record["artifact"], payload) or record.get("run_id", build_run) != build_run:
        raise InconsistentOrigin("executed-product-or-run-mismatch")
    return record


def observed_regionvm_build(root, origin, task, payload, project_sha, protection, wanted):
    seed = required(task, "seed", "task-seed-unavailable")
    check_digest(seed, "task seed")
    _, _, evidence = read_record(root, origin, "build_evidence")
    _, _, coverage = read_record(root, origin, "coverage")
    _, _, publication = read_record(root, origin, "publication")
    run = evidence["run_id"]
    for report, kind in ((evidence, "regionvm-build-result"), (coverage, "regionvm-build-request-coverage"),
                         (publication, "regionvm-build-publication")):
        if not isinstance(run, str) or not run or (report.get("schema_version"), report.get("scope"),
                report.get("schema_kind"), report.get("run_id")) != (1, "build", kind, run):
            raise ValueError("The private build reports do not identify one publication run")
    if (evidence["input_sha256"] != task["input_pe_sha256"] or
            evidence.get("input_pe_sha256", evidence["input_sha256"]) != task["input_pe_sha256"] or
            evidence["project_sha256"] != project_sha):
        raise InconsistentOrigin("build-original-or-project-mismatch")
    recorded_seed = coverage.get("build_seed")
    requested_seed = protection.get("RegionVMSeed")
    if requested_seed in (None, "random"):
        if recorded_seed is None:
            raise MissingPackageInput("task-effective-build-seed-unavailable")
    elif requested_seed.lower() != seed:
        raise InconsistentOrigin("fixed-project-seed-mismatch")
    if recorded_seed is not None and recorded_seed != seed:
        raise InconsistentOrigin("effective-build-seed-mismatch")
    digest = payload["sha256"]
    if (evidence["backend"] != "regionvm" or (evidence["stage"], evidence["status"]) != ("verification", "verified") or
            evidence["verified_staged_pe_sha256"] != digest or coverage["verified_staged_pe_sha256"] != digest or
            evidence.get("publication_file") != "publication.json" or
            (publication["stage"], publication["status"], publication["product_pe_sha256"]) != ("publication", "published", digest) or
            any(report.get("product_pe_sha256") not in (None, digest) for report in (evidence, coverage))):
        raise InconsistentOrigin("publication-payload-mismatch")
    if task["arm"] == "F" and (protection.get("VMBackend") != "regionvm" or
            protection.get("RegionVMProfile", "max") != "max" or coverage["actual_profile"] != "max"):
        raise ValueError("The fixed project and build do not identify the ordinary regionvm/max configuration")
    keys = ("region_id", "input_selector", "source_rva")
    goals = target_set(required(task, "targets", "task-targets-unavailable"), keys)
    records = [row for row in coverage["records"] if row.get("region_id") is not None]
    declarations = Counter(
        (region.attrib["Id"], ", ".join(f"{key}={member.attrib[key]}" for key in ("MapAddress", "RVA", "Index")
                                     if key in member.attrib))
        for region in protection.findall("./Regions/Region") for member in region.findall("Member")
    )
    if (not goals or target_set(records, keys) != goals or
            Counter((row["region_id"], row["input_selector"]) for row in records) != declarations or
            any(coverage["denominator"].get(key) != len(goals) for key in ("requested", "parsed", "verified")) or
            any(row.get("status") != "verified" or row.get("selected_backend") != "regionvm" or
                type(row.get("installed_entry_rva")) is not int or not row.get("native_code") for row in records)):
        raise InconsistentOrigin("selected-targets-mismatch")
    _, _, execution = read_record(root, origin, "execution")
    execution = recorded_product_execution(execution, payload, run)
    samples = recorded_cases(execution["samples"], wanted)
    if execution["behavior_matches"] is not True or any(
            row["behavior_matches"] is not True or not isinstance(row["actual"], dict) or
            not row["actual"] or row["actual"] != row["expected"] for row in samples):
        raise ValueError("The recorded product execution does not match the supplied expected observations")
    return {"case_count": len(samples), "target_count": len(goals)}, run


def legacy_samples(record, wanted, artifact_name):
    samples = {}
    for case in recorded_cases(record["checks"], wanted):
        runs = case["samples"]
        if case["status"] != "passed" or not runs or any(
                row["status"] != "passed" or type(row["exit_code"]) is not int or not row["argv"] or
                PureWindowsPath(row["argv"][0]).name != artifact_name or
                any(not isinstance(row[key], str) for key in ("stdout", "stderr")) for row in runs):
            raise ValueError("A legacy execution case failed or names a different executable")
        observations = {(tuple(row["argv"][1:]), row["exit_code"], row["stdout"], row["stderr"]) for row in runs}
        if len(observations) != 1:
            raise ValueError("Legacy execution repeats the case with conflicting observations")
        samples[case["case"]] = observations.pop()
    return samples


def native_business(archive, original, payload, wanted):
    formats = [mode for mode in ("exe", "dll") if same_file(archive["inputs"][mode], original)]
    if len(formats) != 1 or not same_file(original, payload):
        raise InconsistentOrigin("executed-native-image-mismatch")
    mode = formats[0]
    if archive["native_exe_and_dll"] != "passed":
        raise MissingPackageInput("native-business-execution-not-passed")
    cases = recorded_cases([{**row, "case": row["id"]} for row in archive["cases"]], wanted)
    for row in cases:
        expected, observed = row["expected"], row["actual"][mode]
        if not expected or row["command"]["exit_code"] != 0 or any(observed.get(key) != value for key, value in expected.items()):
            raise InconsistentOrigin("native-business-output-mismatch")
    return {"case_count": len(cases), "target_count": None}


def observed_baseline(root, origin, task, payload, original_size, wanted, protocol):
    _, _, archive = read_record(root, origin, "execution")
    original = {"sha256": task["input_pe_sha256"], "bytes": original_size}
    if task["arm"] == "N" and "native_exe_and_dll" in archive:
        return native_business(archive, original, payload, wanted), None
    if archive.get("format_version") != 2:
        raise MissingPackageInput("usable-native-or-legacy-execution-record-unavailable")
    native = archive["native"]
    if not same_file(native, original) or archive["native_build"]["exit_code"] != 0:
        raise ValueError("The legacy archive does not identify the supplied original image")
    native_cases = legacy_samples(native, wanted, native["file"])
    if task["arm"] == "N":
        if not same_file(native, payload):
            raise ValueError("The native task payload is not its observed original image")
        return {"case_count": len(native_cases), "target_count": None}, None

    name = required(origin, "legacy_arm", "task-legacy-configuration-unavailable")
    primary = protocol["freeze"]["primary_B"]
    code, number = {"Virtualization": ("V", "0"), "Ultra": ("U", "2")}[primary]
    variant = archive.get("protected_arms", {}).get(name, {}).get("modes", {}).get(primary.lower())
    if variant is None:
        raise MissingPackageInput("frozen-primary-B-configuration-not-recorded")
    project_sha, project_size, project = read_record(root, origin, "project", ET.fromstring)
    build = variant["compile"]
    if (project_sha != required(task, "project_sha256", "task-project-identity-unavailable") or
            not same_file(build["project"], {"sha256": project_sha, "bytes": project_size}) or
            variant["business_input_sha256"] != original["sha256"] or not same_file(variant["artifact"], payload) or
            build["exit_code"] != 0 or build.get("selection_matches") is not True):
        raise ValueError("The primary B build does not bind the input, project, selected configuration and payload")
    targets = target_set(required(task, "targets", "task-targets-unavailable"), ("member", "source_rva"))
    protection = project.find("Protection")
    selection = build["selection"]
    selected = target_set([{"member": row["name"], "source_rva": row["address"] - native["pe"]["image_base"]}
                           for row in selection], ("member", "source_rva"))
    declarations = Counter((row.get("MapAddress"), row.get("CompilationType")) for row in protection.findall("./Procedures/Procedure"))
    if (not targets or selected != targets or any(row["compilation_type"] != code for row in selection) or
            declarations != Counter((row["name"], number) for row in selection)):
        raise ValueError("The frozen primary B project and coverage do not match the assigned original targets")
    if legacy_samples(variant, wanted, variant["artifact"]["file"]) != native_cases:
        raise ValueError("The selected primary B execution does not match its native observations")
    return {"case_count": len(native_cases), "target_count": len(targets)}, archive["run_id"]


EXPERIMENT_EVIDENCE_GAPS = {
    "R": "effective-identity-state-and-direct-continuation-evidence-unavailable",
    "M": "frozen-resource-policy-and-paired-artifact-evidence-unavailable",
    "A_rewrite": "effective-rewrite-ablation-evidence-unavailable",
    "A_circuit": "effective-circuit-ablation-evidence-unavailable",
    "A_predication": "effective-predication-ablation-evidence-unavailable",
    "A_scan": "effective-scan-ablation-evidence-unavailable",
}

FUNCTIONAL_MECHANISMS = {
    "whole-region-rewrite", "multiple-output-circuit", "pure-window-two-arms", "private-object-scan",
}


def verify_functional_coverage(root, origin, payload, build_run):
    coverage_path, _ = referenced_file(root, origin, "functional_coverage")
    _, _, report = read_record(root, origin, "functional_coverage")
    digest = payload["sha256"]
    products = report.get("product_pe_sha256")
    if (report.get("schema_version") != 1 or report.get("scope") != "engineering" or
            not isinstance(products, list) or digest not in products):
        raise InconsistentOrigin("functional-coverage-names-unrelated-products")
    observed = defaultdict(list)
    for mechanism in report["mechanisms"]:
        if mechanism["kind"] not in FUNCTIONAL_MECHANISMS or mechanism["status"] != "pass":
            continue
        witnesses = mechanism.get("evidence_refs") or ()
        for ref in witnesses:
            _, _, witness = read_record(coverage_path.parent, {"witness": ref}, "witness")
            if witness.get("product_pe_sha256") != digest or witness.get("build_run_id", witness.get("run_id")) != build_run:
                continue
            locations = witness.get("observed_addresses_or_pcs")
            if witness.get("kind") != mechanism["kind"] or not isinstance(locations, (dict, list)) or not locations:
                continue
            observed[mechanism["kind"]].append(witness)
    if observed.keys() != FUNCTIONAL_MECHANISMS:
        raise MissingPackageInput("task-functional-mechanism-witnesses-incomplete")
    return observed


def verify_task_origin(root, protocol, task, workload, payload, packaged):
    origin = required(task, "origin", "task-provenance-references-unavailable")
    if not pe64(packaged):
        raise ValueError("The distributed payload is not an AMD64 PE32+ image")
    if task["artifact_sha256"] != payload["sha256"] or task["source_sha256"] != workload["source_sha256"]:
        raise ValueError("The task does not identify its assigned payload and frozen workload")
    original = required(task, "input_pe_sha256", "task-original-image-identity-unavailable")
    check_digest(original, "input PE")
    originals = required(workload, "input_pe_sha256", "frozen-workload-original-image-identities-unavailable")
    if not isinstance(originals, list) or not originals:
        raise ValueError("Frozen workload input PE identities must be a nonempty array")
    for digest in originals:
        check_digest(digest, "frozen input PE")
    input_path, input_ref = referenced_file(root, origin, "input")
    if original not in originals or input_ref["sha256"] != original:
        raise ValueError("The task input PE does not match its frozen workload and original reference")
    with input_path.open("rb") as source:
        if not pe64(source):
            raise ValueError("The supplied original is not an AMD64 PE32+ image")
        source.seek(0)
        digest, size = stream_identity(source)
    verify_identity(input_ref, digest, size)

    registered = required(task, "case_ids", "task-execution-case-identities-unavailable")
    if not isinstance(registered, list) or not registered or any(not isinstance(case, str) or not case for case in registered):
        raise ValueError("A task must identify its registered execution cases")
    wanted = set(registered)
    if len(wanted) != len(registered):
        raise ValueError("The task repeats a registered execution case")
    if task["arm"] in ("N", "B", "M"):
        if task.get("seed") is not None or (task["arm"] == "N" and task.get("project_sha256") is not None):
            raise ValueError("A fixed baseline task declares an unsupported seed or project")
        return observed_baseline(root, origin, task, payload, size, wanted, protocol)

    project_sha, _, project = read_record(root, origin, "project", ET.fromstring)
    protection = project.find("Protection")
    if project_sha != required(task, "project_sha256", "task-project-identity-unavailable") or protection is None:
        raise ValueError("The supplied protection project does not match the assigned project")
    return observed_regionvm_build(root, origin, task, payload, project_sha, protection, wanted)


def verify_task_origins(receipt, protocol, tasks, archive_path):
    from security_experiment_origins import task_comparisons, verify_experimental_origin

    root = receipt.protocol.parent
    rows = []
    by_payload, by_run = defaultdict(list), defaultdict(list)
    observations = {}
    experimental = []
    with ZipFile(archive_path) as archive:
        for task, workload, payload in tasks:
            row = {"blind_id": task["blind_id"], "arm": task["arm"]}
            try:
                with archive.open(payload["uri"]) as packaged:
                    counts, build_run = verify_task_origin(root, protocol, task, workload, payload, packaged)
                row.update(status="pass", binding_status="pass", reason="payload-original-and-recorded-execution-linked", **counts)
                observation = (task, payload, build_run)
                observations[task["blind_id"]] = observation
                if task["arm"] in EXPERIMENT_EVIDENCE_GAPS:
                    experimental.append((row, observation))
                else:
                    by_payload[payload["sha256"]].append((task, row))
                    if task["arm"] == "F":
                        by_run[build_run].append((payload["sha256"], row))
                        verify_functional_coverage(root, task["origin"], payload, build_run)
            except MissingPackageInput as error:
                row.update(status="blocked", reason=error.reason)
            except OSError:
                row.update(status="blocked", reason="task-origin-file-unavailable")
            except InconsistentOrigin as error:
                row.update(status="fail", reason=str(error))
            except (ET.ParseError, KeyError, TypeError, AttributeError, ValueError):
                row.update(status="fail", reason="task-origin-or-execution-record-inconsistent")
            rows.append(row)
        if experimental:
            try:
                comparisons, policy = task_comparisons(receipt)
            except (MissingPackageInput, OSError):
                comparisons, policy = {}, None
            except (KeyError, TypeError, ValueError):
                comparisons, policy = None, None
            for row, observation in experimental:
                if comparisons is None:
                    row.update(status="fail", reason="invalid-effective-inventory-and-matching")
                    continue
                comparison = comparisons.get(row["blind_id"])
                if comparison is None:
                    row.update(status="blocked", reason=EXPERIMENT_EVIDENCE_GAPS[row["arm"]])
                    continue
                try:
                    evidence = verify_experimental_origin(root, protocol, observation, observations, comparison, policy, archive)
                    if evidence.get("matched") is False:
                        row.update(status="blocked", reason="registered-resource-pair-is-outside-the-matching-window", **evidence)
                    else:
                        row.update(status="pass", reason="actual-experimental-mode-and-pair-verified", **evidence)
                    task, payload, build_run = observation
                    # A calibrated M may legitimately keep the original primary B artifact.
                    if row["arm"] != "M":
                        by_payload[payload["sha256"]].append((task, row))
                        by_run[build_run].append((payload["sha256"], row))
                except MissingPackageInput as error:
                    row.update(status="blocked", reason=error.reason)
                except OSError:
                    row.update(status="blocked", reason="experimental-evidence-file-unavailable")
                except InconsistentOrigin as error:
                    row.update(status="fail", reason=str(error))
                except (ET.ParseError, KeyError, TypeError, AttributeError, ValueError):
                    row.update(status="fail", reason="experimental-evidence-record-inconsistent")
    for observations in by_payload.values():
        provenance = {(task["source_sha256"], task["input_pe_sha256"], task.get("project_sha256"),
                       task.get("seed"), task["arm"]) for task, _ in observations}
        if len(provenance) > 1:
            for _, row in observations:
                row.update(status="fail", reason="one-payload-has-conflicting-task-origins")
    for observations in by_run.values():
        if len({digest for digest, _ in observations}) > 1:
            for _, row in observations:
                row.update(status="fail", reason="one-build-run-has-conflicting-task-publications")
    totals = {arm: dict(Counter(row["status"] for row in rows if row["arm"] == arm)) for arm in sorted(MAIN_ARMS | ABLATIONS)}
    status = "fail" if any(row["status"] == "fail" for row in rows) else (
        "blocked" if not rows or any(row["status"] == "blocked" for row in rows) else "pass")
    return status, {"rows": rows, "counts_by_arm": totals}
