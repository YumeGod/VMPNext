"""Check the private evaluation index and the recorded product evidence offline."""

from collections import Counter, defaultdict
import hashlib

from engineering_evidence import sha256
from security_blind_package import MissingPackageInput, canonical_bytes, contained, read_instance
from security_prepare import ABLATIONS, MAIN_ARMS, check_digest, strict_json


def indexed(entries, key):
    if not isinstance(entries, list):
        raise ValueError(f"Expected an array of {key} records")
    indexed_entries = {}
    for row in entries:
        identity = row[key]
        if not isinstance(identity, str) or not identity or identity in indexed_entries:
            raise ValueError(f"Duplicate or invalid {key}")
        indexed_entries[identity] = row
    return indexed_entries


def verify_denominator(receipt, protocol, assignment, manifest):
    index = read_instance(receipt, "evaluation_index", "regionvm-evaluation-index")
    plan_sha = hashlib.sha256(canonical_bytes(assignment)).hexdigest()
    if index["assignment_sha256"] != plan_sha:
        raise ValueError("The evaluation index does not identify the committed blind assignment")
    corpus, roster = index["corpus"], index["analysts"]
    for payload, key in ((corpus, "hidden_corpus_commitment"), (roster, "analyst_roster_commitment")):
        if hashlib.sha256(canonical_bytes(payload)).hexdigest() != protocol["freeze"][key]:
            raise ValueError(f"The evaluation index contradicts {key}")
    domains = indexed(corpus["domains"], "id")
    workloads = indexed(corpus["workloads"], "id")
    analysts = indexed(roster, "id")
    tasks = indexed(index["tasks"], "blind_id")
    allocated = indexed(assignment["assignments"], "blind_id")
    payloads = indexed(manifest["entries"], "blind_id")
    if tasks.keys() != allocated.keys() or tasks.keys() != payloads.keys():
        raise ValueError("Evaluation tasks, blind assignments and packaged payloads differ")

    domain_counts = Counter(row["domain"] for row in workloads.values())
    if domain_counts.keys() != domains.keys() or any(type(row["held_out"]) is not bool for row in domains.values()):
        raise ValueError("The workload domain inventory is inconsistent")
    source_digests = {row["source_sha256"] for row in workloads.values()}
    for digest in source_digests:
        check_digest(digest, "source_sha256")
    if len(source_digests) != len(workloads):
        raise ValueError("The evaluation index repeats a workload source")
    floor = protocol["corpus"]
    held_out = sum(row["held_out"] for row in domains.values())
    missing = []
    if (len(workloads) < floor["min_workloads"] or len(domains) < floor["min_business_domains"] or
            any(count < floor["min_workloads_per_domain"] for count in domain_counts.values()) or
            held_out < floor["min_entirely_held_out_domains"]):
        missing.append("registered-workload-or-domain-minimum-not-met")
    if len(analysts) < protocol["allocation"]["min_independent_analysts_or_groups"]:
        missing.append("registered-analyst-minimum-not-met")

    arms = defaultdict(set)
    f_seeds = defaultdict(set)
    f_payload_seeds = {}
    human_visits = {}
    ablations = set()
    for blind, task in tasks.items():
        workload, arm = task["workload"], task["arm"]
        if workload not in workloads or arm not in MAIN_ARMS | ABLATIONS:
            raise ValueError("The evaluation index names an unregistered workload or arm")
        payload = payloads[blind]
        planned = allocated[blind]
        if (task["artifact_id"] != planned["artifact_id"] or task["artifact_sha256"] != payload["sha256"] or
                task["source_sha256"] != workloads[workload]["source_sha256"]):
            raise ValueError("An indexed task does not identify its assigned payload and frozen source")
        analyst = task.get("analyst_id")
        if analyst is not None:
            if analyst not in analysts:
                raise ValueError("The blind assignment names an analyst outside the committed roster")
            previous = human_visits.setdefault((analyst, workload), arm)
            if previous != arm:
                raise ValueError("A registered analyst has more than one arm for a workload")
        if arm == "B" and task.get("seed") is not None:
            raise ValueError("The registered fixed baseline B has a build seed")
        if arm == "F":
            seed = task.get("seed")
            if seed is None:
                if "F-task-seed-unavailable" not in missing:
                    missing.append("F-task-seed-unavailable")
            else:
                check_digest(seed, "F.seed")
                if f_payload_seeds.setdefault((workload, payload["sha256"]), seed) != seed:
                    raise ValueError("One F payload is assigned to conflicting seeds")
                f_seeds[workload].add(seed)
        if arm in ABLATIONS:
            ablations.add(arm)
        arms[workload].add(arm)
    if any(not MAIN_ARMS <= arms[workload] for workload in workloads) or ablations != ABLATIONS:
        missing.append("registered-main-arm-or-ablation-coverage-incomplete")
    if len({analyst for analyst, _ in human_visits}) < protocol["allocation"]["min_independent_analysts_or_groups"]:
        missing.append("blind-human-assignments-below-registered-minimum")
    if any(len(f_seeds[workload]) < floor["min_new_F_seeds_per_workload"] for workload in workloads):
        missing.append("distinct-F-seed-and-payload-minimum-not-met")
    counts = {"workloads": len(workloads), "domains": len(domains), "entirely_held_out_domains": held_out,
              "analysts": len(analysts), "tasks": len(tasks), "main_arms": sorted(MAIN_ARMS), "ablations": sorted(ablations)}
    return counts, missing, [(task, workloads[task["workload"]], payloads[blind]) for blind, task in tasks.items()]


def checked_json(root, reference):
    path = contained(root, reference["uri"])
    raw = path.read_bytes()
    check_digest(reference["sha256"], "engineering evidence reference")
    if hashlib.sha256(raw).hexdigest() != reference["sha256"]:
        raise ValueError("An engineering evidence file differs from its recorded SHA-256")
    return path, strict_json(raw)


def verify_public_engineering(receipt, protocol):
    inventory = read_instance(receipt, "engineering_acceptance", "regionvm-package-engineering-evidence")
    checks = inventory["runs"]
    if not isinstance(checks, list):
        raise ValueError("Engineering report references must be an array")
    if not checks:
        raise MissingPackageInput("M8.1-engineering-report-pairs-unavailable")
    recorded = set()
    runs = set()
    gates = {"implementation", "build", "function", "integration", "regression", "evidence"}
    mechanisms = {"whole-region-rewrite", "multiple-output-circuit", "pure-window-two-arms", "private-object-scan"}
    for item in checks:
        evidence_path, evidence = checked_json(receipt.protocol.parent, item["evidence"])
        coverage_path, coverage = checked_json(receipt.protocol.parent, item["coverage"])
        if evidence_path.parent != coverage_path.parent or any(not evidence.get(key) or evidence[key] != coverage.get(key)
                                                               for key in ("run_id", "git_commit", "spec_sha256")):
            raise ValueError("The engineering reports do not identify one run")
        if (evidence.get("schema_version"), evidence.get("spec_sha256"), coverage.get("schema_version"),
                evidence.get("task_id"), evidence.get("phase"), coverage.get("scope")) != (
                1, protocol["spec_sha256"], 1, "M8.1", "all", "engineering"):
            raise ValueError("The engine evidence does not identify the registered M8.1 acceptance")
        if evidence["run_id"] in runs:
            raise ValueError("The engineering inventory repeats a run identity")
        runs.add(evidence["run_id"])
        if (evidence.get("status") != "pass" or evidence.get("exit_code") != 0 or
                not gates <= {row["id"] for row in evidence["gates"] if row["status"] == "pass"} or
                not mechanisms <= {row["kind"] for row in coverage["mechanisms"] if row["status"] == "pass"}):
            raise MissingPackageInput("M8.1-engineering-gates-or-mechanisms-not-passed")
        product = coverage["gtest"]["product"]
        if product["status"] != "pass" or not product["requirements"] or any(
                not row["executed"] or row["executed"] != row["passed"] for row in product["requirements"]):
            raise MissingPackageInput("M8.1-product-test-execution-denominator-missing")
        declared = set(evidence["product_pe_sha256"] or ())
        if declared != set(coverage["product_pe_sha256"] or ()):
            raise ValueError("M8.1 evidence and coverage name different published products")
        if not declared:
            raise MissingPackageInput("M8.1-published-products-unavailable")
        observed = set()
        for case in coverage["cases"]:
            if case.get("outcome") != "published" or case.get("acceptance_status") != "pass":
                continue
            published = case["output_after"]["artifact"]
            digest = published["sha256"]
            if digest not in declared:
                raise ValueError("An accepted M8.1 case names an undeclared product")
            execution = case.get("protected_execution", {})
            receipt_record = case.get("publication", {})
            if (execution.get("artifact") != published or execution.get("behavior_matches") is not True or
                    receipt_record.get("status") != "published" or receipt_record.get("product_pe_sha256") != digest or
                    case["build"].get("verified_staged_pe_sha256") != digest):
                raise ValueError("The recorded engineering publication and actual execution do not identify the same artifact")
            reports = [row for row in case["report_files"] if row["file"] == "publication.json"]
            if len(reports) != 1:
                raise MissingPackageInput("M8.1-publication-receipt-unavailable")
            receipt_path, raw_receipt = checked_json(evidence_path.parent, {
                "uri": f"product/{case['report_dir']}/publication.json", "sha256": reports[0]["sha256"],
            })
            if raw_receipt != receipt_record or receipt_path.parent.name != raw_receipt.get("run_id") or (
                    raw_receipt.get("scope"), raw_receipt.get("schema_kind"), raw_receipt.get("run_id")) != (
                    "build", "regionvm-build-publication", case["build"]["run_id"]):
                raise ValueError("The original publication receipt differs from the engineering observation")
            product_path = contained(evidence_path.parent, f"product/{case['name']}/{published['file']}")
            if product_path.stat().st_size != published["bytes"] or sha256(product_path) != digest:
                raise ValueError("The recorded engineering product differs from the available output")
            observed.add(digest)
        if observed != declared:
            raise MissingPackageInput("M8.1-published-products-lack-matching-execution-evidence")
        recorded.update(observed)
    return {"public_products": len(recorded)}
