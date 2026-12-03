"""Validate and retain opaque files from a custodian-authorized collection batch."""

from datetime import datetime, timezone
import hashlib
import math
from pathlib import Path
import re
import tempfile

from engineering_evidence import artifact
from security_blind_package import MissingPackageInput, canonical_bytes, contained, stream_identity
from security_prepare import check_digest, strict_json


ATTEMPT_STATES = {"submitted", "censored", "failed", "environment_error", "unavailable"}
TIMES = ("wall_s", "analyst_s", "cpu_s", "trace_acquire_s", "offline_s")


def opaque_id(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}", value):
        raise ValueError("Expected an opaque identifier")
    return value


def timestamp(value):
    if not isinstance(value, str):
        raise ValueError("Expected a timestamp with an explicit zone")
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() is None:
        raise ValueError("Expected a timestamp with an explicit zone")
    return parsed.astimezone(timezone.utc)


def ordered_times(row):
    stamps = {}
    for name in ("started_at", "finished_at", "submitted_at"):
        value = row.get(name)
        stamps[name] = timestamp(value) if value is not None else None
    start, finish, submission = stamps.values()
    if (finish is not None and start is None or start and finish and finish < start or
            submission and (not finish or submission < finish)):
        raise ValueError("Attempt timestamps contradict their event order")
    if row["state"] in ("submitted", "censored", "failed") and (not start or not finish):
        raise MissingPackageInput("observed-attempt-timestamps-unavailable")
    if row["state"] == "submitted" and not submission:
        raise MissingPackageInput("submission-timestamp-unavailable")
    if row["state"] != "submitted" and submission is not None:
        raise ValueError("A non-submitted attempt declares a submission time")
    return {key: value.isoformat() if value is not None else None for key, value in stamps.items()}


def finite_time(value):
    if value is not None and (type(value) not in (int, float) or not math.isfinite(value) or value < 0):
        raise ValueError("Attempt times must be nonnegative finite measurements or null")
    return value


def measured_time(row, stamps, budget):
    values = {name: finite_time(row.get(name)) for name in TIMES}
    if stamps["started_at"] and stamps["finished_at"] and values["wall_s"] is not None:
        interval = (timestamp(stamps["finished_at"]) - timestamp(stamps["started_at"])).total_seconds()
        # Wall clocks can be recorded at whole-second resolution.
        if abs(interval - values["wall_s"]) > 1:
            raise ValueError("Reported wall time contradicts the retained timestamps")
    if values["wall_s"] is not None and any(values[key] is not None and values[key] - values["wall_s"] > 1
                                           for key in ("trace_acquire_s", "offline_s")):
        raise ValueError("An attempt component exceeds its wall time")
    limits = {"wall_s": budget["wall_hours"] * 3600, "analyst_s": budget["person_hours"] * 3600,
              "cpu_s": budget["aggregate_cpu_core_hours"] * 3600}
    return values, [key for key, limit in limits.items() if values[key] is not None and values[key] > limit]


def retain(root, stage, reference):
    check_digest(reference["sha256"], "submission file")
    size = reference["bytes"]
    if type(size) is not int or size < 0:
        raise ValueError("Invalid raw file byte count")
    source = contained(root, reference["uri"])
    relative = "raw/" + reference["sha256"] + ".bin"
    target = stage / relative
    if not source.is_file():
        raise MissingPackageInput("referenced-submission-file-unavailable")
    target.parent.mkdir(exist_ok=True)
    with source.open("rb") as stream:
        if target.exists():
            digest, observed_size = stream_identity(stream)
        else:
            with tempfile.TemporaryDirectory(prefix="file-", dir=target.parent) as temporary:
                path = Path(temporary) / "opaque.bin"
                with path.open("xb") as copy:
                    digest, observed_size = stream_identity(stream, copy)
                if (digest, observed_size) == (reference["sha256"], size):
                    path.rename(target)
    if (digest, observed_size) != (reference["sha256"], size):
        raise ValueError("Referenced submission file differs from the custodian's manifest")
    return {"uri": relative, "bytes": size, "sha256": digest}


def attempt_key(row):
    return tuple(row[key] for key in ("blind_id", "analyst_id", "channel", "goal", "attempt_id"))


def submission_key(row):
    return (*attempt_key(row)[:-1], row["attempt_hash"])


def verify_attempt(row, stage, root, context, seal, retain_file=retain):
    blind, actor, attempt = [opaque_id(row[key]) for key in ("blind_id", "analyst_id", "attempt_id")]
    task = context["tasks"].get(blind)
    if task is None:
        raise ValueError("The attempt names an unassigned blind task")
    if row["artifact_sha256"] != task["artifact_sha256"] or (
            task.get("analyst_id") is not None and actor != task["analyst_id"]):
        raise ValueError("The attempt conflicts with the frozen artifact or analyst assignment")
    assignment = context["assignments"][blind]
    protocol = context["protocol"]
    channel, goal = row["channel"], row["goal"]
    if (channel not in protocol["outcomes"]["channels"] or goal not in protocol["outcomes"]["measured_separately"] or
            any(item.get(name, value) != value for item in (task, assignment)
                for name, value in (("channel", channel), ("goal", goal), ("analyst_id", actor))
                if item.get(name) is not None) or actor not in seal["authorized_analyst_ids"]):
        raise ValueError("The declared attempt is outside its authorized actor, channel or goal")
    if row["state"] not in ATTEMPT_STATES:
        raise ValueError("A collection receipt cannot declare a scoring outcome")
    stamps = ordered_times(row)
    if any(value and timestamp(value) > timestamp(seal["issued_at"]) for value in stamps.values()):
        raise ValueError("The custodian seal predates an observed attempt event")
    times, over = measured_time(row, stamps, protocol["allocation"]["budgets"])
    files = {}
    for role in ("submission", "environment", "audit_log", "trace"):
        ref = row.get(role)
        files[role] = retain_file(root, stage, ref) if ref is not None else None
    if row["state"] == "submitted" and (not files["submission"] or not files["submission"]["bytes"]):
        raise MissingPackageInput("submitted-content-unavailable")
    if row["state"] != "submitted" and files["submission"] is not None:
        raise ValueError("A non-submitted attempt supplies candidate content")
    if files["environment"]:
        if not files["environment"]["bytes"]:
            raise ValueError("The recorded environment file is empty")
    elif row["state"] in ("submitted", "censored", "failed"):
        raise MissingPackageInput("recorded-attempt-environment-unavailable")
    if (files["audit_log"] is None or not files["audit_log"]["bytes"]) and row["state"] != "unavailable":
        raise MissingPackageInput("recorded-attempt-audit-trail-unavailable")
    trace_size = files["trace"]["bytes"] if files["trace"] is not None else None
    claimed_trace_size = row.get("trace_bytes", trace_size)
    if (claimed_trace_size is not None and type(claimed_trace_size) is not int or
            trace_size is not None and claimed_trace_size != trace_size or
            trace_size is None and claimed_trace_size not in (None, 0)):
        raise ValueError("Trace byte count contradicts the retained file")
    retry = opaque_id(row["retry_of"]) if row.get("retry_of") is not None else None
    record = {"blind_id": blind, "attempt_id": attempt, "analyst_id": actor, "channel": channel,
              "goal": goal, "artifact_hash": task["artifact_sha256"], "source_attempt_state": row["state"],
              "retry_of": retry, "over_budget": over, "trace_bytes": claimed_trace_size,
              "attempt_hash": files["submission"]["sha256"] if files["submission"] is not None else None,
              "t_first_correct": None, "censor_at": None, "oracle_hash": None, "outcome": None,
              "files": files, **stamps, **times}
    return {**record, "record_sha256": hashlib.sha256(canonical_bytes(record)).hexdigest()}


def check_retry(row, attempts, policy):
    if row["retry_of"] is None:
        return
    if policy is None:
        raise MissingPackageInput("frozen-invalid-environment-retry-rule-unavailable")
    scope = attempt_key(row)[:-1]
    prior = attempts.get((*scope, row["retry_of"]))
    if prior is None:
        raise MissingPackageInput("prior-attempt-for-authorized-retry-unavailable")
    allowed = policy["allowed_previous_states"]
    limit = policy["max_retries"]
    if (not isinstance(allowed, list) or not allowed or any(state not in ("environment_error", "unavailable") for state in allowed)
            or type(limit) is not int or limit < 0):
        raise ValueError("Invalid frozen invalid-environment retry rule")
    if prior["source_attempt_state"] not in allowed:
        raise ValueError("Only an eligible prior failed environment can authorize this retry")
    if prior["finished_at"] and row["started_at"] and timestamp(prior["finished_at"]) > timestamp(row["started_at"]):
        raise ValueError("The retry began before the prior environment failed")
    if any(attempt_key(item)[:-1] == scope and item["retry_of"] == row["retry_of"] for item in attempts.values()):
        raise ValueError("More than one replacement claims the same prior attempt")
    count = 1
    while prior["retry_of"] is not None:
        count += 1
        prior = attempts[(*scope, prior["retry_of"])]
    if count > limit:
        raise ValueError("Attempt exceeds the frozen invalid-environment retry allowance")


def registry(journal, verify_step, retry_policy):
    attempts, contents, batches = {}, {}, {}
    for directory in sorted(journal.iterdir()):
        if not re.fullmatch(r"step-[0-9a-f]{32}", directory.name):
            continue
        path = contained(journal, f"{directory.name}/security-report.json")
        raw = path.read_bytes()
        evidence = strict_json(contained(journal, f"{directory.name}/evidence.json").read_bytes())
        identity = {"uri": path.name, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
        report = strict_json(raw)
        if (evidence["security_report"] != identity or report.get("action") != "collect" or
                report.get("step_id") != directory.name or report.get("run_id") != journal.parent.name or
                any(report[key] != evidence[key] for key in ("run_id", "schema_version", "git_commit", "spec_sha256", "step_id"))):
            raise ValueError("Existing collection step has a different identity")
        collection = report["collection"]
        if not verify_step(directory, report):
            continue
        batch = collection.get("batch")
        verified_batch = any(check["id"] == "authorized-submissions" and check["status"] == "pass" for check in collection["checks"])
        verified_replay = not any(check["id"] == "retained-collection-replay" and check["status"] != "pass"
                                  for check in collection["checks"])
        if batch is not None and collection["receipt_status"] == "accepted" and verified_batch and verified_replay:
            batches[(batch["sha256"], collection["custody_receipt"]["sha256"])] = report
        for row in collection["attempts"]:
            if row["receipt_status"] != "accepted":
                continue
            key = attempt_key(row)
            if key in attempts or (row["attempt_hash"] is not None and submission_key(row) in contents):
                raise ValueError("Immutable receipts contain conflicting accepted attempts")
            attempts[key] = row
            if row["attempt_hash"] is not None:
                contents[submission_key(row)] = row
    complete = {}
    pending = list(attempts.values())
    while pending:
        deferred = []
        for row in pending:
            try:
                check_retry(row, complete, retry_policy)
            except MissingPackageInput:
                deferred.append(row)
                continue
            complete[attempt_key(row)] = row
        if len(deferred) == len(pending):
            raise ValueError("Prior receipts have unverified or cyclic environment retries")
        pending = deferred
    return attempts, contents, batches


def verify_replay_files(journal, report):
    directory = contained(journal, report["step_id"])
    references = list(report["raw_refs"])
    for row in report["collection"]["attempts"]:
        if row["receipt_status"] in ("accepted", "duplicate"):
            references.extend(item for item in row["files"].values() if item is not None)
    checked = set()
    for reference in references:
        if reference["uri"] in checked:
            continue
        observed = artifact(contained(directory, reference["uri"]), directory)
        if observed != reference:
            raise ValueError("A retained replay file differs from its receipt")
        checked.add(reference["uri"])


def intake_attempts(rows, stage, root, context, seal, attempts, contents):
    records = [None] * len(rows)
    pending = {}
    for index, row in enumerate(rows):
        try:
            pending[index] = verify_attempt(row, stage, root, context, seal)
        except (MissingPackageInput, OSError) as error:
            records[index] = {"row": index, "receipt_status": "blocked",
                              "reason": error.reason if isinstance(error, MissingPackageInput) else "raw-attempt-file-unavailable"}
        except (KeyError, AttributeError, TypeError, ValueError, OverflowError):
            records[index] = {"row": index, "receipt_status": "invalid", "reason": "invalid-attempt-or-file-identity"}

    while pending:
        deferred = {}
        for index, item in pending.items():
            key = attempt_key(item)
            previous = attempts.get(key)
            if previous is not None and item["record_sha256"] != previous["record_sha256"]:
                status, reason = "invalid", "conflicting-attempt-identity"
            elif previous is not None or (item["attempt_hash"] is not None and submission_key(item) in contents):
                status, reason = "duplicate", "unchanged-attempt-or-submission-hash"
            else:
                try:
                    check_retry(item, attempts, context["custody"].get("environment_retry"))
                    attempts[key] = item
                    if item["attempt_hash"] is not None:
                        contents[submission_key(item)] = item
                    status, reason = "accepted", "opaque-attempt-files-verified"
                except MissingPackageInput as error:
                    deferred[index] = item, error.reason
                    continue
                except (KeyError, TypeError, ValueError):
                    status, reason = "invalid", "invalid-frozen-retry"
            records[index] = {**item, "row": index, "receipt_status": status, "reason": reason}
        if len(deferred) == len(pending):
            for index, (item, reason) in deferred.items():
                records[index] = {**item, "row": index, "receipt_status": "blocked", "reason": reason}
            break
        pending = {index: item for index, (item, _) in deferred.items()}
    return records
