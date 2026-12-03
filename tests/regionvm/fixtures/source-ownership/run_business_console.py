"""Verify strict rejection and replay a successfully published public business PE."""

import json
from replay_business_product import replay_published
from replay_product import identity, run_case


MODES = {
    "minimum-loop-and-effects": "mini", "c02-control": "control", "c07-record-stream": "batch",
    "multiple-output-circuit": "circuit", "pure-window-two-arms": "diamond", "private-object-scan": "private",
}


def verdict(row):
    build = row.get("build", {})
    digest = build.get("product_pe_sha256")
    expected_rejection = row.get("expected_rejection")
    for kind, expected in (("image", "artifact_sha256"), ("map", "map_sha256"), ("project", "project_sha256")):
        if row["inputs"][kind]["sha256"] != row[expected]:
            return "invalid-capture"
    if (row["report_count"] != 1 or not row["inputs_unchanged"] or row["leftover_staging_files"] or
            build.get("input_sha256") != row["artifact_sha256"] or build.get("project_sha256") != row["project_sha256"]):
        return "invalid-capture"
    if (row["exit_code"] == 0 and build.get("status") == "published" and build.get("stage") == "publication" and
            not expected_rejection and digest and row["output_after"] and digest == row["output_after"]["artifact"]["sha256"] and
            digest != row["output_before"]["artifact"]["sha256"]):
        return "published"
    if (row["exit_code"] not in (0, None) and build.get("status") in ("error", "unsupported") and build.get("reason") and
            digest is None and row["old_output_unchanged"] and (not expected_rejection or build["reason"] == expected_rejection)):
        return "strict-rejection"
    return "invalid-capture"


def observe(console, manifest, output):
    output.mkdir(parents=True)
    fixture = manifest.parent
    registry = fixture / "ordinary" / "projects.json"
    native = json.loads(manifest.read_text(encoding="utf-8"))
    if identity(registry) != native["ordinary_project_registry"]:
        raise ValueError("The project registry differs from the frozen native manifest")
    choices = json.loads(registry.read_text(encoding="utf-8"))["projects"]
    declared = {(row["format"], row["id"]) for row in choices}
    required = {(kind, project_id) for kind in ("exe", "dll") for project_id in MODES}
    if len(declared) != len(choices) or not required.issubset(declared):
        raise ValueError("The project registry must contain distinct projects for every business mode and PE format")
    observed = []
    before = identity(console)
    for row in choices:
        project = fixture / row["project"]
        image = fixture / row["artifact"]
        shape = {**row, "name": row["format"] + "-" + row["id"], "project": project.name}
        observed.append(run_case(output, console, image, project.parent, shape))
        if row["id"] == "c02-control":
            observed.append(run_case(output, console, image, project.parent, {**shape, "name": shape["name"] + "-project-entry"},
                                     project_entry=True))
    published = []
    for row in observed:
        row["outcome"] = verdict(row)
        if row["outcome"] == "published":
            product = row["output_after"]["artifact"]
            mode = MODES[row.get("business_case", row["id"])]
            row["protected_execution"] = replay_published(output / row["name"] / product["file"], row["format"], mode, manifest, product)
            published.append(row["protected_execution"])
    verified = sum(row["behavior_matches"] for row in published)
    consistent = before == identity(console) and all(row["outcome"] != "invalid-capture" for row in observed)
    result = {"profile": "Debug x64", "scope": "ordinary build and native business comparison", "console": before,
              "native_manifest": identity(manifest), "fixture_projects": identity(registry), "artifacts_consistent": consistent,
              "publication_count": len(published), "native_behavior_verified_publications": verified,
              "protected_execution": "not_run" if not published else "passed" if verified == len(published) else "failed",
              "observed": observed}
    target = output / "business-ordinary-console.json"
    target.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(target)
    return 0 if consistent and verified == len(published) else 1
