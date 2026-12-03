"""Observe the current ordinary backend boundary on the public business projects."""

import json
from replay_product import identity, run_case


def observe(console, fixture, output):
    output.mkdir(parents=True)
    registry = fixture / "ordinary" / "projects.json"
    choices = json.loads(registry.read_text(encoding="utf-8"))["projects"]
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
    consistent = before == identity(console) and all(row["inputs_unchanged"] and row["old_output_unchanged"] and
                                                      row["report_count"] == 1 for row in observed)
    result = {"profile": "Debug x64", "scope": "ordinary frontend observation for public business input",
              "console": before, "fixture_projects": identity(registry), "artifacts_consistent": consistent,
              "protected_execution": "not_run", "observed": observed}
    target = output / "business-ordinary-console.json"
    target.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(target)
    return 0 if consistent else 1
