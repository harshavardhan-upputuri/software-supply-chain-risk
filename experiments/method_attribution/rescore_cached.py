"""Offline replay of the pre-enforcement sequential run. Never fetch or overwrite inputs."""
import json
from collections import Counter

from diff_mapper import HERE, partition_jar_matches

BASE = "results_vex_bench_25_sequential.json"
RECHECK = "results_vex_bench_3_recheck.json"


def replay(row, rechecks):
    task_id = row["task_id"]
    source = BASE
    if "verified_methods" not in row:
        detail = rechecks[task_id]
        if detail["cve_id"] != row["cve_id"] or detail["status"] != row["status"]:
            raise ValueError(f"Inconsistent recheck for {task_id}")
        # Keep the sequential run's OSV records, recover only missing fields.
        row = {**detail, **row}
        source = RECHECK

    matches = row["verified_methods"]
    if len(matches) != row["verified_method_artifact_pairs_count"]:
        raise ValueError(f"Incomplete method cache for {task_id}")
    result = dict(task_id=task_id, cve_id=row["cve_id"], method_source=source,
                  before_status=row["status"], status=row["status"],
                  maven_resolution_completeness=row["maven_resolution_completeness"],
                  vulnerability_confirmation_status="UNCONFIRMED_DIFF_ONLY",
                  verified_methods=[], unaffected_methods=[], unknown_version_methods=[],
                  unique_verified_methods_count=0, verified_method_artifact_pairs_count=0,
                  soot_signatures=[])
    if matches:
        result["resolved_artifact_records"] = row["resolved_artifact_records"]
        for m in matches:
            # Legacy verified_methods predates the explicit existence field.
            if row["jar_load_results"].get(m["owner_artifact"]) != "OK":
                raise ValueError(f"No loaded owner for {task_id}")
            m.setdefault("method_existence_status", "JAR_VERIFIED")
            m.setdefault("vulnerability_confirmation_status", "UNCONFIRMED_DIFF_ONLY")
        partition_jar_matches(result, matches)
        del result["resolved_artifact_records"]
    elif row["status"] == "VERIFIED":
        raise ValueError(f"No matches for {task_id}")
    return result


def main():
    rows = json.loads((HERE / BASE).read_text(encoding="utf-8"))["tasks"]
    checks = json.loads((HERE / RECHECK).read_text(encoding="utf-8"))
    by_id = {x["task_id"]: x for x in checks}
    tasks = [replay(row, by_id) for row in rows]
    metrics = {"input": BASE, "recheck": RECHECK, "total_tasks": len(tasks),
               "before": Counter(t["before_status"] for t in tasks),
               "after": Counter(t["status"] for t in tasks),
               "before_pairs": sum(r["verified_method_artifact_pairs_count"] for r in rows),
               "affected_pairs": sum(len(t["verified_methods"]) for t in tasks),
               "unaffected_pairs": sum(len(t["unaffected_methods"]) for t in tasks),
               "unknown_pairs": sum(len(t["unknown_version_methods"]) for t in tasks),
               "affected_pairs_complete": sum(len(t["verified_methods"]) for t in tasks
                                              if t["status"] == "VERIFIED")}
    for stage in ("before", "after"):
        metrics[stage + "_coverage_pct"] = 100 * metrics[stage]["VERIFIED"] / len(tasks)
    print(json.dumps(metrics, indent=2))
    (HERE / "results_vex_bench_strict.json").write_text(
        json.dumps({"metrics": metrics, "tasks": tasks}, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
