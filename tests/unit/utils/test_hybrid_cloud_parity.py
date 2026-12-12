import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from utils.hybrid_cloud_parity.cli import main
from utils.hybrid_cloud_parity.drift import (
    DriftHistory,
    build_seven_day_history,
    evaluate_weekly_drift,
)
from utils.hybrid_cloud_parity.engine import (
    BaselineMetrics,
    BaselineUnavailable,
    CloudBundle,
    Metrics,
    OverheadGuard,
    canonical_status,
    load_cloud_bundle,
    load_structured_file,
    parse_baseline,
    resolve_baseline,
    run_reconciliation,
    save_baseline_cache,
)

ROOT = Path(__file__).resolve().parents[3]
PACKAGE_DIR = ROOT / "utils" / "hybrid_cloud_parity"
DATA_DIR = PACKAGE_DIR / "data"


def write_json(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding="utf-8")


def make_check(check_id="check.one", enabled=True, status_a="OK", status_b="Good"):
    return {
        "id": check_id,
        "title": "Example shared check",
        "severity": "high",
        "assertion": {
            "path": "state.enabled",
            "op": "eq",
            "value": enabled,
            "type": "bool",
        },
        "clouds": {
            "aws": {
                "rule_id": "rule-a",
                "status_map": {"OK": "pass", "BAD": "fail"},
            },
            "azure": {
                "rule_id": "rule-b",
                "status_map": {"Good": "pass", "Bad": "fail"},
            },
        },
    }


def make_baseline(checks=None, limit=1.2):
    return parse_baseline({
        "version": "test-1",
        "baseline_id": "test-baseline",
        "max_overhead_ratio": limit,
        "checks": checks if checks is not None else [make_check()],
    })


def make_bundle(cloud, rule_id, status):
    return CloudBundle(cloud=cloud, results=[{
        "rule_id": rule_id,
        "reported_status": status,
    }])


def test_status_normalization_accepts_provider_vocabularies():
    assert canonical_status("COMPLIANT") == "pass"
    assert canonical_status("Non-Compliant") == "fail"
    assert canonical_status("N/A") == "notapplicable"
    assert canonical_status("not checked") == "notchecked"
    assert canonical_status("unrecognized") == "unknown"
    assert canonical_status("Running", {"RUNNING": "pass"}) == "pass"


def test_packaged_example_aligns_both_clouds_with_independent_evidence(tmp_path):
    baseline = resolve_baseline(
        DATA_DIR / "canonical_baseline.yml",
        cache_path=tmp_path / "last-good.json",
        fallback_path=DATA_DIR / "canonical_baseline.yml",
    )
    aws = load_cloud_bundle(DATA_DIR / "cloud_aws_results.json")
    azure = load_cloud_bundle(DATA_DIR / "cloud_azure_results.json")
    evidence = load_structured_file(DATA_DIR / "evidence.json")
    baseline_metrics = BaselineMetrics.from_dict(
        load_structured_file(DATA_DIR / "overhead_baseline.json")
    )

    report = run_reconciliation(
        baseline,
        {"aws": aws, "azure": azure},
        evidence=evidence,
        workers=4,
        baseline_metrics=baseline_metrics,
    )

    assert report["assessment_passed"] is True
    assert report["summary"] == {
        "checks": 6,
        "aligned": 6,
        "contradictions": 0,
        "incomplete": 0,
        "evidence_unknown": 0,
        "issue_count": 0,
    }
    assert [check["canonical_result"] for check in report["checks"]] == ["pass"] * 6
    assert all(check["parity"] == "aligned" for check in report["checks"])
    assert report["overhead"]["enforced"] is True
    assert report["overhead"]["within_limit"] is True


def test_opposite_cloud_conclusions_are_checked_against_actual_state():
    baseline = make_baseline()
    bundles = {
        "aws": make_bundle("aws", "rule-a", "OK"),
        "azure": make_bundle("azure", "rule-b", "BAD"),
    }
    evidence = {"check.one": {"state": {"enabled": False}}}

    report = run_reconciliation(baseline, bundles, evidence=evidence, workers=1)
    check = report["checks"][0]

    assert check["canonical_result"] == "fail"
    assert check["parity"] == "reported_contradiction"
    observations = {item["cloud"]: item for item in check["clouds"]}
    assert observations["aws"]["reported_status"] == "pass"
    assert observations["aws"]["correct"] is False
    assert observations["azure"]["reported_status"] == "fail"
    assert observations["azure"]["correct"] is True
    assert any("independent evidence evaluates fail" in issue for issue in check["issues"])
    assert report["assessment_passed"] is False


def test_semantic_status_mapping_resolves_vocabulary_difference():
    baseline = make_baseline()
    bundles = {
        "aws": make_bundle("aws", "rule-a", "OK"),
        "azure": make_bundle("azure", "rule-b", "Good"),
    }
    evidence = {"check.one": {"state": {"enabled": True}}}

    report = run_reconciliation(baseline, bundles, evidence=evidence, workers=2)

    assert report["assessment_passed"] is True
    assert report["checks"][0]["parity"] == "aligned"
    assert [item["reported_status"] for item in report["checks"][0]["clouds"]] == [
        "pass", "pass"
    ]


def test_overhead_guard_uses_positive_baseline_and_enforces_1_2():
    guard = OverheadGuard(BaselineMetrics(elapsed_seconds=100.0, operations=100), 1.2)

    assert guard.evaluate(Metrics(elapsed_seconds=120.0, operations=100)).within_limit is True
    assert guard.evaluate(Metrics(elapsed_seconds=120.0001, operations=100)).within_limit is False
    assert guard.evaluate(Metrics(elapsed_seconds=100.0, operations=120)).within_limit is True
    assert guard.evaluate(Metrics(elapsed_seconds=100.0, operations=121)).within_limit is False

    zero_baseline = OverheadGuard(BaselineMetrics(elapsed_seconds=0.0, operations=0), 1.2)
    evaluation = zero_baseline.evaluate(Metrics(elapsed_seconds=1.0, operations=1))
    assert evaluation.within_limit is False
    assert any("positive" in violation for violation in evaluation.violations)

    unmeasured = OverheadGuard(None, 1.2).evaluate(Metrics())
    assert unmeasured.enforced is False
    assert unmeasured.within_limit is None


def test_non_binary_or_unknown_cloud_conclusion_is_not_aligned():
    baseline = make_baseline()
    evidence = {"check.one": {"state": {"enabled": True}}}

    skipped_bundle = {
        "aws": make_bundle("aws", "rule-a", "OK"),
        "azure": make_bundle("azure", "rule-b", "SKIPPED"),
    }
    skipped_report = run_reconciliation(baseline, skipped_bundle, evidence=evidence)
    skipped_check = skipped_report["checks"][0]
    azure_observation = next(
        item for item in skipped_check["clouds"] if item["cloud"] == "azure"
    )

    assert skipped_check["parity"] == "reported_contradiction"
    assert azure_observation["reported_status"] == "notchecked"
    assert azure_observation["correct"] is False
    assert skipped_report["assessment_passed"] is False

    unknown_bundle = {
        "aws": make_bundle("aws", "rule-a", "WEIRD_A"),
        "azure": make_bundle("azure", "rule-b", "WEIRD_B"),
    }
    unknown_report = run_reconciliation(baseline, unknown_bundle, evidence=evidence)
    unknown_check = unknown_report["checks"][0]

    assert unknown_check["parity"] == "cloud_report_incorrect"
    assert all(item["correct"] is False for item in unknown_check["clouds"])
    assert unknown_report["assessment_passed"] is False


def test_reconciliation_can_fail_an_overhead_budget():
    baseline = make_baseline()
    bundles = {
        "aws": make_bundle("aws", "rule-a", "OK"),
        "azure": make_bundle("azure", "rule-b", "Good"),
    }
    evidence = {"check.one": {"state": {"enabled": True}}}
    tiny_baseline = BaselineMetrics(elapsed_seconds=1e-9, operations=1)

    report = run_reconciliation(
        baseline, bundles, evidence=evidence, workers=1, baseline_metrics=tiny_baseline
    )

    assert report["overhead"]["within_limit"] is False
    assert report["assessment_passed"] is False


def test_baseline_resolution_falls_back_from_primary_to_cache_to_bundled(tmp_path):
    missing_primary = tmp_path / "missing-baseline.yml"
    cache_path = tmp_path / "last-good.json"

    fallback = resolve_baseline(
        missing_primary,
        cache_path=cache_path,
        fallback_path=DATA_DIR / "canonical_baseline.yml",
    )
    assert fallback.degraded is True
    assert fallback.source == "bundled_fallback"
    assert len(fallback.checks) == 6

    cached_baseline = make_baseline()
    save_baseline_cache(cached_baseline, cache_path)
    cached = resolve_baseline(
        missing_primary,
        cache_path=cache_path,
        fallback_path=DATA_DIR / "canonical_baseline.yml",
    )
    assert cached.degraded is True
    assert cached.source == "last_good_cache"
    assert cached.checks[0].id == "check.one"

    cache_path.write_text(json.dumps({"format": "wrong", "baseline": {}}), encoding="utf-8")
    after_corrupt_cache = resolve_baseline(
        missing_primary,
        cache_path=cache_path,
        fallback_path=DATA_DIR / "canonical_baseline.yml",
    )
    assert after_corrupt_cache.source == "bundled_fallback"

    with pytest.raises(BaselineUnavailable):
        resolve_baseline(
            missing_primary,
            cache_path=tmp_path / "no-cache.json",
            fallback_path=None,
            use_cache=False,
        )


def test_concurrent_checks_are_deterministic_and_shared_reads_are_safe():
    check_count = 80
    checks = []
    results_a = []
    results_b = []
    evidence = {}
    for index in range(check_count):
        check_id = "check.%03d" % index
        checks.append(make_check(
            check_id=check_id,
            status_a="OK",
            status_b="Good",
        ))
        checks[-1]["clouds"]["aws"]["rule_id"] = "rule-a-%03d" % index
        checks[-1]["clouds"]["azure"]["rule_id"] = "rule-b-%03d" % index
        results_a.append({"rule_id": "rule-a-%03d" % index, "reported_status": "OK"})
        results_b.append({"rule_id": "rule-b-%03d" % index, "reported_status": "Good"})
        evidence[check_id] = {"state": {"enabled": True}}

    baseline = make_baseline(checks)
    bundles = {
        "aws": CloudBundle("aws", results_a),
        "azure": CloudBundle("azure", results_b),
    }

    concurrent_report = run_reconciliation(
        baseline, bundles, evidence=evidence, workers=16
    )
    sequential_report = run_reconciliation(
        baseline, bundles, evidence=evidence, workers=1
    )

    assert concurrent_report["summary"]["aligned"] == check_count
    assert [check["id"] for check in concurrent_report["checks"]] == sorted(
        "check.%03d" % index for index in range(check_count)
    )
    assert [
        (check["id"], check["parity"], check["canonical_result"])
        for check in concurrent_report["checks"]
    ] == [
        (check["id"], check["parity"], check["canonical_result"])
        for check in sequential_report["checks"]
    ]

    def run_once(_):
        return run_reconciliation(baseline, bundles, evidence=evidence, workers=2)

    with ThreadPoolExecutor(max_workers=8) as executor:
        reports = list(executor.map(run_once, range(8)))
    assert all(report["assessment_passed"] for report in reports)


def test_concurrent_drift_ledger_appends_are_complete_and_chain_valid(tmp_path):
    history = DriftHistory(tmp_path / "drift.jsonl")

    def append_one(index):
        history.append_snapshot(
            "2026-12-%02d" % (1 + index % 28),
            {"check.%d" % (index % 10): "pass"},
            baseline_checksum="baseline-sha",
        )

    with ThreadPoolExecutor(max_workers=16) as executor:
        list(executor.map(append_one, range(64)))

    records = history.read_records()
    assert len(records) == 64
    assert history.verify_chain() == []
    assert all(record["hash"] != record["prev_hash"] for record in records)


def test_seven_consecutive_days_without_result_change_is_stable(tmp_path):
    history = build_seven_day_history(
        tmp_path / "week-stable.jsonl",
        {"hcp.encryption": "pass", "hcp.mfa": "pass"},
        start_date="2026-12-01",
        baseline_checksum="baseline-1",
    )

    report = evaluate_weekly_drift(history)

    assert report.stable is True
    assert report.sufficient_history is True
    assert report.consecutive_dates is True
    assert report.chain_valid is True
    assert report.days == 7
    assert report.start_date == "2026-12-01"
    assert report.end_date == "2026-12-07"
    assert report.events == []


def test_seven_day_history_detects_midweek_drift(tmp_path):
    history = build_seven_day_history(
        tmp_path / "week-drift.jsonl",
        {"hcp.encryption": "pass"},
        start_date="2026-12-01",
        baseline_checksum="baseline-1",
        changed_day=3,
        changed_results={"hcp.encryption": "fail"},
    )

    report = evaluate_weekly_drift(history)

    assert report.stable is False
    assert report.consecutive_dates is True
    assert report.chain_valid is True
    changed_events = [event for event in report.events if event["type"] == "RESULT_CHANGED"]
    assert len(changed_events) == 1
    assert changed_events[0]["check_id"] == "hcp.encryption"
    assert changed_events[0]["date"] == "2026-12-04"


def test_tampered_drift_chain_is_detected(tmp_path):
    ledger_path = tmp_path / "tampered.jsonl"
    build_seven_day_history(
        ledger_path,
        {"check": "pass"},
        start_date="2026-12-01",
    )
    text = ledger_path.read_text(encoding="utf-8")
    ledger_path.write_text(text.replace("2026-12-01", "2026-12-02", 1), encoding="utf-8")

    errors = DriftHistory(ledger_path).verify_chain()
    assert errors


def test_xccdf_rule_results_can_be_imported(tmp_path):
    xml_path = tmp_path / "results.xml"
    xml_path.write_text("""<?xml version="1.0" encoding="UTF-8"?>
<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2">
  <Result xmlns="http://checklists.nist.gov/xccdf/1.2">
    <rule-result idref="xccdf_org.ssgproject.content_rule_cloud_pass">
      <result>pass</result>
    </rule-result>
    <rule-result idref="xccdf_org.ssgproject.content_rule_cloud_fail">
      <result>fail</result>
    </rule-result>
  </Result>
</Benchmark>
""", encoding="utf-8")

    bundle = load_cloud_bundle(xml_path, cloud="xccdf-cloud")

    assert bundle.source_format == "xccdf"
    assert len(bundle.results) == 2
    pass_result = bundle.by_rule["xccdf_org.ssgproject.content_rule_cloud_pass"]
    assert pass_result["reported_status"] == "pass"


def test_cli_reconcile_example_writes_passing_report(tmp_path):
    output = tmp_path / "report.json"
    rc = main([
        "reconcile",
        "--baseline", str(DATA_DIR / "canonical_baseline.yml"),
        "--cloud-a", str(DATA_DIR / "cloud_aws_results.json"),
        "--cloud-b", str(DATA_DIR / "cloud_azure_results.json"),
        "--evidence", str(DATA_DIR / "evidence.json"),
        "--baseline-metrics", str(DATA_DIR / "overhead_baseline.json"),
        "--baseline-cache", str(tmp_path / "cache.json"),
        "--workers", "2",
        "--output", str(output),
    ])

    assert rc == 0
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["assessment_passed"] is True
    assert report["summary"]["aligned"] == 6


def test_cli_reconcile_returns_failure_for_contradiction(tmp_path):
    baseline_path = tmp_path / "baseline.yml"
    cloud_a = tmp_path / "cloud-a.json"
    cloud_b = tmp_path / "cloud-b.json"
    evidence_path = tmp_path / "evidence.json"
    output = tmp_path / "report.json"
    baseline = make_baseline()
    baseline_path.write_text(json.dumps(baseline.data), encoding="utf-8")
    write_json(cloud_a, {"cloud": "aws", "results": [
        {"rule_id": "rule-a", "reported_status": "OK"},
    ]})
    write_json(cloud_b, {"cloud": "azure", "results": [
        {"rule_id": "rule-b", "reported_status": "BAD"},
    ]})
    write_json(evidence_path, {"check.one": {"state": {"enabled": False}}})

    rc = main([
        "reconcile",
        "--baseline", str(baseline_path),
        "--cloud-a", str(cloud_a),
        "--cloud-b", str(cloud_b),
        "--evidence", str(evidence_path),
        "--baseline-cache", str(tmp_path / "cache.json"),
        "--workers", "1",
        "--output", str(output),
    ])

    assert rc == 2
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["assessment_passed"] is False
    assert report["checks"][0]["parity"] == "reported_contradiction"


def test_cli_drift_check_accepts_stable_and_rejects_drift(tmp_path):
    stable_ledger = tmp_path / "stable.jsonl"
    build_seven_day_history(stable_ledger, {"check": "pass"}, start_date="2026-12-01")
    stable_output = tmp_path / "stable-report.json"
    assert main([
        "drift-check", "--history", str(stable_ledger), "--output", str(stable_output)
    ]) == 0
    stable_report = json.loads(stable_output.read_text(encoding="utf-8"))
    assert stable_report["stable"] is True

    drift_ledger = tmp_path / "drift.jsonl"
    build_seven_day_history(
        drift_ledger,
        {"check": "pass"},
        start_date="2026-12-01",
        changed_day=2,
        changed_results={"check": "fail"},
    )
    drift_output = tmp_path / "drift-report.json"
    assert main([
        "drift-check", "--history", str(drift_ledger), "--output", str(drift_output)
    ]) == 2
    drift_report = json.loads(drift_output.read_text(encoding="utf-8"))
    assert drift_report["stable"] is False


def test_cli_strict_baseline_marks_fallback_as_degraded(tmp_path):
    output = tmp_path / "degraded-report.json"
    rc = main([
        "reconcile",
        "--baseline", str(tmp_path / "missing-baseline.yml"),
        "--cloud-a", str(DATA_DIR / "cloud_aws_results.json"),
        "--cloud-b", str(DATA_DIR / "cloud_azure_results.json"),
        "--evidence", str(DATA_DIR / "evidence.json"),
        "--no-cache",
        "--strict-baseline",
        "--workers", "1",
        "--output", str(output),
    ])

    assert rc == 4
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["baseline"]["degraded"] is True
    assert report["baseline"]["source"] == "bundled_fallback"
    assert report["assessment_passed"] is True
