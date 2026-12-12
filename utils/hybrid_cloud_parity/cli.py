"""Command-line interface for hybrid-cloud baseline parity checks."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from .drift import DriftHistory, evaluate_weekly_drift
from .engine import (
    DEFAULT_BASELINE_PATH,
    DEFAULT_CACHE_PATH,
    BaselineMetrics,
    DataFormatError,
    OverheadGuard,
    ParityError,
    Reconciler,
    atomic_write_text,
    load_cloud_bundle,
    load_structured_file,
    resolve_baseline,
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m utils.hybrid_cloud_parity",
        description="Reconcile two cloud security scan results with one baseline.",
    )
    subparsers = parser.add_subparsers(dest="command")

    reconcile = subparsers.add_parser("reconcile", help="Compare two cloud result bundles")
    reconcile.add_argument("--baseline", default=str(DEFAULT_BASELINE_PATH),
                           help="Canonical baseline YAML/JSON path")
    reconcile.add_argument("--cloud-a", required=True,
                           help="First cloud result JSON/YAML/XCCDF XML path")
    reconcile.add_argument("--cloud-b", required=True,
                           help="Second cloud result JSON/YAML/XCCDF XML path")
    reconcile.add_argument("--evidence",
                           help="Independent observed-state JSON/YAML map by check id")
    reconcile.add_argument("--baseline-metrics",
                           help="JSON with positive elapsed_seconds and optional operations")
    reconcile.add_argument("--baseline-cache", default=str(DEFAULT_CACHE_PATH),
                           help="Last-good baseline cache path")
    reconcile.add_argument("--no-cache", action="store_true",
                           help="Do not read or write the last-good baseline cache")
    reconcile.add_argument("--strict-baseline", action="store_true",
                           help="Fail when primary baseline is unavailable and fallback is used")
    reconcile.add_argument("--workers", type=int, default=min(4, os.cpu_count() or 1),
                           help="Concurrent check workers")
    reconcile.add_argument("--output", help="Write report to this path instead of stdout")
    reconcile.add_argument("--format", choices=["json", "markdown"], default="json")
    reconcile.add_argument("--drift-ledger",
                           help="Append today's canonical results to this JSONL drift ledger")
    reconcile.add_argument("--snapshot-date",
                           help="Date (YYYY-MM-DD) for the appended drift snapshot")
    reconcile.set_defaults(handler=cmd_reconcile)

    drift_check = subparsers.add_parser("drift-check",
                                        help="Verify seven consecutive daily drift snapshots")
    drift_check.add_argument("--history", required=True, help="JSONL drift ledger path")
    drift_check.add_argument("--output", help="Write report to this path instead of stdout")
    drift_check.set_defaults(handler=cmd_drift_check)

    return parser


def load_evidence(path: str) -> Dict[str, Any]:
    data = load_structured_file(path)
    if not isinstance(data, dict):
        raise DataFormatError("evidence file must be a JSON/YAML mapping: %s" % path)
    return data


def render_markdown(report: Dict[str, Any]) -> str:
    baseline = report.get("baseline", {})
    summary = report.get("summary", {})
    overhead = report.get("overhead") or {}
    lines: List[str] = [
        "# Hybrid Cloud Baseline Parity Report",
        "",
        "Assessment passed: `%s`" % report.get("assessment_passed"),
        "",
        "- Baseline: `%s` (%s, source: %s%s)" % (
            baseline.get("id"),
            baseline.get("checksum", "")[:12],
            baseline.get("source"),
            ", degraded" if baseline.get("degraded") else "",
        ),
        "- Checks: %(checks)d total, %(aligned)d aligned, %(contradictions)d contradictory, "
        "%(incomplete)d incomplete, %(evidence_unknown)d evidence unknown" % summary,
    ]
    if overhead:
        lines.append(
            "- Overhead ratio: %s time / %s operations; limit %.2f; within limit: %s" % (
                overhead.get("ratio"),
                overhead.get("operations_ratio"),
                overhead.get("limit", 1.2),
                overhead.get("within_limit"),
            )
        )
    weekly = report.get("weekly_drift")
    if weekly:
        lines.append(
            "- Seven-day drift stable: %s (%s/%s days, chain valid: %s)" % (
                weekly.get("stable"),
                weekly.get("days"),
                weekly.get("required_days"),
                weekly.get("chain_valid"),
            )
        )
    lines.extend(["", "| Check | Parity | Canonical | Issues |", "|---|---|---|---|"])
    for check in report.get("checks", []):
        issues = "; ".join(check.get("issues", [])) or "none"
        lines.append("| `%s` | %s | %s | %s |" % (
            check.get("id"),
            check.get("parity"),
            check.get("canonical_result"),
            issues.replace("|", "\\|"),
        ))
    return "\n".join(lines) + "\n"


def write_or_print(output: Optional[str], content: str) -> None:
    if output:
        atomic_write_text(output, content)
    else:
        sys.stdout.write(content)


def cmd_reconcile(args: argparse.Namespace) -> int:
    try:
        baseline = resolve_baseline(
            primary_path=args.baseline,
            cache_path=None if args.no_cache else args.baseline_cache,
            fallback_path=DEFAULT_BASELINE_PATH,
            use_cache=not args.no_cache,
        )
        cloud_a = load_cloud_bundle(args.cloud_a)
        cloud_b = load_cloud_bundle(args.cloud_b)
        bundles = {cloud_a.cloud: cloud_a, cloud_b.cloud: cloud_b}
        evidence = load_evidence(args.evidence) if args.evidence else {}

        baseline_metrics = None
        if args.baseline_metrics:
            baseline_metrics = BaselineMetrics.from_dict(
                load_structured_file(args.baseline_metrics)
            )

        report = Reconciler(
            baseline,
            bundles,
            evidence=evidence,
            workers=args.workers,
            guard=OverheadGuard(baseline_metrics, baseline.max_overhead_ratio),
        ).run()

        if args.drift_ledger:
            history = DriftHistory(args.drift_ledger)
            snapshot_date = args.snapshot_date or datetime.now(timezone.utc).date().isoformat()
            canonical_results = {
                check["id"]: check["canonical_result"] for check in report["checks"]
            }
            history.append_snapshot(snapshot_date, canonical_results, baseline.checksum)
            report["weekly_drift"] = evaluate_weekly_drift(history).to_dict()

        if args.format == "markdown":
            content = render_markdown(report)
        else:
            content = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=False) + "\n"
        write_or_print(args.output, content)

        exit_code = 0
        if not report.get("assessment_passed"):
            exit_code = 2
        overhead = report.get("overhead") or {}
        if overhead.get("enforced") and overhead.get("within_limit") is False:
            exit_code = 3
        weekly = report.get("weekly_drift") or {}
        if weekly and weekly.get("sufficient_history") and weekly.get("stable") is False:
            exit_code = 5
        if args.strict_baseline and baseline.degraded:
            exit_code = 4
        return exit_code
    except (ParityError, OSError, ValueError, KeyError, TypeError) as exc:
        error = {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc)}
        sys.stderr.write(json.dumps(error, ensure_ascii=False, indent=2) + "\n")
        return 4


def cmd_drift_check(args: argparse.Namespace) -> int:
    try:
        history = DriftHistory(args.history)
        report = evaluate_weekly_drift(history).to_dict()
        content = json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
        write_or_print(args.output, content)
        return 0 if report["stable"] else 2
    except (OSError, ValueError) as exc:
        sys.stderr.write(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False) + "\n")
        return 4


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "handler", None):
        parser.print_help()
        return 1
    return int(args.handler(args))


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
