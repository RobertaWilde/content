"""Append-only daily drift history and seven-consecutive-day verification."""

from __future__ import annotations

import fcntl
import json
import threading
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional

from .engine import canonical_json_hash, sha256_bytes


GENESIS_HASH = "0" * 64
REQUIRED_DAYS = 7


@dataclass
class WeeklyDriftReport:
    stable: bool
    sufficient_history: bool
    consecutive_dates: bool
    chain_valid: bool
    days: int
    required_days: int = REQUIRED_DAYS
    start_date: Optional[str] = None
    end_date: Optional[str] = None
    events: List[Dict[str, Any]] = field(default_factory=list)
    baseline_changes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "stable": self.stable,
            "sufficient_history": self.sufficient_history,
            "consecutive_dates": self.consecutive_dates,
            "chain_valid": self.chain_valid,
            "days": self.days,
            "required_days": self.required_days,
            "start_date": self.start_date,
            "end_date": self.end_date,
            "events": self.events,
            "baseline_changes": self.baseline_changes,
        }


def record_hash(record: Mapping[str, Any]) -> str:
    payload = {key: value for key, value in record.items() if key != "hash"}
    return canonical_json_hash(payload)


def make_daily_snapshot(
    snapshot_date: str,
    results: Mapping[str, str],
    baseline_checksum: str = "",
) -> Dict[str, Any]:
    ordered_results = {key: results[key] for key in sorted(results)}
    snapshot = {
        "date": snapshot_date,
        "results": ordered_results,
        "result_hash": canonical_json_hash(ordered_results),
        "baseline_checksum": baseline_checksum,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    return snapshot


class DriftHistory:
    """JSONL ledger with in-process lock and advisory file lock."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._thread_lock = threading.Lock()
        self.last_hash = GENESIS_HASH
        if self.path.exists():
            records = self.read_records()
            if records:
                self.last_hash = str(records[-1].get("hash") or GENESIS_HASH)

    def append_snapshot(
        self,
        snapshot_date: str,
        results: Mapping[str, str],
        baseline_checksum: str = "",
    ) -> Dict[str, Any]:
        snapshot = make_daily_snapshot(snapshot_date, results, baseline_checksum)

        with self._thread_lock:
            record = dict(snapshot)
            record["prev_hash"] = self.last_hash
            record["hash"] = record_hash(record)
            line = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
                try:
                    handle.write(line + "\n")
                    handle.flush()
                    import os

                    os.fsync(handle.fileno())
                finally:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

            self.last_hash = record["hash"]
            return record

    def read_records(self) -> List[Dict[str, Any]]:
        if not self.path.exists():
            return []
        records: List[Dict[str, Any]] = []
        text = self.path.read_text(encoding="utf-8")
        for line_number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    "invalid drift ledger line %d in %s" % (line_number, self.path)
                ) from exc
            if not isinstance(record, dict):
                raise ValueError("drift ledger line %d is not an object" % line_number)
            records.append(record)
        return records

    def verify_chain(self) -> List[str]:
        errors: List[str] = []
        previous = GENESIS_HASH
        for index, record in enumerate(self.read_records(), start=1):
            expected_previous = record.get("prev_hash")
            if expected_previous != previous:
                errors.append("chain broken at record %d" % index)
            expected_hash = record_hash(record)
            if record.get("hash") != expected_hash:
                errors.append("hash mismatch at record %d" % index)
            previous = str(record.get("hash") or expected_hash)
        return errors


def _parse_date(value: Any) -> date:
    return date.fromisoformat(str(value))


def evaluate_weekly_drift(
    history: DriftHistory,
    required_days: int = REQUIRED_DAYS,
) -> WeeklyDriftReport:
    records = history.read_records()
    chain_errors = history.verify_chain()
    events: List[Dict[str, Any]] = []

    if len(records) < required_days:
        events.append({
            "type": "INSUFFICIENT_HISTORY",
            "message": "need %d daily snapshots, found %d" % (required_days, len(records)),
            "days": len(records),
        })
        chain_events = [
            {"type": "CHAIN_ERROR", "message": error} for error in chain_errors
        ]
        return WeeklyDriftReport(
            stable=False,
            sufficient_history=False,
            consecutive_dates=False,
            chain_valid=not chain_errors,
            days=len(records),
            events=events + chain_events,
        )

    selected = records[-required_days:]
    try:
        dates = [_parse_date(record.get("date")) for record in selected]
    except ValueError as exc:
        events.append({"type": "INVALID_DATE", "message": str(exc)})
        chain_events = [
            {"type": "CHAIN_ERROR", "message": error} for error in chain_errors
        ]
        return WeeklyDriftReport(
            stable=False,
            sufficient_history=True,
            consecutive_dates=False,
            chain_valid=not chain_errors,
            days=required_days,
            events=events + chain_events,
        )

    consecutive = all(
        (dates[index] - dates[index - 1]).days == 1
        for index in range(1, len(dates))
    )
    if not consecutive:
        events.append({
            "type": "NON_CONSECUTIVE_DATES",
            "dates": [item.isoformat() for item in dates],
            "message": (
                "the latest %d snapshots do not cover seven consecutive days"
                % required_days
            ),
        })

    baseline_checksums = [str(record.get("baseline_checksum") or "") for record in selected]
    non_empty_checksums = [value for value in baseline_checksums if value]
    baseline_changes = sorted(set(non_empty_checksums))
    if len(baseline_changes) > 1:
        events.append({
            "type": "BASELINE_CHANGED",
            "checksums": baseline_changes,
            "message": "baseline checksum changed during the seven-day window",
        })

    first_results = selected[0].get("results") or {}
    for record in selected[1:]:
        current_results = record.get("results") or {}
        check_ids = sorted(set(first_results) | set(current_results))
        for check_id in check_ids:
            if check_id not in first_results:
                events.append({
                    "type": "CHECK_ADDED",
                    "check_id": check_id,
                    "date": record.get("date"),
                })
            elif check_id not in current_results:
                events.append({
                    "type": "CHECK_REMOVED",
                    "check_id": check_id,
                    "date": record.get("date"),
                })
            elif first_results[check_id] != current_results[check_id]:
                events.append({
                    "type": "RESULT_CHANGED",
                    "check_id": check_id,
                    "date": record.get("date"),
                    "first_result": first_results[check_id],
                    "current_result": current_results[check_id],
                })

    for error in chain_errors:
        events.append({"type": "CHAIN_ERROR", "message": error})

    stable = not events
    return WeeklyDriftReport(
        stable=stable,
        sufficient_history=True,
        consecutive_dates=consecutive,
        chain_valid=not chain_errors,
        days=required_days,
        start_date=dates[0].isoformat(),
        end_date=dates[-1].isoformat(),
        events=events,
        baseline_changes=baseline_changes,
    )


def build_seven_day_history(
    path: str | Path,
    results: Mapping[str, str],
    start_date: str = "2026-12-06",
    baseline_checksum: str = "",
    changed_day: Optional[int] = None,
    changed_results: Optional[Mapping[str, str]] = None,
) -> DriftHistory:
    """Create a deterministic seven-day ledger used by tests and examples."""
    history = DriftHistory(path)
    start = date.fromisoformat(start_date)
    for day_offset in range(REQUIRED_DAYS):
        current_results = dict(results)
        if changed_day is not None and day_offset == changed_day and changed_results:
            current_results.update(changed_results)
        history.append_snapshot(
            (start + timedelta(days=day_offset)).isoformat(),
            current_results,
            baseline_checksum,
        )
    return history


def hash_text(payload: str) -> str:
    return sha256_bytes(payload.encode("utf-8"))
