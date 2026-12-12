"""Core reconciliation engine for hybrid-cloud security baselines.

The engine consumes already collected cloud scan artifacts and independent
evidence.  It does not call cloud APIs or execute SCAP checks itself; its job
is to make two provider-specific conclusions comparable and to verify the
canonical conclusion against observed state.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import os
import re
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

try:  # PyYAML is a core dependency of the SCAP content repository.
    import yaml
except ImportError:  # pragma: no cover - exercised only in minimal environments
    yaml = None


DEFAULT_OVERHEAD_LIMIT = 1.2

STATUS_PASS = "pass"
STATUS_FAIL = "fail"
STATUS_ERROR = "error"
STATUS_UNKNOWN = "unknown"
STATUS_NOT_APPLICABLE = "notapplicable"
STATUS_NOT_CHECKED = "notchecked"

PARITY_ALIGNED = "aligned"
PARITY_CONTRADICTION = "reported_contradiction"
PARITY_CLOUD_INCORRECT = "cloud_report_incorrect"
PARITY_EVIDENCE_UNKNOWN = "evidence_unknown"
PARITY_INCOMPLETE = "incomplete"


class ParityError(Exception):
    """Base class for hybrid-cloud parity errors."""


class DataFormatError(ParityError):
    """An input file is missing required structure or cannot be parsed."""


class BaselineUnavailable(ParityError):
    """No usable primary, cache, or bundled baseline could be loaded."""


TRUE_TOKENS = {"true", "yes", "on", "enabled", "1", "pass", "passed", "compliant"}
FALSE_TOKENS = {"false", "no", "off", "disabled", "0", "fail", "failed", "noncompliant"}

STATUS_ALIASES = {
    "pass": STATUS_PASS,
    "passed": STATUS_PASS,
    "success": STATUS_PASS,
    "succeeded": STATUS_PASS,
    "compliant": STATUS_PASS,
    "compliance": STATUS_PASS,
    "ok": STATUS_PASS,
    "healthy": STATUS_PASS,
    "green": STATUS_PASS,
    "normal": STATUS_PASS,
    "allowed": STATUS_PASS,
    "fail": STATUS_FAIL,
    "failed": STATUS_FAIL,
    "failure": STATUS_FAIL,
    "noncompliant": STATUS_FAIL,
    "noncompliance": STATUS_FAIL,
    "violation": STATUS_FAIL,
    "violations": STATUS_FAIL,
    "red": STATUS_FAIL,
    "unhealthy": STATUS_FAIL,
    "denied": STATUS_FAIL,
    "error": STATUS_ERROR,
    "errors": STATUS_ERROR,
    "exception": STATUS_ERROR,
    "timeout": STATUS_ERROR,
    "unavailable": STATUS_ERROR,
    "notapplicable": STATUS_NOT_APPLICABLE,
    "na": STATUS_NOT_APPLICABLE,
    "n/a": STATUS_NOT_APPLICABLE,
    "notchecked": STATUS_NOT_CHECKED,
    "untested": STATUS_NOT_CHECKED,
    "skipped": STATUS_NOT_CHECKED,
    "unknown": STATUS_UNKNOWN,
}


def status_token(value: Any) -> str:
    """Return a comparison-friendly token for a provider status."""
    if value is None:
        return ""
    return re.sub(r"[^a-z0-9]+", "", str(value).strip().lower())


def canonical_status(value: Any, custom_map: Optional[Mapping[str, Any]] = None) -> str:
    """Normalize a provider status using its baseline mapping and aliases."""
    if value is None or value == "":
        return STATUS_UNKNOWN

    token = status_token(value)
    if custom_map:
        normalized_map = {
            status_token(key): target for key, target in custom_map.items()
        }
        if token in normalized_map:
            return canonical_status(normalized_map[token])

    return STATUS_ALIASES.get(token, STATUS_UNKNOWN)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_json_hash(value: Any) -> str:
    payload = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return sha256_bytes(payload.encode("utf-8"))


def load_structured_file(path: os.PathLike[str] | str) -> Any:
    """Load JSON or YAML data based on extension, with content fallback."""
    file_path = Path(path)
    try:
        text = file_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise DataFormatError("cannot read %s: %s" % (file_path, exc)) from exc

    suffix = file_path.suffix.lower()
    if suffix == ".json":
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise DataFormatError("invalid JSON in %s: %s" % (file_path, exc)) from exc

    if suffix in {".yaml", ".yml"}:
        if yaml is None:
            raise DataFormatError("PyYAML is required to read %s" % file_path)
        try:
            return yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise DataFormatError("invalid YAML in %s: %s" % (file_path, exc)) from exc

    try:
        return json.loads(text)
    except json.JSONDecodeError:
        if yaml is None:
            raise DataFormatError("cannot parse %s as JSON or YAML" % file_path) from None
        try:
            return yaml.safe_load(text)
        except yaml.YAMLError as exc:
            raise DataFormatError("cannot parse %s: %s" % (file_path, exc)) from exc


def atomic_write_text(path: os.PathLike[str] | str, text: str) -> None:
    """Write text atomically so concurrent readers never see a partial file."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(".%s.%s.tmp" % (target.name, os.getpid()))
    try:
        temporary.write_text(text, encoding="utf-8")
        os.replace(temporary, target)
    finally:
        try:
            temporary.unlink()
        except OSError:
            pass


def parse_xccdf_rule_results(text: str) -> List[Dict[str, Any]]:
    """Extract XCCDF 1.2 rule-result entries from an ARF or result XML."""
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise DataFormatError("invalid XCCDF/ARF XML: %s" % exc) from exc

    results: List[Dict[str, Any]] = []
    for element in root.iter():
        local_name = element.tag.rsplit("}", 1)[-1]
        if local_name != "rule-result":
            continue

        rule_id = element.attrib.get("idref", "")
        result_text = ""
        for child in element:
            if child.tag.rsplit("}", 1)[-1] == "result":
                result_text = (child.text or "").strip()
                break
        results.append({
            "rule_id": rule_id,
            "reported_status": result_text or "MISSING_RESULT",
            "source_format": "xccdf",
        })
    return results


@dataclass
class CloudBundle:
    cloud: str
    results: List[Dict[str, Any]]
    source_path: Optional[str] = None
    source_format: str = "json"
    by_check: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    by_rule: Dict[str, Dict[str, Any]] = field(default_factory=dict)

    def __post_init__(self) -> None:
        for result in self.results:
            check_id = result.get("check_id") or result.get("canonical_check_id")
            if check_id:
                self.by_check[str(check_id)] = result
            rule_id = result.get("rule_id") or result.get("idref")
            if rule_id:
                self.by_rule[str(rule_id)] = result


def load_cloud_bundle(path: os.PathLike[str] | str, cloud: Optional[str] = None) -> CloudBundle:
    file_path = Path(path)
    text = file_path.read_text(encoding="utf-8") if file_path.exists() else ""
    if not text:
        raise DataFormatError("cloud result file does not exist or is empty: %s" % file_path)

    if file_path.suffix.lower() == ".xml" or "<rule-result" in text[:4000]:
        results = parse_xccdf_rule_results(text)
        data_cloud = cloud or file_path.stem
        source_format = "xccdf"
    else:
        data = load_structured_file(file_path)
        source_format = file_path.suffix.lstrip(".").lower() or "json"
        if isinstance(data, list):
            results = data
        elif isinstance(data, Mapping):
            results = data.get("results") or data.get("rule_results") or []
            data_cloud = cloud or str(data.get("cloud") or file_path.stem)
        else:
            raise DataFormatError(
                "cloud bundle must be a list or object with results: %s" % file_path
            )

    if not isinstance(results, list):
        raise DataFormatError("cloud results must be a list: %s" % file_path)
    for index, result in enumerate(results):
        if not isinstance(result, Mapping):
            raise DataFormatError("result #%d in %s is not an object" % (index, file_path))

    return CloudBundle(
        cloud=str(data_cloud),
        results=[dict(result) for result in results],
        source_path=str(file_path),
        source_format=source_format,
    )


@dataclass
class CheckDefinition:
    id: str
    title: str
    assertion: Dict[str, Any]
    clouds: Dict[str, Dict[str, Any]]
    severity: str = "medium"
    raw: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Baseline:
    data: Dict[str, Any]
    checks: List[CheckDefinition]
    checksum: str
    version: str = "unknown"
    max_overhead_ratio: float = DEFAULT_OVERHEAD_LIMIT
    source: str = "primary"
    path: Optional[str] = None
    degraded: bool = False
    warnings: List[str] = field(default_factory=list)


def parse_baseline(
    data: Any,
    path: Optional[str] = None,
    checksum: Optional[str] = None,
    source: str = "primary",
    degraded: bool = False,
    warnings: Optional[List[str]] = None,
) -> Baseline:
    if not isinstance(data, Mapping):
        raise DataFormatError("baseline must be a mapping")

    raw_checks = data.get("checks")
    if not isinstance(raw_checks, list) or not raw_checks:
        raise DataFormatError("baseline must contain a non-empty checks list")

    checks: List[CheckDefinition] = []
    seen_ids = set()
    for index, raw_check in enumerate(raw_checks):
        if not isinstance(raw_check, Mapping):
            raise DataFormatError("baseline check #%d is not an object" % index)
        check_id = raw_check.get("id")
        if not check_id or not isinstance(check_id, str):
            raise DataFormatError("baseline check #%d has no string id" % index)
        if check_id in seen_ids:
            raise DataFormatError("duplicate baseline check id: %s" % check_id)
        seen_ids.add(check_id)
        if not isinstance(raw_check.get("assertion"), Mapping):
            raise DataFormatError("check %s has no assertion object" % check_id)
        clouds = raw_check.get("clouds") or {}
        if not isinstance(clouds, Mapping):
            raise DataFormatError("check %s clouds must be a mapping" % check_id)
        checks.append(CheckDefinition(
            id=check_id,
            title=str(raw_check.get("title") or check_id),
            assertion=dict(raw_check["assertion"]),
            clouds={str(name): dict(config) for name, config in clouds.items()},
            severity=str(raw_check.get("severity") or "medium"),
            raw=dict(raw_check),
        ))

    try:
        limit = float(data.get("max_overhead_ratio", DEFAULT_OVERHEAD_LIMIT))
    except (TypeError, ValueError) as exc:
        raise DataFormatError("max_overhead_ratio must be numeric") from exc
    if limit <= 0:
        raise DataFormatError("max_overhead_ratio must be positive")

    return Baseline(
        data=dict(data),
        checks=checks,
        checksum=checksum or canonical_json_hash(data),
        version=str(data.get("version") or data.get("baseline_version") or "unknown"),
        max_overhead_ratio=limit,
        source=source,
        path=path,
        degraded=degraded,
        warnings=list(warnings or []),
    )


PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_BASELINE_PATH = PACKAGE_DIR / "data" / "canonical_baseline.yml"
DEFAULT_CACHE_PATH = Path(
    os.environ.get("XDG_CACHE_HOME", str(Path.home() / ".cache"))
) / "hybrid-cloud-parity" / "last-good-baseline.json"
CACHE_FORMAT = "hybrid-cloud-parity-baseline-cache/v1"


def save_baseline_cache(baseline: Baseline, cache_path: os.PathLike[str] | str) -> None:
    envelope = {
        "format": CACHE_FORMAT,
        "checksum": baseline.checksum,
        "saved_at": datetime.now(timezone.utc).isoformat(),
        "baseline": baseline.data,
    }
    atomic_write_text(
        cache_path,
        json.dumps(envelope, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
    )


def load_baseline_cache(cache_path: os.PathLike[str] | str) -> Baseline:
    envelope = load_structured_file(cache_path)
    if not isinstance(envelope, Mapping) or envelope.get("format") != CACHE_FORMAT:
        raise DataFormatError("invalid baseline cache envelope: %s" % cache_path)
    baseline_data = envelope.get("baseline")
    expected_checksum = envelope.get("checksum")
    actual_checksum = canonical_json_hash(baseline_data)
    if expected_checksum != actual_checksum:
        raise DataFormatError("baseline cache checksum mismatch: %s" % cache_path)
    return parse_baseline(
        baseline_data,
        path=str(cache_path),
        checksum=actual_checksum,
        source="last_good_cache",
        degraded=True,
        warnings=["loaded baseline from last-good cache because primary was unavailable"],
    )


def resolve_baseline(
    primary_path: Optional[os.PathLike[str] | str] = None,
    cache_path: Optional[os.PathLike[str] | str] = None,
    fallback_path: Optional[os.PathLike[str] | str] = DEFAULT_BASELINE_PATH,
    use_cache: bool = True,
) -> Baseline:
    """Resolve a baseline through primary, last-good cache, then bundled fallback."""
    warnings: List[str] = []
    primary = Path(primary_path) if primary_path else DEFAULT_BASELINE_PATH

    try:
        if not primary.exists():
            raise DataFormatError("primary baseline does not exist: %s" % primary)
        data = load_structured_file(primary)
        baseline = parse_baseline(data, path=str(primary), source="primary", degraded=False)
        if use_cache and cache_path:
            try:
                save_baseline_cache(baseline, cache_path)
            except OSError as exc:
                warnings.append("could not refresh baseline cache: %s" % exc)
                baseline.warnings.extend(warnings)
        return baseline
    except (ParityError, OSError, ValueError) as exc:
        warnings.append("primary baseline unavailable: %s" % exc)

    if use_cache and cache_path:
        cache = Path(cache_path)
        try:
            if cache.exists():
                return load_baseline_cache(cache)
        except (ParityError, OSError, ValueError) as exc:
            warnings.append("last-good baseline cache unavailable: %s" % exc)

    if fallback_path:
        fallback = Path(fallback_path)
        try:
            if fallback.exists():
                data = load_structured_file(fallback)
                baseline = parse_baseline(
                    data,
                    path=str(fallback),
                    source="bundled_fallback",
                    degraded=True,
                    warnings=warnings + ["using bundled fallback baseline"],
                )
                return baseline
        except (ParityError, OSError, ValueError) as exc:
            warnings.append("bundled fallback baseline unavailable: %s" % exc)

    raise BaselineUnavailable("; ".join(warnings) or "no baseline source is available")


@dataclass
class AssertionResult:
    passed: bool
    actual: Any = None
    expected: Any = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "passed": self.passed,
            "actual": self.actual,
            "expected": self.expected,
            "error": self.error,
        }


_MISSING = object()


def dig_path(data: Any, path: str) -> Tuple[bool, Any]:
    if not path:
        return True, data
    current = data
    for token in re.findall(r"[^.\[\]]+|\[\d+\]", str(path)):
        if token.startswith("[") and token.endswith("]"):
            index_text = token[1:-1]
            if not isinstance(current, Sequence) or isinstance(current, (str, bytes)):
                return False, _MISSING
            try:
                current = current[int(index_text)]
            except (IndexError, TypeError, ValueError):
                return False, _MISSING
            continue

        if isinstance(current, Mapping):
            if token in current:
                current = current[token]
                continue
            return False, _MISSING
        if (
            isinstance(current, Sequence)
            and not isinstance(current, (str, bytes))
            and token.isdigit()
        ):
            try:
                current = current[int(token)]
                continue
            except IndexError:
                return False, _MISSING
        return False, _MISSING
    return True, current


def coerce_value(value: Any, type_name: Optional[str]) -> Any:
    if not type_name:
        return value
    type_name = type_name.lower()
    if type_name in {"bool", "boolean"}:
        if isinstance(value, bool):
            return value
        if isinstance(value, (int, float)):
            return bool(value)
        token = status_token(value)
        if token in {status_token(v) for v in TRUE_TOKENS}:
            return True
        if token in {status_token(v) for v in FALSE_TOKENS}:
            return False
        raise ValueError("cannot coerce %r to bool" % value)
    if type_name in {"int", "integer"}:
        return int(str(value).strip())
    if type_name in {"float", "number"}:
        return float(str(value).strip())
    if type_name in {"string", "str"}:
        return str(value)
    return value


def semantic_equal(actual: Any, expected: Any, type_name: Optional[str] = None) -> bool:
    try:
        actual = coerce_value(actual, type_name)
        expected = coerce_value(expected, type_name)
    except (TypeError, ValueError):
        return False
    if isinstance(actual, bool) or isinstance(expected, bool):
        try:
            return coerce_value(actual, "bool") == coerce_value(expected, "bool")
        except ValueError:
            return False
    if isinstance(actual, (int, float)) and isinstance(expected, str):
        try:
            return float(actual) == float(expected)
        except ValueError:
            return False
    if isinstance(expected, (int, float)) and isinstance(actual, str):
        try:
            return float(actual) == float(expected)
        except ValueError:
            return False
    return actual == expected


def evaluate_assertion(spec: Mapping[str, Any], evidence: Any) -> AssertionResult:
    if not isinstance(spec, Mapping):
        return AssertionResult(False, error="assertion must be an object")

    if "all" in spec:
        children = spec.get("all")
        if not isinstance(children, list) or not children:
            return AssertionResult(False, error="all assertion requires a non-empty list")
        results = [evaluate_assertion(child, evidence) for child in children]
        first_error = next((item.error for item in results if item.error), None)
        return AssertionResult(
            passed=all(item.passed for item in results),
            actual=[item.actual for item in results],
            expected=[item.expected for item in results],
            error=first_error,
        )

    if "any" in spec:
        children = spec.get("any")
        if not isinstance(children, list) or not children:
            return AssertionResult(False, error="any assertion requires a non-empty list")
        results = [evaluate_assertion(child, evidence) for child in children]
        return AssertionResult(
            passed=any(item.passed for item in results),
            actual=[item.actual for item in results],
            expected=[item.expected for item in results],
        )

    path = str(spec.get("path") or "")
    operation = str(
        spec.get("op")
        or spec.get("operation")
        or ("eq" if "value" in spec else "exists")
    )
    expected = spec.get("value", spec.get("expected"))
    type_name = spec.get("type")
    found, actual = dig_path(evidence, path)

    if operation == "exists":
        return AssertionResult(found, actual if found else None, expected)
    if operation == "not_exists":
        return AssertionResult(not found, actual if found else None, expected)
    if not found:
        return AssertionResult(False, None, expected, "evidence path not found: %s" % path)

    try:
        if operation in {"eq", "equals", "equal"}:
            passed = semantic_equal(actual, expected, type_name)
        elif operation in {"ne", "not_equals", "not_equal"}:
            passed = not semantic_equal(actual, expected, type_name)
        elif operation == "truthy":
            passed = bool(actual)
        elif operation in {"gt", "greater_than"}:
            passed = float(actual) > float(expected)
        elif operation in {"gte", "greater_than_or_equal"}:
            passed = float(actual) >= float(expected)
        elif operation in {"lt", "less_than"}:
            passed = float(actual) < float(expected)
        elif operation in {"lte", "less_than_or_equal"}:
            passed = float(actual) <= float(expected)
        elif operation == "regex":
            passed = re.search(str(expected), str(actual)) is not None
        elif operation == "contains":
            if isinstance(actual, (Mapping, list, tuple, set)):
                passed = expected in actual
            else:
                passed = str(expected) in str(actual)
        elif operation == "not_contains":
            if isinstance(actual, (Mapping, list, tuple, set)):
                passed = expected not in actual
            else:
                passed = str(expected) not in str(actual)
        elif operation == "in":
            if isinstance(expected, (Mapping, list, tuple, set)):
                passed = actual in expected
            else:
                passed = str(actual) in str(expected)
        else:
            return AssertionResult(
                False, actual, expected, "unsupported assertion op: %s" % operation
            )
    except (TypeError, ValueError, re.error) as exc:
        return AssertionResult(False, actual, expected, "assertion evaluation failed: %s" % exc)

    return AssertionResult(passed, actual, expected)


def verdict_for_assertion(result: AssertionResult) -> str:
    if result.error:
        return STATUS_ERROR
    return STATUS_PASS if result.passed else STATUS_FAIL


@dataclass
class Metrics:
    elapsed_seconds: float = 0.0
    operations: int = 0
    bytes_processed: int = 0
    cache_hits: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "elapsed_seconds": round(self.elapsed_seconds, 9),
            "operations": self.operations,
            "bytes_processed": self.bytes_processed,
            "cache_hits": self.cache_hits,
        }


@dataclass
class BaselineMetrics:
    elapsed_seconds: float
    operations: int = 0
    bytes_processed: int = 0

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "BaselineMetrics":
        if not isinstance(data, Mapping):
            raise DataFormatError("baseline metrics must be an object")
        if "elapsed_seconds" not in data:
            raise DataFormatError("baseline metrics requires elapsed_seconds")
        return cls(
            elapsed_seconds=float(data["elapsed_seconds"]),
            operations=int(data.get("operations", 0) or 0),
            bytes_processed=int(data.get("bytes_processed", 0) or 0),
        )


class Meter:
    """Thread-safe operation counter for concurrent check execution."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.operations = 0
        self.bytes_processed = 0
        self.cache_hits = 0

    def add(self, operations: int = 1, bytes_processed: int = 0, cache_hit: bool = False) -> None:
        with self._lock:
            self.operations += operations
            self.bytes_processed += bytes_processed
            if cache_hit:
                self.cache_hits += 1

    def snapshot(self, elapsed_seconds: float) -> Metrics:
        with self._lock:
            return Metrics(
                elapsed_seconds=elapsed_seconds,
                operations=self.operations,
                bytes_processed=self.bytes_processed,
                cache_hits=self.cache_hits,
            )


@dataclass
class OverheadEvaluation:
    ratio: Optional[float]
    operations_ratio: Optional[float]
    within_limit: Optional[bool]
    enforced: bool
    limit: float
    violations: List[str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ratio": round(self.ratio, 6) if self.ratio is not None else None,
            "operations_ratio": (
                round(self.operations_ratio, 6) if self.operations_ratio is not None else None
            ),
            "limit": self.limit,
            "within_limit": self.within_limit,
            "enforced": self.enforced,
            "violations": self.violations,
        }


class OverheadGuard:
    """Compare measured reconciliation cost with a positive baseline."""

    def __init__(
        self,
        baseline_metrics: Optional[BaselineMetrics] = None,
        limit: float = DEFAULT_OVERHEAD_LIMIT,
    ) -> None:
        self.baseline_metrics = baseline_metrics
        self.limit = float(limit)

    def evaluate(self, current: Metrics) -> OverheadEvaluation:
        if self.baseline_metrics is None:
            return OverheadEvaluation(None, None, None, False, self.limit, [
                "no overhead baseline metrics supplied",
            ])

        violations: List[str] = []
        baseline_time = self.baseline_metrics.elapsed_seconds
        if baseline_time <= 0:
            violations.append("baseline elapsed_seconds must be positive")
            time_ratio: Optional[float] = None
        else:
            time_ratio = current.elapsed_seconds / baseline_time
            if time_ratio > self.limit + 1e-12:
                violations.append(
                    "elapsed overhead ratio %.3f exceeds %.2f" % (time_ratio, self.limit)
                )

        baseline_operations = self.baseline_metrics.operations
        if baseline_operations <= 0:
            operations_ratio = None
        else:
            operations_ratio = current.operations / baseline_operations
            if operations_ratio > self.limit + 1e-12:
                violations.append(
                    "operation overhead ratio %.3f exceeds %.2f"
                    % (operations_ratio, self.limit)
                )

        return OverheadEvaluation(
            ratio=time_ratio,
            operations_ratio=operations_ratio,
            within_limit=not violations,
            enforced=True,
            limit=self.limit,
            violations=violations,
        )


class Reconciler:
    """Run independent check reconciliation tasks with bounded concurrency."""

    def __init__(
        self,
        baseline: Baseline,
        bundles: Mapping[str, CloudBundle],
        evidence: Optional[Mapping[str, Any]] = None,
        workers: int = 1,
        guard: Optional[OverheadGuard] = None,
        meter: Optional[Meter] = None,
    ) -> None:
        self.baseline = baseline
        self.bundles = dict(bundles)
        self.evidence = dict(evidence or {})
        self.workers = max(1, int(workers))
        self.guard = guard
        self.meter = meter or Meter()

    def run(self) -> Dict[str, Any]:
        started = time.perf_counter()
        self.meter.add(operations=len(self.baseline.checks))

        if self.workers == 1:
            check_reports = [self._reconcile_check(check) for check in self.baseline.checks]
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=self.workers) as executor:
                futures = [
                    executor.submit(self._reconcile_check, check)
                    for check in self.baseline.checks
                ]
                check_reports = [future.result() for future in futures]

        check_reports.sort(key=lambda report: report["id"])
        metrics = self.meter.snapshot(time.perf_counter() - started)
        overhead = self.guard.evaluate(metrics) if self.guard else None

        aligned = sum(1 for report in check_reports if report["parity"] == PARITY_ALIGNED)
        contradictions = sum(
            1 for report in check_reports
            if report["parity"] in {PARITY_CONTRADICTION, PARITY_CLOUD_INCORRECT}
        )
        incomplete = sum(
            1 for report in check_reports if report["parity"] == PARITY_INCOMPLETE
        )
        unknown = sum(
            1 for report in check_reports if report["parity"] == PARITY_EVIDENCE_UNKNOWN
        )
        issue_count = sum(len(report["issues"]) for report in check_reports)
        overhead_ok = None if overhead is None else overhead.within_limit
        assessment_passed = (
            aligned == len(check_reports)
            and issue_count == 0
            and overhead_ok is not False
        )

        return {
            "schema_version": "1.0",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "assessment_passed": assessment_passed,
            "baseline": {
                "id": self.baseline.data.get("baseline_id") or self.baseline.version,
                "version": self.baseline.version,
                "checksum": self.baseline.checksum,
                "source": self.baseline.source,
                "path": self.baseline.path,
                "degraded": self.baseline.degraded,
                "warnings": self.baseline.warnings,
                "max_overhead_ratio": self.baseline.max_overhead_ratio,
            },
            "clouds": [
                {
                    "name": bundle.cloud,
                    "source_path": bundle.source_path,
                    "source_format": bundle.source_format,
                    "results": len(bundle.results),
                }
                for bundle in self.bundles.values()
            ],
            "summary": {
                "checks": len(check_reports),
                "aligned": aligned,
                "contradictions": contradictions,
                "incomplete": incomplete,
                "evidence_unknown": unknown,
                "issue_count": issue_count,
            },
            "checks": check_reports,
            "metrics": metrics.to_dict(),
            "overhead": overhead.to_dict() if overhead else None,
        }

    def _find_result(
        self,
        bundle: CloudBundle,
        check: CheckDefinition,
        adapter: Mapping[str, Any],
    ) -> Optional[Dict[str, Any]]:
        result = bundle.by_check.get(check.id)
        if result is not None:
            return result
        for key in ("rule_id", "result_id", "check_id"):
            identifier = adapter.get(key)
            if not identifier:
                continue
            result = bundle.by_rule.get(str(identifier)) or bundle.by_check.get(str(identifier))
            if result is not None:
                return result
        return None

    def _evidence_for(
        self,
        check: CheckDefinition,
        cloud_name: str,
        result: Mapping[str, Any],
        adapter: Mapping[str, Any],
    ) -> Tuple[Any, str]:
        candidates = [check.id]
        for key in ("rule_id", "result_id", "check_id"):
            if adapter.get(key):
                candidates.append(str(adapter[key]))
        if result.get("rule_id"):
            candidates.append(str(result["rule_id"]))

        for candidate in candidates:
            if candidate in self.evidence:
                value = self.evidence[candidate]
                if isinstance(value, Mapping) and "evidence" in value:
                    return value["evidence"], "external_evidence:%s" % candidate
                return value, "external_evidence:%s" % candidate

        for key in ("observed", "evidence", "actual"):
            value = result.get(key)
            if isinstance(value, Mapping):
                return value, "result_payload:%s" % cloud_name
        return {}, "missing"

    def _reconcile_check(self, check: CheckDefinition) -> Dict[str, Any]:
        issues: List[str] = []
        cloud_reports: List[Dict[str, Any]] = []
        configured_clouds = list(check.clouds.keys()) or list(self.bundles.keys())

        for cloud_name in configured_clouds:
            adapter = check.clouds.get(cloud_name) or {}
            bundle = self.bundles.get(cloud_name)
            if bundle is None:
                issues.append("%s: cloud bundle is not loaded" % cloud_name)
                cloud_reports.append({
                    "cloud": cloud_name,
                    "present": False,
                    "reported_status": STATUS_UNKNOWN,
                    "actual_verdict": STATUS_UNKNOWN,
                    "correct": None,
                    "evidence_source": "missing_bundle",
                })
                continue

            result = self._find_result(bundle, check, adapter)
            if result is None:
                issues.append("%s: no result mapped to check %s" % (cloud_name, check.id))
                cloud_reports.append({
                    "cloud": cloud_name,
                    "present": False,
                    "rule_id": adapter.get("rule_id"),
                    "reported_status": STATUS_UNKNOWN,
                    "actual_verdict": STATUS_UNKNOWN,
                    "correct": None,
                    "evidence_source": "missing_result",
                })
                continue

            raw_status = result.get(
                "reported_status", result.get("status", result.get("result"))
            )
            reported = canonical_status(raw_status, adapter.get("status_map"))
            evidence, evidence_source = self._evidence_for(
                check, cloud_name, result, adapter
            )
            assertion_result = evaluate_assertion(check.assertion, evidence)
            actual_verdict = verdict_for_assertion(assertion_result)
            self.meter.add(
                operations=4,
                bytes_processed=len(json.dumps(result, ensure_ascii=False, default=str)),
            )

            correct: Optional[bool] = None
            if actual_verdict == STATUS_ERROR:
                issues.append(
                    "%s: evidence assertion failed for %s: %s"
                    % (cloud_name, check.id, assertion_result.error or "unknown error")
                )
            elif actual_verdict in {STATUS_PASS, STATUS_FAIL}:
                if reported in {STATUS_PASS, STATUS_FAIL}:
                    correct = reported == actual_verdict
                    if correct is False:
                        issues.append(
                            "%s: reported %s but independent evidence evaluates %s"
                            % (cloud_name, reported, actual_verdict)
                        )
                else:
                    correct = False
                    issues.append(
                        "%s: provider status %r normalizes to %s and does not match "
                        "evidence verdict %s for %s"
                        % (cloud_name, raw_status, reported, actual_verdict, check.id)
                    )

            cloud_reports.append({
                "cloud": cloud_name,
                "present": True,
                "rule_id": result.get("rule_id") or adapter.get("rule_id"),
                "raw_status": raw_status,
                "reported_status": reported,
                "actual_verdict": actual_verdict,
                "correct": correct,
                "evidence_source": evidence_source,
                "assertion": assertion_result.to_dict(),
            })

        present_reports = [item for item in cloud_reports if item.get("present")]
        reported_verdicts = [item["reported_status"] for item in present_reports]
        actual_verdicts = {item["actual_verdict"] for item in present_reports}
        incorrect_clouds = [
            item["cloud"] for item in present_reports if item.get("correct") is False
        ]

        if len(present_reports) != len(configured_clouds) or not present_reports:
            parity = PARITY_INCOMPLETE
        elif STATUS_ERROR in actual_verdicts:
            parity = PARITY_EVIDENCE_UNKNOWN
        elif incorrect_clouds:
            if len(set(reported_verdicts)) > 1:
                parity = PARITY_CONTRADICTION
            else:
                parity = PARITY_CLOUD_INCORRECT
        elif len(set(reported_verdicts)) > 1:
            parity = PARITY_CONTRADICTION
        else:
            parity = PARITY_ALIGNED

        canonical_result = STATUS_UNKNOWN
        for item in present_reports:
            if item["actual_verdict"] in {STATUS_PASS, STATUS_FAIL}:
                canonical_result = item["actual_verdict"]
                break

        if parity != PARITY_ALIGNED:
            issues.append("parity=%s" % parity)

        first_assertion = None
        for item in cloud_reports:
            assertion = item.get("assertion")
            if isinstance(assertion, dict):
                first_assertion = assertion
                break

        return {
            "id": check.id,
            "title": check.title,
            "severity": check.severity,
            "parity": parity,
            "canonical_result": canonical_result,
            "issues": issues,
            "clouds": cloud_reports,
            "assertion": first_assertion,
        }


def run_reconciliation(
    baseline: Baseline,
    bundles: Mapping[str, CloudBundle],
    evidence: Optional[Mapping[str, Any]] = None,
    workers: int = 1,
    baseline_metrics: Optional[BaselineMetrics] = None,
) -> Dict[str, Any]:
    guard = OverheadGuard(baseline_metrics, baseline.max_overhead_ratio)
    return Reconciler(
        baseline,
        bundles,
        evidence=evidence,
        workers=workers,
        guard=guard,
    ).run()
