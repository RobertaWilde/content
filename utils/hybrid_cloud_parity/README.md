# Hybrid Cloud Baseline Parity

This package reconciles the same security check across two cloud providers.
It is a deterministic, offline companion to `utils/compare_results.py`:
`compare_results.py` compares raw SCAP statuses, while this package maps
provider-specific rule IDs and status vocabularies to one canonical baseline,
evaluates the shared assertion against independent observed state, measures
the added overhead, falls back when the baseline is unavailable, and verifies
seven-day drift history.

## Run the packaged example

From the repository root:

```bash
python3 -m utils.hybrid_cloud_parity reconcile \
  --baseline utils/hybrid_cloud_parity/data/canonical_baseline.yml \
  --cloud-a utils/hybrid_cloud_parity/data/cloud_aws_results.json \
  --cloud-b utils/hybrid_cloud_parity/data/cloud_azure_results.json \
  --evidence utils/hybrid_cloud_parity/data/evidence.json \
  --baseline-metrics utils/hybrid_cloud_parity/data/overhead_baseline.json \
  --workers 4 \
  --output /tmp/hybrid-cloud-parity-report.json
```

The example contains six checks with different AWS and Azure rule IDs and
status spellings. The expected result is `assessment_passed: true`, six
aligned checks, and an overhead ratio at or below `1.2`.

Verify a seven-day ledger:

```bash
python3 -m pytest tests/unit/utils/test_hybrid_cloud_parity.py -q
python3 -m utils.hybrid_cloud_parity drift-check --history /path/to/week.jsonl
```

## Inputs

- Baseline YAML/JSON: canonical check IDs, assertions, cloud-specific rule IDs,
  status maps, and `max_overhead_ratio` (default `1.2`).
- Cloud bundles: JSON/YAML lists or objects with `results`; XCCDF/ARF XML with
  `rule-result` elements is also accepted.
- Evidence: JSON/YAML map from canonical check ID to observed configuration.
  A result may also carry `observed`, but an external evidence file is the
  preferred independent source.
- Overhead baseline: positive `elapsed_seconds` and optional `operations`.

## Exit codes

- `0`: all checks align with evidence and the overhead budget passes.
- `2`: one or more checks are contradictory, incorrect, incomplete, or unknown.
- `3`: measured overhead exceeds the configured `1.2` ratio.
- `4`: input/baseline failure, or `--strict-baseline` with a degraded fallback.
- `5`: `reconcile --drift-ledger` appends a snapshot and finds a complete
  seven-day window unstable. The standalone `drift-check` command uses exit
  code `2` for unstable history and `4` for unreadable input.

## Requirement evidence

- Conclusion matches actual state: `engine.py` evaluates each baseline assertion
  against evidence and compares the normalized provider verdict with the
  resulting canonical verdict. `tests/unit/utils/test_hybrid_cloud_parity.py`
  covers an opposite `PASS`/`FAIL` pair where both reports are checked against
  false observed state, plus the packaged six-check aligned example.
- Overhead at most 1.2 times baseline: `OverheadGuard` computes elapsed-time and
  operation ratios from measured `Metrics` and a positive baseline. The boundary
  test checks exactly `1.2`, `1.2001`, and operation overruns; a zero baseline
  is rejected instead of being treated as an infinite budget.
- Baseline degradation: `resolve_baseline` tries the primary file, a checksummed
  last-good cache, then the packaged fallback. Degraded reports retain the
  source and warning list; `--strict-baseline` can require the primary.
- Concurrent checks without races: `Reconciler` submits independent checks to a
  bounded thread pool and returns sorted reports. `Meter` is lock-protected;
  `DriftHistory` uses a thread lock plus `fcntl` file lock and atomic ledger
  records. Tests run 80 checks with 16 workers, repeated concurrent reconciliation,
  and 64 concurrent ledger appends with chain verification.
- No drift for one week: `drift.py` seals hash-chained daily snapshots and checks
  seven consecutive dates, unchanged canonical results, check additions/removals,
  baseline checksum changes, and chain integrity. Tests cover a stable seven-day
  window, a mid-window result change, and tampered history.
