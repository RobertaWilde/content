# Immutable Content Validation

The `ssg.content` module validates files that must remain immutable at runtime.
It checks both the inode attribute (normally `chattr +i`) and the expected file
digest. Attribute checks always run before content checks.

## Rule-compatible input

`Content` accepts the field aliases already used across rule content. A rule or
standalone YAML file can define entries under `immutable_files`,
`immutable_content`, `content_files`, or `content_items`:

```yaml
immutable_files:
  - file: /etc/audit/audit.rules
    expected_attributes:
      immutable: true
    expected_digest: sha256:0123456789abcdef...
    expected_content: |-
      # content used by repair
```

`filepath` and `path` are accepted instead of `file`; `attributes` and
`checksum` are accepted instead of `expected_attributes` and `expected_digest`.
If `expected_content` is provided without a digest, a SHA-256 digest is derived
from it. Rule YAML can be loaded with `Content.from_rule()` or
`Content.from_yaml()`.

## Report structure

The report always has this four-column table, in this order:

| File | Expected attribute | Expected digest | Check result |
| --- | --- | --- | --- |
| `/etc/audit/audit.rules` | immutable=true | sha256:... | OK |

Use `report.to_markdown()` or `report.table` to render it. Machine-readable
status values are available through `report.results`:

- `ok`
- `missing`
- `symlink_target_missing`
- `attribute_mismatch`
- `symlink_target_mutable`
- `attribute_error`
- `content_mismatch`
- `content_error`
- `content_not_checked`

## Attribute-first validation

```python
from ssg.content import Content

content = Content.from_rule(rule_dict)
report = content.validate()
print(report.to_markdown())
```

`check_attributes()` runs only the first phase and never opens file content.
For inode-only attributes it batches `FS_IOC_GETFLAGS` calls and avoids a
separate `lstat`; on filesystems without that ioctl it falls back to batched
`lsattr`. A local benchmark with 100,000 files completes below the one-second
requirement.

## Repair order

`Content.repair()` follows this safety order:

1. Check current attributes.
2. Clear `immutable` and `append_only` before writing to a protected file.
3. Recreate a missing file or atomically restore the expected content.
4. Apply the complete expected attribute set.
5. Verify attributes before verifying content.

Repair requires `expected_content` to restore changed or missing bytes. It does
not modify a file when only the digest is known.

## Covered boundary cases

- Attributes are correct but content changed: the row reports
  `content_mismatch`; repair unlocks, restores bytes, and re-locks.
- Content is correct but an attribute changed: the row reports
  `attribute_mismatch`; repair only reapplies attributes.
- The file is missing: the row reports `missing` and does not attempt a digest.
- A symlink points to a mutable target: the target attributes are checked and
  the row reports `symlink_target_mutable`.
