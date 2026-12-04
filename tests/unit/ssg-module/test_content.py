import hashlib
import os
import stat

from ssg import content as content_module
from ssg.content import (
    Content,
    ContentItem,
    TABLE_HEADERS,
)


class FakeImmutableAttributes:
    def __init__(self, initial=None):
        self.flags = dict(initial or {})
        self.read_calls = []
        self.write_calls = []

    def read(self, paths):
        self.read_calls.append(list(paths))
        return {
            path: {"immutable": bool(self.flags.get(path, False))}
            for path in paths
        }

    def write(self, path, desired, current):
        self.write_calls.append((path, dict(desired)))
        for key, value in desired.items():
            self.flags[(path, key)] = value
        if "immutable" in desired:
            self.flags[path] = desired["immutable"]


def _item(path, data, attributes=None):
    return {
        "file": path,
        "expected_attributes": attributes or {"immutable": True},
        "expected_content": data,
    }


def test_table_columns_and_content_match(tmp_path):
    path = tmp_path / "config"
    data = b"expected content"
    path.write_bytes(data)
    os.chmod(str(path), 0o640)

    report = Content([{
        "file": str(path),
        "expected_attributes": {"mode": 0o640},
        "expected_digest": hashlib.sha256(data).hexdigest(),
    }]).validate()

    assert report.table[0] == TABLE_HEADERS
    assert report.table[1][0] == str(path)
    assert report.table[1][1] == "mode=0o640"
    assert report.table[1][2] == "sha256:" + hashlib.sha256(data).hexdigest()
    assert report.table[1][3] == "OK"
    assert report.ok


def test_attributes_pass_but_content_changed(tmp_path):
    path = tmp_path / "config"
    path.write_bytes(b"runtime change")
    backend = FakeImmutableAttributes({str(path): True})

    report = Content(
        [_item(str(path), b"expected content")],
        attribute_reader=backend.read,
    ).validate()

    result = report.results[0]
    assert result.attribute_ok
    assert result.content_ok is False
    assert result.status == "content_mismatch"
    assert not report.ok


def test_content_matches_but_attribute_changed(tmp_path):
    path = tmp_path / "config"
    path.write_bytes(b"expected content")
    backend = FakeImmutableAttributes({str(path): False})

    report = Content(
        [_item(str(path), b"expected content")],
        attribute_reader=backend.read,
    ).validate()

    result = report.results[0]
    assert result.content_ok is True
    assert result.status == "attribute_mismatch"
    assert not report.ok


def test_missing_file_reports_single_missing_row(tmp_path):
    path = tmp_path / "missing"
    backend = FakeImmutableAttributes()

    report = Content(
        [_item(str(path), b"expected content")],
        attribute_reader=backend.read,
    ).validate()

    result = report.results[0]
    assert result.status == "missing"
    assert not result.attribute_ok
    assert result.content_ok is None
    assert "file does not exist" in result.detail


def test_default_missing_file_reports_missing(tmp_path):
    path = tmp_path / "missing"
    report = Content(files=[{
        "file": str(path),
        "expected_attributes": {"immutable": True},
    }]).check_attributes()

    assert report.results[0].status == "missing"
    assert not report.ok


def test_default_attribute_reader_reads_real_inode_flags(tmp_path):
    path = tmp_path / "config"
    path.write_bytes(b"expected content")

    report = Content([{
        "file": str(path),
        "expected_attributes": {"immutable": False},
    }]).check_attributes()

    assert report.ok
    assert report.results[0].actual_attributes["immutable"] is False


def test_symlink_to_mutable_target_is_rejected(tmp_path):
    target = tmp_path / "target"
    link = tmp_path / "config"
    target.write_bytes(b"expected content")
    link.symlink_to(target)
    backend = FakeImmutableAttributes({str(target): False})

    report = Content(
        [_item(str(link), b"expected content")],
        attribute_reader=backend.read,
    ).validate()

    result = report.results[0]
    assert result.is_symlink
    assert result.resolved_path == os.path.realpath(str(link))
    assert result.status == "symlink_target_mutable"
    assert not report.ok


def test_default_fast_path_detects_symlink_target_mutable(tmp_path):
    target = tmp_path / "target"
    link = tmp_path / "config"
    target.write_bytes(b"expected content")
    link.symlink_to(target)

    report = Content([
        _item(str(link), b"expected content"),
    ]).check_attributes()

    result = report.results[0]
    assert result.is_symlink
    assert result.resolved_path == os.path.realpath(str(link))
    assert result.status == "symlink_target_mutable"
    assert not report.ok


def test_repair_locks_symlink_target_without_replacing_link(tmp_path):
    target = tmp_path / "target"
    link = tmp_path / "config"
    target.write_bytes(b"expected content")
    link.symlink_to(target)
    backend = FakeImmutableAttributes({str(target): False})
    content = Content(
        [_item(str(link), b"expected content")],
        attribute_reader=backend.read,
        attribute_writer=backend.write,
    )

    report = content.repair()

    assert link.is_symlink()
    assert backend.write_calls == [(str(target), {"immutable": True})]
    assert report.validation.ok


def test_attribute_check_precedes_content_check(tmp_path, monkeypatch):
    path = tmp_path / "config"
    path.write_bytes(b"expected content")
    events = []
    backend = FakeImmutableAttributes({str(path): True})

    def read_attributes(paths):
        events.append(("attributes", list(paths)))
        return backend.read(paths)

    real_digest_file = content_module.digest_file

    def digest_file(path, algorithm):
        events.append(("content", path))
        return real_digest_file(path, algorithm)

    monkeypatch.setattr(content_module, "digest_file", digest_file)
    Content(
        [_item(str(path), b"expected content")],
        attribute_reader=read_attributes,
    ).validate()

    assert [event[0] for event in events] == ["attributes", "content"]


def test_repair_unlocks_restores_then_locks(tmp_path):
    path = tmp_path / "config"
    path.write_bytes(b"runtime change")
    backend = FakeImmutableAttributes({str(path): True})
    content = Content(
        [_item(str(path), b"expected content")],
        attribute_reader=backend.read,
        attribute_writer=backend.write,
    )

    report = content.repair()

    assert path.read_bytes() == b"expected content"
    assert backend.write_calls == [
        (str(path), {"immutable": False}),
        (str(path), {"immutable": True}),
    ]
    assert report.validation.ok
    assert report.sequence[1:4] == [
        "clear_immutable",
        "restore_content",
        "apply_expected_attributes",
    ]


def test_repair_only_reapplies_attribute_when_content_is_correct(tmp_path):
    path = tmp_path / "config"
    path.write_bytes(b"expected content")
    backend = FakeImmutableAttributes({str(path): False})
    content = Content(
        [_item(str(path), b"expected content")],
        attribute_reader=backend.read,
        attribute_writer=backend.write,
    )

    report = content.repair()

    assert backend.write_calls == [(str(path), {"immutable": True})]
    assert report.validation.ok


def test_repair_with_mode_attribute_restores_content_then_mode(tmp_path):
    path = tmp_path / "config"
    path.write_bytes(b"runtime change")
    os.chmod(str(path), 0o600)
    content = Content([{
        "file": str(path),
        "expected_attributes": {"mode": 0o640},
        "expected_content": b"expected content",
    }])

    report = content.repair()

    assert path.read_bytes() == b"expected content"
    assert stat.S_IMODE(os.stat(str(path)).st_mode) == 0o640
    assert report.validation.ok


def test_repair_recreates_missing_file_before_locking(tmp_path):
    path = tmp_path / "missing"
    backend = FakeImmutableAttributes()
    content = Content(
        [_item(str(path), b"expected content")],
        attribute_reader=backend.read,
        attribute_writer=backend.write,
    )

    report = content.repair()

    assert path.read_bytes() == b"expected content"
    assert backend.write_calls == [(str(path), {"immutable": True})]
    assert report.validation.ok


def test_attribute_only_mode_does_not_hash_content(tmp_path, monkeypatch):
    path = tmp_path / "config"
    path.write_bytes(b"not the configured content")
    backend = FakeImmutableAttributes({str(path): True})

    def fail_digest(*args, **kwargs):
        raise AssertionError("attribute-only validation must not read content")

    monkeypatch.setattr(content_module, "digest_file", fail_digest)
    report = Content(
        [_item(str(path), b"expected content")],
        attribute_reader=backend.read,
    ).check_attributes()

    assert report.ok


def test_rule_structure_compatibility(tmp_path):
    path = tmp_path / "config"
    path.write_bytes(b"expected content")
    digest = "sha256:" + hashlib.sha256(b"expected content").hexdigest()
    rule = {
        "id": "rule",
        "immutable_files": [{
            "filepath": str(path),
            "attributes": ["immutable"],
            "checksum": digest,
        }],
    }

    content = Content.from_rule(
        rule,
        attribute_reader=lambda paths: {
            item: {"immutable": True} for item in paths
        },
    )

    assert len(content) == 1
    assert content.validate().ok


def test_yaml_top_level_list_and_short_aliases(tmp_path):
    path = tmp_path / "config"
    path.write_bytes(b"expected content")
    yaml_path = tmp_path / "immutable.yml"
    yaml_path.write_text(
        "- file: %s\n"
        "  expected_attributes: immutable\n"
        "  expected_content: expected content\n" % path
    )

    content = Content.from_yaml(
        str(yaml_path),
        attribute_reader=lambda paths: {
            item: {"immutable": True} for item in paths
        },
    )

    assert content.check().ok
    assert content.verify().ok


def test_item_derives_digest_from_expected_content(tmp_path):
    item = ContentItem(str(tmp_path / "config"), expected_content=b"expected")
    assert item.expected_digest == (
        "sha256",
        hashlib.sha256(b"expected").hexdigest(),
    )


def test_attributes_are_read_in_one_batch(tmp_path):
    paths = []
    for index in range(3):
        path = tmp_path / ("config-%d" % index)
        path.write_bytes(b"expected")
        paths.append(str(path))
    backend = FakeImmutableAttributes({path: True for path in paths})

    report = Content(
        [_item(path, b"expected") for path in paths],
        attribute_reader=backend.read,
    ).check_attributes()

    assert report.ok
    assert len(backend.read_calls) == 1
    assert sorted(backend.read_calls[0]) == sorted(paths)
