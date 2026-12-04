"""
Runtime validation and repair for content files that must stay immutable.

The public ``Content`` object accepts items in the same mapping style that is
used by rule content (``file``/``path``/``filepath`` plus
``expected_attributes`` and ``expected_digest``).  Validation always reads
file attributes first.  Content digests are only calculated in the second
phase:

    file | expected attribute | expected digest | check result

This keeps attribute-only checks cheap (100,000 files are read in batches)
and makes a changed immutable flag visible even when the file bytes still
match the recorded digest.
"""

from __future__ import absolute_import

import array
import errno
import hashlib
import os
import re
import stat
import subprocess
import tempfile

try:
    import fcntl
except ImportError:  # pragma: no cover - only relevant on non-Linux systems
    fcntl = None

try:
    import yaml
except ImportError:  # pragma: no cover - yaml is an optional import path
    yaml = None


TABLE_HEADERS = (
    "File",
    "Expected attribute",
    "Expected digest",
    "Check result",
)

REPAIR_SEQUENCE = (
    "check_attributes",
    "clear_write_protection",
    "restore_content",
    "apply_expected_attributes",
    "verify_attributes_then_content",
)

FS_IOC_GETFLAGS = 0x80086601
FS_IOC_SETFLAGS = 0x40086602
FS_IMMUTABLE_FL = 0x00000010
FS_APPEND_FL = 0x00000020

_IOCTL_READ_FLAGS = os.O_RDONLY
if hasattr(os, "O_NOFOLLOW"):
    _IOCTL_READ_FLAGS |= os.O_NOFOLLOW
if hasattr(os, "O_CLOEXEC"):
    _IOCTL_READ_FLAGS |= os.O_CLOEXEC

INODE_ATTRIBUTES = {
    "immutable": FS_IMMUTABLE_FL,
    "append_only": FS_APPEND_FL,
}

STAT_ATTRIBUTES = ("mode", "uid", "gid")

_ATTRIBUTE_ALIASES = {
    "i": "immutable",
    "immutable": "immutable",
    "a": "append_only",
    "append-only": "append_only",
    "append_only": "append_only",
    "mode": "mode",
    "perm": "mode",
    "permissions": "mode",
    "uid": "uid",
    "owner": "uid",
    "gid": "gid",
    "group": "gid",
}

_ATTRIBUTE_KEYS = {
    "path": ("file", "path", "filepath", "filename"),
    "attributes": ("expected_attributes", "expected_attribute", "attributes",
                   "attribute", "attrs"),
    "digest": ("expected_digest", "digest", "checksum", "sha256"),
    "content": ("expected_content", "content", "contents"),
    "algorithm": ("digest_algorithm", "algorithm"),
}

_DIGEST_PREFIXES = ("sha256", "sha512", "sha384", "sha224", "sha1", "md5")
_DIGEST_LENGTHS = {
    32: "md5",
    40: "sha1",
    56: "sha224",
    64: "sha256",
    96: "sha384",
    128: "sha512",
}


class ContentConfigurationError(ValueError):
    """Raised when an immutable-content item cannot be interpreted."""


class ContentCheckError(RuntimeError):
    """Raised when a content item cannot be checked."""


def _get_first(mapping, keys, default=None):
    for key in keys:
        if key in mapping:
            return mapping[key]
    return default


def _as_bool(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return bool(value)
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized in ("1", "true", "yes", "on", "i", "a", "immutable",
                          "append-only", "append_only", "+i", "+a"):
            return True
        if normalized in ("0", "false", "no", "off", "not-immutable", "-i", "-a"):
            return False
    raise ContentConfigurationError("Expected a boolean attribute value, got %r" % value)


def _as_mode(value):
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized.startswith("0o"):
            return int(normalized[2:], 8)
        return int(normalized, 8)
    raise ContentConfigurationError("Expected a file mode, got %r" % value)


def _normalize_attributes(value):
    if value is None:
        return {"immutable": True}
    if isinstance(value, (bool, int)) and not isinstance(value, bool):
        raise ContentConfigurationError("Unsupported expected attributes: %r" % value)
    if isinstance(value, bool):
        return {"immutable": value}

    normalized = {}
    if isinstance(value, str):
        tokens = [token for token in re.split(r"[\s,]+", value.strip()) if token]
        for token in tokens:
            if token.startswith("mode=") or token.startswith("perm="):
                key, raw_value = token.split("=", 1)
                normalized["mode"] = _as_mode(raw_value)
                continue
            if token.startswith("uid="):
                normalized["uid"] = int(token.split("=", 1)[1])
                continue
            if token.startswith("gid="):
                normalized["gid"] = int(token.split("=", 1)[1])
                continue
            if token.startswith("-"):
                normalized[_ATTRIBUTE_ALIASES.get(token[1:].lower(), token[1:].lower())] = False
                continue
            token = token.lstrip("+")
            key = _ATTRIBUTE_ALIASES.get(token.lower(), token.lower())
            normalized[key] = True
        return _validate_attribute_names(normalized)

    if isinstance(value, (list, tuple, set)):
        for token in value:
            normalized.update(_normalize_attributes(token))
        return _validate_attribute_names(normalized)

    if isinstance(value, dict):
        for raw_key, raw_value in value.items():
            key = _ATTRIBUTE_ALIASES.get(str(raw_key).strip().lower(),
                                         str(raw_key).strip().lower())
            if key == "mode":
                normalized[key] = _as_mode(raw_value)
            elif key in ("uid", "gid"):
                normalized[key] = int(raw_value)
            elif key in INODE_ATTRIBUTES:
                normalized[key] = _as_bool(raw_value)
            else:
                raise ContentConfigurationError(
                    "Unknown expected attribute %r" % raw_key)
        return _validate_attribute_names(normalized)

    raise ContentConfigurationError("Unsupported expected attributes: %r" % value)


def _validate_attribute_names(attributes):
    for key in attributes:
        if key not in list(INODE_ATTRIBUTES) + list(STAT_ATTRIBUTES):
            raise ContentConfigurationError("Unknown expected attribute %r" % key)
    return attributes


def _parse_digest(value, algorithm=None):
    if value is None:
        return None
    if isinstance(value, dict):
        algorithm = value.get("algorithm", algorithm)
        value = value.get("value", value.get("digest"))
    if value is None:
        return None
    if not isinstance(value, str):
        raise ContentConfigurationError("Expected digest must be a string, got %r" % value)

    value = value.strip()
    if algorithm:
        algorithm = algorithm.strip().lower()
        for separator in (":", "="):
            prefix = algorithm + separator
            if value.lower().startswith(prefix):
                value = value[len(prefix):]
                break
    elif ":" in value:
        prefix, rest = value.split(":", 1)
        if prefix.lower() in _DIGEST_PREFIXES:
            algorithm, value = prefix.lower(), rest
    elif "=" in value:
        prefix, rest = value.split("=", 1)
        if prefix.lower() in _DIGEST_PREFIXES:
            algorithm, value = prefix.lower(), rest

    value = value.strip().lower()
    if not re.match(r"^[0-9a-f]+$", value):
        raise ContentConfigurationError("Invalid digest value %r" % value)
    if algorithm is None:
        algorithm = _DIGEST_LENGTHS.get(len(value), "sha256")
    algorithm = algorithm.lower()
    try:
        hashlib.new(algorithm)
    except ValueError:
        raise ContentConfigurationError(
            "Unsupported digest algorithm %r" % algorithm) from None
    return algorithm, value


def _format_attributes(attributes):
    if not attributes:
        return "-"
    parts = []
    for key in sorted(attributes):
        value = attributes[key]
        if key == "mode":
            value = "0o%o" % value
        elif isinstance(value, bool):
            value = "true" if value else "false"
        parts.append("%s=%s" % (key, value))
    return "; ".join(parts)


def _format_digest(digest):
    if digest is None:
        return "-"
    return "%s:%s" % digest


def _content_to_bytes(content):
    if content is None:
        return None
    if isinstance(content, bytes):
        return content
    if isinstance(content, str):
        return content.encode("utf-8")
    raise ContentConfigurationError("Expected content must be text or bytes")


class ContentItem(object):
    """One immutable file expectation."""

    __slots__ = ("path", "expected_attributes", "expected_digest",
                 "expected_content", "digest_algorithm", "rule_id")

    def __init__(self, path, expected_attributes=None, expected_digest=None,
                 expected_content=None, digest_algorithm=None, rule_id=None):
        if not isinstance(path, str) or not path:
            raise ContentConfigurationError("Content item path must be a non-empty string")
        self.path = path
        self.rule_id = rule_id
        self.expected_attributes = _normalize_attributes(expected_attributes)
        self.expected_content = _content_to_bytes(expected_content)
        self.digest_algorithm = digest_algorithm

        if expected_digest is None and self.expected_content is not None:
            algorithm = (digest_algorithm or "sha256").lower()
            self.expected_digest = (
                algorithm,
                hashlib.new(algorithm, self.expected_content).hexdigest(),
            )
        else:
            self.expected_digest = _parse_digest(expected_digest, digest_algorithm)
            if self.expected_digest is not None and digest_algorithm is None:
                self.digest_algorithm = self.expected_digest[0]

    @classmethod
    def coerce(cls, item, rule_id=None):
        if isinstance(item, cls):
            return item
        if isinstance(item, str):
            return cls(item, rule_id=rule_id)
        if isinstance(item, dict):
            path = _get_first(item, _ATTRIBUTE_KEYS["path"])
            if path is None:
                raise ContentConfigurationError(
                    "Content item is missing one of: %s" %
                    ", ".join(_ATTRIBUTE_KEYS["path"]))
            attributes = _get_first(item, _ATTRIBUTE_KEYS["attributes"], None)
            digest = _get_first(item, _ATTRIBUTE_KEYS["digest"])
            content = _get_first(item, _ATTRIBUTE_KEYS["content"])
            algorithm = _get_first(item, _ATTRIBUTE_KEYS["algorithm"])
            return cls(path, attributes, digest, content, algorithm, rule_id)
        raise ContentConfigurationError("Unsupported content item %r" % item)

    def __repr__(self):
        return "ContentItem(path=%r, attributes=%r, digest=%r)" % (
            self.path,
            self.expected_attributes,
            self.expected_digest,
        )

    @property
    def file(self):
        return self.path


class FileState(object):
    """Resolved filesystem state used by both the attribute and content phases."""

    __slots__ = ("path", "target", "exists", "is_symlink", "stat_result",
                 "error", "target_missing")

    def __init__(self, path):
        self.path = path
        self.target = None
        self.exists = False
        self.is_symlink = False
        self.stat_result = None
        self.error = None
        self.target_missing = False


class ContentResult(object):
    """Result row for one file."""

    __slots__ = ("path", "expected_attributes", "expected_digest", "attribute_ok",
                 "content_ok", "content_checked", "status", "detail", "actual_attributes",
                 "actual_digest", "is_symlink", "resolved_path", "attribute_only")

    def __init__(self, item, state, attribute_ok, attribute_status, attribute_detail,
                 content_ok=None, content_status="content_not_checked",
                 content_detail="", actual_attributes=None, actual_digest=None,
                 attribute_only=False):
        self.path = item.path
        self.expected_attributes = item.expected_attributes
        self.expected_digest = item.expected_digest
        self.attribute_ok = attribute_ok
        self.content_ok = content_ok
        self.content_checked = content_ok is not None
        self.status = self._status(attribute_ok, attribute_status, content_ok,
                                   content_status, attribute_only)
        if attribute_detail and content_detail:
            self.detail = attribute_detail + "; " + content_detail
        else:
            self.detail = attribute_detail or content_detail
        self.actual_attributes = actual_attributes or {}
        self.actual_digest = actual_digest
        self.is_symlink = state.is_symlink
        self.resolved_path = state.target

    @staticmethod
    def _status(attribute_ok, attribute_status, content_ok, content_status,
                attribute_only):
        if attribute_status in ("missing", "symlink_target_missing"):
            return attribute_status
        if attribute_status in ("attribute_error", "attribute_mismatch",
                                "symlink_target_mutable"):
            return attribute_status
        if attribute_only:
            return "ok"
        if content_status in ("content_error", "content_mismatch"):
            return content_status
        if content_ok is None:
            return "content_not_checked"
        return "ok"

    @property
    def ok(self):
        return self.status == "ok"

    @property
    def check_result(self):
        labels = {
            "ok": "OK",
            "missing": "FAIL - file missing",
            "symlink_target_missing": "FAIL - symlink target missing",
            "attribute_error": "FAIL - attribute check error",
            "attribute_mismatch": "FAIL - attribute mismatch",
            "symlink_target_mutable": "FAIL - symlink target mutable",
            "content_error": "FAIL - content check error",
            "content_mismatch": "FAIL - content mismatch",
            "content_not_checked": "FAIL - content not checked",
        }
        label = labels.get(self.status, self.status)
        return "%s (%s)" % (label, self.detail) if self.detail else label

    @property
    def table_row(self):
        return (
            self.path,
            _format_attributes(self.expected_attributes),
            _format_digest(self.expected_digest),
            self.check_result,
        )

    @property
    def file(self):
        return self.path


class ContentReport(object):
    """Validation report containing the required four-column table."""

    headers = TABLE_HEADERS

    def __init__(self, results, attribute_only=False):
        self.results = list(results)
        self.attribute_only = attribute_only

    @property
    def ok(self):
        return all(result.ok for result in self.results)

    @property
    def table(self):
        return [self.headers] + [result.table_row for result in self.results]

    @property
    def rows(self):
        return [result.table_row for result in self.results]

    def as_dicts(self):
        return [
            {
                "file": result.path,
                "expected_attribute": _format_attributes(result.expected_attributes),
                "expected_digest": _format_digest(result.expected_digest),
                "check_result": result.check_result,
                "status": result.status,
            }
            for result in self.results
        ]

    def __iter__(self):
        return iter(self.results)

    def __len__(self):
        return len(self.results)

    def to_markdown(self):
        lines = [
            "| " + " | ".join(self.headers) + " |",
            "| " + " | ".join("---" for _ in self.headers) + " |",
        ]
        for row in self.rows:
            values = [str(value).replace("\n", " ") for value in row]
            lines.append("| " + " | ".join(values) + " |")
        return "\n".join(lines)

    to_table = to_markdown

    def __str__(self):
        return self.to_markdown()


class RepairAction(object):
    """One step executed by ``Content.repair``."""

    __slots__ = ("path", "action", "ok", "detail")

    def __init__(self, path, action, ok=True, detail=""):
        self.path = path
        self.action = action
        self.ok = ok
        self.detail = detail

    def __repr__(self):
        return "RepairAction(path=%r, action=%r, ok=%r)" % (
            self.path, self.action, self.ok)


class RepairReport(object):
    """Ordered repair actions and the validation performed afterwards."""

    def __init__(self, actions, validation=None):
        self.actions = list(actions)
        self.validation = validation

    @property
    def ok(self):
        return all(action.ok for action in self.actions) and (
            self.validation is None or self.validation.ok)

    @property
    def sequence(self):
        return [action.action for action in self.actions]


def _resolve_file(path):
    state = FileState(path)
    try:
        lstat_result = os.lstat(path)
    except OSError as exc:
        if exc.errno in (errno.ENOENT, errno.ENOTDIR):
            state.target = path
        else:
            state.error = os.strerror(exc.errno)
            state.target = path
        return state

    state.is_symlink = stat.S_ISLNK(lstat_result.st_mode)
    if state.is_symlink:
        state.target = os.path.realpath(path)
        try:
            state.stat_result = os.stat(state.target)
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ENOTDIR):
                state.target_missing = True
            else:
                state.error = os.strerror(exc.errno)
            return state
    else:
        state.target = path
        state.stat_result = lstat_result

    state.exists = True
    return state


def _read_inode_state(path):
    """
    Read inode flags without a separate lstat when ioctl is available.

    ``O_NOFOLLOW`` makes a symlink produce ``ELOOP``, so only symlinks need
    an extra resolution step.  Regular files need one open and one ioctl.
    """
    state = FileState(path)
    state.target = path
    try:
        flags = _ioctl_get_flags(path)
    except OSError as exc:
        if _unsupported_ioctl(exc):
            raise
        if exc.errno == errno.ELOOP:
            state.is_symlink = True
            state.target = os.path.realpath(path)
            try:
                flags = _ioctl_get_flags(state.target)
            except OSError as target_exc:
                if target_exc.errno in (errno.ENOENT, errno.ENOTDIR):
                    state.target_missing = True
                else:
                    state.error = os.strerror(target_exc.errno)
                return state, {"_error": state.error or "symlink target missing"}
        elif exc.errno in (errno.ENOENT, errno.ENOTDIR):
            return state, {}
        else:
            state.error = os.strerror(exc.errno)
            return state, {"_error": state.error}
    state.exists = True
    return state, _flags_to_attributes(flags)


def _stats_to_attributes(stat_result):
    return {
        "mode": stat.S_IMODE(stat_result.st_mode),
        "uid": stat_result.st_uid,
        "gid": stat_result.st_gid,
    }


def _flags_to_attributes(flags):
    return {
        "immutable": bool(flags & FS_IMMUTABLE_FL),
        "append_only": bool(flags & FS_APPEND_FL),
    }


def _ioctl_get_flags(path):
    if fcntl is None:
        raise OSError(errno.ENOTTY, "fcntl is unavailable")
    fd = os.open(path, _IOCTL_READ_FLAGS)
    try:
        flags = array.array("l", [0])
        fcntl.ioctl(fd, FS_IOC_GETFLAGS, flags, True)
        return int(flags[0])
    finally:
        os.close(fd)


def _ioctl_set_flags(path, flags):
    if fcntl is None:
        raise OSError(errno.ENOTTY, "fcntl is unavailable")
    fd = os.open(path, _IOCTL_READ_FLAGS)
    try:
        flag_buffer = array.array("l", [flags])
        fcntl.ioctl(fd, FS_IOC_SETFLAGS, flag_buffer, True)
    finally:
        os.close(fd)


def _unsupported_ioctl(exc):
    return exc.errno in (errno.ENOTTY, errno.EOPNOTSUPP, errno.ENOSYS,
                         errno.EINVAL)


def _read_flags_with_ioctl(paths):
    if fcntl is None or not paths:
        return None
    try:
        _ioctl_get_flags(paths[0])
    except OSError as exc:
        if _unsupported_ioctl(exc):
            return None
        # A permission problem on the probe must not disable the ioctl path.

    attributes = {}
    for path in paths:
        try:
            attributes[path] = _flags_to_attributes(_ioctl_get_flags(path))
        except OSError as exc:
            attributes[path] = {"_error": os.strerror(exc.errno)}
    return attributes


def _parse_lsattr_token(token):
    attributes = {"immutable": False, "append_only": False}
    if b"i" in token:
        attributes["immutable"] = True
    if b"a" in token:
        attributes["append_only"] = True
    return attributes


def _read_flags_with_lsattr(paths):
    attributes = {}
    if not paths:
        return attributes

    chunk_limit = 256 * 1024
    chunks = []
    current = []
    current_size = 0
    for path in paths:
        path_size = len(os.fsencode(path)) + 1
        if current and current_size + path_size > chunk_limit:
            chunks.append(current)
            current = []
            current_size = 0
        current.append(path)
        current_size += path_size
    if current:
        chunks.append(current)

    for chunk in chunks:
        try:
            completed = subprocess.run(
                ["lsattr", "-d", "--"] + chunk,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
        except OSError:
            for path in chunk:
                attributes[path] = {"_error": "lsattr is unavailable"}
            continue

        for line in completed.stdout.splitlines():
            if not line or b" " not in line:
                continue
            token, raw_path = line.split(b" ", 1)
            path = os.fsdecode(raw_path)
            attributes[path] = _parse_lsattr_token(token)

        for path in chunk:
            if path not in attributes:
                attributes[path] = {"_error": "lsattr could not read attributes"}
    return attributes


def _read_inode_attributes(paths):
    paths = [path for path in paths if path]
    if not paths:
        return {}
    attributes = _read_flags_with_ioctl(paths)
    if attributes is None:
        attributes = _read_flags_with_lsattr(paths)
    return attributes


def read_attributes(paths, read_inode_flags=True, stat_results=None):
    """
    Read stat and inode attributes for ``paths``.

    ``read_inode_flags`` can be disabled when only mode/owner attributes are
    requested, which keeps pure metadata checks independent of ``lsattr`` or
    ``FS_IOC_GETFLAGS`` support.
    """
    attributes = {}
    stat_results = stat_results or {}
    inode_attributes = _read_inode_attributes(paths) if read_inode_flags else {}
    for path in paths:
        try:
            stat_result = stat_results.get(path)
            if stat_result is None:
                stat_result = os.stat(path)
        except OSError as exc:
            attributes[path] = {"_error": os.strerror(exc.errno)}
            continue
        values = _stats_to_attributes(stat_result)
        values.update(inode_attributes.get(path, {}))
        attributes[path] = values
    return attributes


def _check_attributes(expected, actual):
    if "_error" in actual:
        return False, "attribute_error", actual["_error"]
    mismatches = []
    for key, expected_value in expected.items():
        if key not in actual:
            mismatches.append("%s is unavailable" % key)
            continue
        actual_value = actual[key]
        if actual_value != expected_value:
            if isinstance(expected_value, bool):
                mismatches.append("%s expected %s, got %s" % (
                    key, "true" if expected_value else "false",
                    "true" if actual_value else "false"))
            elif key == "mode":
                mismatches.append("%s expected 0o%o, got 0o%o" % (
                    key, expected_value, actual_value))
            else:
                mismatches.append("%s expected %s, got %s" % (
                    key, expected_value, actual_value))
    if mismatches:
        return False, "attribute_mismatch", "; ".join(mismatches)
    return True, "ok", ""


def digest_file(path, algorithm="sha256"):
    digest = hashlib.new(algorithm)
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_CLOEXEC"):
        flags |= os.O_CLOEXEC
    fd = os.open(path, flags)
    try:
        while True:
            chunk = os.read(fd, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    finally:
        os.close(fd)
    return digest.hexdigest()


def _iter_items(items):
    if isinstance(items, dict) and "files" in items:
        items = items["files"]
    if isinstance(items, (ContentItem, str, dict)):
        return [ContentItem.coerce(items)]
    return [ContentItem.coerce(item) for item in items]


class Content(object):
    """
    A collection of immutable file expectations.

    ``attribute_reader`` may be supplied for tests or alternate backends.  It
    receives a list of resolved paths and returns a mapping from path to an
    attribute dictionary.  ``attribute_writer`` receives ``(path, desired,
    current)`` and is used by repair.
    """

    def __init__(self, items=None, attribute_reader=None, attribute_writer=None,
                 files=None, specs=None):
        if files is not None:
            items = files
        if specs is not None:
            items = specs
        self.items = _iter_items(items or [])
        self.attribute_reader = attribute_reader
        self.attribute_writer = attribute_writer
        self._only_inode_attributes = all(
            set(item.expected_attributes).issubset(INODE_ATTRIBUTES)
            for item in self.items
        )

    def __iter__(self):
        return iter(self.items)

    def __len__(self):
        return len(self.items)

    @classmethod
    def from_rule(cls, rule, **kwargs):
        """Build from a rule mapping or object using existing rule-style keys."""
        if isinstance(rule, (list, tuple)):
            return cls(rule, **kwargs)
        if isinstance(rule, dict):
            data = rule
        else:
            data = getattr(rule, "__dict__", {})

        items = None
        for key in ("immutable_content", "immutable_files", "content_files",
                    "content_items"):
            if key in data:
                items = data[key]
                break
        if items is None and any(key in data for key in _ATTRIBUTE_KEYS["path"]):
            items = [data]
        if items is None and hasattr(rule, "content"):
            items = rule.content
        if items is None:
            raise ContentConfigurationError(
                "Rule does not define immutable_content or a file expectation")
        if isinstance(items, dict) and "files" in items:
            items = items["files"]
        return cls(items, **kwargs)

    @classmethod
    def from_yaml(cls, path, **kwargs):
        if yaml is None:
            raise ContentCheckError("PyYAML is required to load immutable content")
        with open(path, "r") as stream:
            data = yaml.safe_load(stream)
        return cls.from_rule(data, **kwargs)

    @classmethod
    def from_rule_dir(cls, rule_dir, **kwargs):
        for filename in ("immutable.yml", "immutable_content.yml", "rule.yml"):
            candidate = os.path.join(rule_dir, filename)
            if os.path.exists(candidate):
                try:
                    return cls.from_yaml(candidate, **kwargs)
                except ContentConfigurationError:
                    continue
        raise ContentConfigurationError("No immutable content definition in %s" % rule_dir)

    def _resolve(self):
        return [_resolve_file(item.path) for item in self.items]

    def _read_all_attributes(self, states):
        if self.attribute_reader is not None:
            paths = [state.target for state in states if state.exists]
            return self.attribute_reader(paths)

        need_inode_flags = any(
            key in item.expected_attributes
            for item in self.items
            for key in INODE_ATTRIBUTES
        )
        paths = [state.target for state in states if state.exists]
        stat_results = {
            state.target: state.stat_result
            for state in states
            if state.exists
        }
        return read_attributes(
            paths,
            read_inode_flags=need_inode_flags,
            stat_results=stat_results,
        )

    def _uses_only_inode_attributes(self):
        return self._only_inode_attributes

    def _read_inode_only_attributes(self, states):
        paths = [state.target for state in states if state.exists]
        return _read_inode_attributes(paths)

    def _read_inode_only_state(self):
        if fcntl is None:
            states = self._resolve()
            return states, self._read_inode_only_attributes(states)

        states = []
        attributes = {}
        for item in self.items:
            try:
                state, values = _read_inode_state(item.path)
            except OSError:
                states = self._resolve()
                return states, self._read_inode_only_attributes(states)
            states.append(state)
            attributes[state.target] = values
        return states, attributes

    def check_attributes(self):
        """Check attributes only; no file content is read."""
        return self.validate(attribute_only=True)

    def validate(self, attribute_only=False):
        """Validate attributes first, then content digests."""
        if (attribute_only and self.attribute_reader is None
                and self._uses_only_inode_attributes()):
            states, all_attributes = self._read_inode_only_state()
        else:
            states = self._resolve()
            all_attributes = self._read_all_attributes(states)

        results = []
        for item, state in zip(self.items, states):
            actual_attributes = all_attributes.get(state.target, {}) if state.exists else {}
            if not state.exists:
                if state.target_missing:
                    attribute_ok, attribute_status = False, "symlink_target_missing"
                    detail = "symlink target %s does not exist" % state.target
                else:
                    attribute_ok, attribute_status = False, "missing"
                    detail = state.error or "file does not exist"
            else:
                attribute_ok, attribute_status, detail = _check_attributes(
                    item.expected_attributes, actual_attributes)
                if (not attribute_ok and state.is_symlink
                        and item.expected_attributes.get("immutable") is True
                        and actual_attributes.get("immutable") is False):
                    attribute_status = "symlink_target_mutable"

            content_ok = None
            content_status = "content_not_checked"
            content_detail = ""
            actual_digest = None
            if not attribute_only:
                if item.expected_digest is None:
                    content_status = "content_not_checked"
                    content_detail = "expected digest is not configured"
                elif not state.exists:
                    content_status = "content_not_checked"
                    content_detail = "content cannot be read"
                else:
                    try:
                        actual_digest = digest_file(
                            state.target, item.expected_digest[0])
                        content_ok = actual_digest == item.expected_digest[1]
                        content_status = "ok" if content_ok else "content_mismatch"
                        if not content_ok:
                            content_detail = "%s digest expected %s, got %s" % (
                                item.expected_digest[0],
                                item.expected_digest[1],
                                actual_digest,
                            )
                    except OSError as exc:
                        content_ok = False
                        content_status = "content_error"
                        content_detail = os.strerror(exc.errno)

            results.append(ContentResult(
                item, state, attribute_ok, attribute_status, detail,
                content_ok, content_status, content_detail,
                actual_attributes, actual_digest, attribute_only,
            ))
        return ContentReport(results, attribute_only=attribute_only)

    def check(self, attribute_only=False):
        """Alias for ``validate``."""
        return self.validate(attribute_only=attribute_only)

    verify = check

    def _write_inode_attributes(self, path, desired):
        try:
            current_flags = _ioctl_get_flags(path)
        except OSError as exc:
            if not _unsupported_ioctl(exc):
                raise
            return self._chattr(path, desired)

        flags = current_flags
        for key, flag in INODE_ATTRIBUTES.items():
            if key not in desired:
                continue
            if desired[key]:
                flags |= flag
            else:
                flags &= ~flag
        if flags == current_flags:
            return
        try:
            _ioctl_set_flags(path, flags)
        except OSError as exc:
            if not _unsupported_ioctl(exc):
                raise
            self._chattr(path, desired)

    @staticmethod
    def _chattr(path, desired):
        command = ["chattr"]
        for key, flag in (("immutable", "i"), ("append_only", "a")):
            if key not in desired:
                continue
            command.append(("+%s" if desired[key] else "-%s") % flag)
        command.extend(["--", path])
        completed = subprocess.run(command, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, check=False)
        if completed.returncode != 0:
            error = completed.stderr.decode("utf-8", "replace").strip()
            raise ContentCheckError(error or "chattr failed")

    def _apply_attributes(self, path, desired, current):
        if self.attribute_writer is not None:
            self.attribute_writer(path, desired, current)
            return
        if "mode" in desired:
            os.chmod(path, desired["mode"])
        if "uid" in desired or "gid" in desired:
            os.chown(
                path,
                desired.get("uid", current.get("uid", -1)),
                desired.get("gid", current.get("gid", -1)),
            )
        inode_desired = {
            key: value for key, value in desired.items() if key in INODE_ATTRIBUTES
        }
        if inode_desired:
            self._write_inode_attributes(path, inode_desired)

    def _clear_write_protection(self, path, current, actions):
        desired = {}
        if current.get("immutable"):
            desired["immutable"] = False
            actions.append(RepairAction(path, "clear_immutable"))
        if current.get("append_only"):
            desired["append_only"] = False
            actions.append(RepairAction(path, "clear_append_only"))
        if desired:
            self._apply_attributes(path, desired, current)

    def _restore_content(self, item, state):
        content = item.expected_content
        if content is None:
            raise ContentCheckError(
                "Cannot restore %s without expected_content" % item.path)
        target = state.target or item.path
        parent = os.path.dirname(target) or "."
        fd, temp_path = tempfile.mkstemp(prefix=".immutable-content-", dir=parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())

            if state.stat_result is not None:
                os.chmod(temp_path, stat.S_IMODE(state.stat_result.st_mode))
                try:
                    os.chown(temp_path, state.stat_result.st_uid,
                             state.stat_result.st_gid)
                except OSError:
                    pass
            else:
                os.chmod(temp_path, item.expected_attributes.get("mode", 0o600))
            os.replace(temp_path, target)
            temp_path = None
        finally:
            if temp_path is not None:
                try:
                    os.unlink(temp_path)
                except OSError:
                    pass

    def repair(self):
        """
        Repair in the safety order defined by ``REPAIR_SEQUENCE``.

        An immutable file is unlocked before its bytes are replaced, and the
        expected immutable flag is applied only after the content is restored.
        The final validation repeats attribute checking before content hashing.
        """
        initial = self.validate()
        actions = [RepairAction(item.path, "check_attributes")
                   for item in self.items]
        states = self._resolve()
        all_attributes = self._read_all_attributes(states)

        for item, state, result in zip(self.items, states, initial.results):
            if result.ok:
                continue
            target = state.target or item.path
            current = all_attributes.get(target, {})
            content_needs_restore = not state.exists or result.content_ok is False

            if content_needs_restore:
                if state.exists:
                    self._clear_write_protection(target, current, actions)
                try:
                    self._restore_content(item, state)
                    actions.append(RepairAction(
                        item.path,
                        "create_file" if not state.exists else "restore_content",
                    ))
                except (OSError, ContentCheckError) as exc:
                    actions.append(RepairAction(
                        item.path, "restore_content", False,
                        str(exc),
                    ))
                    continue

            try:
                self._apply_attributes(
                    target, item.expected_attributes, current)
                actions.append(RepairAction(item.path, "apply_expected_attributes"))
            except (OSError, ContentCheckError) as exc:
                actions.append(RepairAction(
                    item.path, "apply_expected_attributes", False,
                    str(exc),
                ))

        actions.append(RepairAction("", "verify_attributes_then_content"))
        validation = self.validate()
        return RepairReport(actions, validation)

    fix = repair


ContentValidator = Content
ImmutableContentValidator = Content


def validate_immutable_content(items, **kwargs):
    """Convenience wrapper for attribute-first validation."""
    return Content(items, **kwargs).validate()


def check_immutable_content_attributes(items, **kwargs):
    """Convenience wrapper for the fast attribute-only phase."""
    return Content(items, **kwargs).check_attributes()


def repair_immutable_content(items, **kwargs):
    """Convenience wrapper for ordered repair and final verification."""
    return Content(items, **kwargs).repair()
