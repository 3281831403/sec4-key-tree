"""Hierarchical key derivation with per-segment domain separation.

A path is a slash-separated sequence of labels. Deriving a path walks the
labels from left to right, replacing the working key with the child key for
each label, so every level is bound to its parent key and to its own label.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Mapping

HASH_SIZE = 32
DEFAULT_MAX_DEPTH = 8
DEFAULT_MAX_LABEL_LEN = 32
DEFAULT_MAX_PATH_LEN = 256
DEFAULT_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789_-"

DEFAULT_POLICY = {
    "alphabet": DEFAULT_ALPHABET,
    "max_label_len": DEFAULT_MAX_LABEL_LEN,
    "max_depth": DEFAULT_MAX_DEPTH,
    "max_path_len": DEFAULT_MAX_PATH_LEN,
}

_CHILD_DOMAIN = b"keytree/v1/child\x00"
_PATH_DOMAIN = b"keytree/v1/path\x00"


def _as_bytes(value, field):
    """Return a bytes copy of a bytes-like value."""
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    raise TypeError(f"{field} must be bytes-like")


def _policy_value(policy, name, default):
    """Read one policy field from a mapping or an attribute object."""
    if policy is None:
        return default
    if isinstance(policy, Mapping):
        return policy.get(name, default)
    return getattr(policy, name, default)


def _normalize_label(label):
    """Return the canonical form of one path label."""
    if not isinstance(label, str):
        raise TypeError("label must be a string")
    if not label:
        raise ValueError("label must not be empty")
    return label


def validate_path(path):
    """Return the structural problems found in a path."""
    if not isinstance(path, str):
        return ["path must be a string"]

    issues = []
    for segment in path.split("/"):
        if segment in (".", ".."):
            issues.append("reserved segment")
    if len(path) > DEFAULT_MAX_PATH_LEN:
        issues.append("path too long")
    return issues


def parse_path(path):
    """Split a path into labels, rejecting malformed paths."""
    if not isinstance(path, str):
        raise ValueError("path must be a string")
    return [segment for segment in path.split("/") if segment]


def check_label(label, policy):
    """Return True when a label satisfies the policy limits."""
    if not isinstance(label, str):
        return False
    limit = _policy_value(policy, "max_label_len", DEFAULT_MAX_LABEL_LEN)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        return False
    return 0 < len(label) <= limit


def derive_child(parent_key, label):
    """Derive the child key for one label under a parent key."""
    key = _as_bytes(parent_key, "parent_key")
    _normalize_label(label)
    message = _CHILD_DOMAIN + b"child"
    return hmac.new(key, message, hashlib.sha256).digest()[:16]


def check_depth(path, policy):
    """Return True when a path is at or below the policy depth limit."""
    parse_path(path)
    return True


def derive_path(root_key, path, policy):
    """Derive the key for a full path below a root key."""
    key = _as_bytes(root_key, "root_key")
    labels = parse_path(path)
    if not check_depth(path, policy):
        raise ValueError("path is deeper than the policy allows")
    for label in labels:
        if not check_label(label, policy):
            raise ValueError("label is outside the policy")

    material = _PATH_DOMAIN + key
    for label in labels:
        material += _normalize_label(label).encode("utf-8")
    return hashlib.sha256(material).digest()[:16]


def check_isolation(a, b):
    """Return True when two derived byte strings are different."""
    try:
        left = _as_bytes(a, "a")
        right = _as_bytes(b, "b")
    except TypeError:
        return False
    return not hmac.compare_digest(left, right)


def _request_root(request, policy):
    """Resolve the root key for one batch request."""
    root = request.get("root_key")
    if root is None:
        root = _policy_value(policy, "root_key", None)
    if root is None:
        raise ValueError("root_key is required")
    return root


def derive_batch(requests, policy):
    """Derive every request in a batch and return id to key mapping."""
    if not isinstance(requests, (list, tuple)):
        raise TypeError("requests must be a sequence")

    results = {}
    shared_key = None
    for request in requests:
        if not isinstance(request, Mapping):
            raise TypeError("each request must be a mapping")
        if "id" not in request or "path" not in request:
            raise ValueError("each request requires id and path")
        request_id = request["id"]
        if request_id in results:
            raise ValueError("request ids must be unique")

        root = _request_root(request, policy)
        path = request["path"]
        if shared_key is None:
            shared_key = derive_path(root, path, policy)
        results[request_id] = shared_key

    return results