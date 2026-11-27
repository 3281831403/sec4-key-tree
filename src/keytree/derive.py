"""Hierarchical key derivation with per-segment domain separation.

A path is a slash-separated sequence of labels. Deriving a path walks the
labels from left to right, replacing the working key with the child key for
each label, so every level is bound to its parent key and to its own label.

Security properties enforced here:

* Each derivation step is domain separated (``keytree/v1/child``) and binds
  both the parent key (HMAC key) and the exact, length-framed label, so two
  different labels under one parent never collide and concatenations of
  labels cannot be confused with segment boundaries.
* Different parent keys feed different HMAC keys, so the same label under two
  parents yields independent child keys.
* Derivation is a pure function of (parent key, label), so identical inputs
  always reproduce identical outputs.
* Paths reject empty segments and ``.`` / ``..`` segments, so a label cannot
  traverse or skip levels, and depth is bounded by policy.
* Every batch request is derived independently from its own root key/path.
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

# Domain separator for a single child-key derivation. The trailing NUL marks
# the end of the domain so that label bytes can never be confused with it.
_CHILD_DOMAIN = b"keytree/v1/child\x00"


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
    """Return the canonical (lowercase) form of one path label."""
    if not isinstance(label, str):
        raise TypeError("label must be a string")
    if not label:
        raise ValueError("label must not be empty")
    return label.lower()


def validate_path(path):
    """Return the structural problems found in a path.

    A valid path is a non-empty string of slash-separated, non-empty labels
    with no ``.`` or ``..`` segments and no more than ``max_path_len`` chars.
    """
    if not isinstance(path, str):
        return ["path must be a string"]

    issues = []
    if len(path) > DEFAULT_MAX_PATH_LEN:
        issues.append("path too long")
    if not path:
        issues.append("path must not be empty")
        return issues

    for segment in path.split("/"):
        if segment == "":
            issues.append("path must not contain empty segments")
        elif segment in (".", ".."):
            issues.append("reserved segment")
    return issues


def parse_path(path):
    """Split a path into normalized labels, rejecting malformed paths."""
    issues = validate_path(path)
    if issues:
        raise ValueError(issues[0])
    return [_normalize_label(segment) for segment in path.split("/")]


def check_label(label, policy):
    """Return True when a label satisfies the alphabet and length policy."""
    if not isinstance(label, str) or not label:
        return False

    limit = _policy_value(policy, "max_label_len", DEFAULT_MAX_LABEL_LEN)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        return False

    normalized = label.lower()
    if len(normalized) > limit:
        return False

    alphabet = _policy_value(policy, "alphabet", DEFAULT_ALPHABET)
    if not isinstance(alphabet, str) or not alphabet:
        return False
    allowed = set(alphabet)
    return all(char in allowed for char in normalized)


def derive_child(parent_key, label):
    """Derive the child key for one label under a parent key.

    The parent key is the HMAC key and the message is the child domain
    separator followed by the length-framed, lowercased label. Length framing
    guarantees that distinct label sequences serialize distinctly.
    """
    key = _as_bytes(parent_key, "parent_key")
    if not key:
        raise ValueError("parent_key must not be empty")
    normalized = _normalize_label(label)
    label_bytes = normalized.encode("utf-8")
    message = (
        _CHILD_DOMAIN
        + len(label_bytes).to_bytes(2, "big")
        + label_bytes
    )
    return hmac.new(key, message, hashlib.sha256).digest()


def check_depth(path, policy):
    """Return True when a path is at or below the policy depth limit."""
    try:
        labels = parse_path(path)
    except (ValueError, TypeError):
        return False

    limit = _policy_value(policy, "max_depth", DEFAULT_MAX_DEPTH)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        return False
    return len(labels) <= limit


def derive_path(root_key, path, policy):
    """Derive the key for a full path below a root key.

    Each label is derived as a child of the key produced by the previous
    label, so every segment is individually domain separated and bound to its
    parent key; no level can be skipped or confused with another.
    """
    key = _as_bytes(root_key, "root_key")
    if not key:
        raise ValueError("root_key must not be empty")
    labels = parse_path(path)

    if not check_depth(path, policy):
        raise ValueError("path is deeper than the policy allows")
    for label in labels:
        if not check_label(label, policy):
            raise ValueError("label is outside the policy")
        key = derive_child(key, label)
    return key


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
    """Derive every request in a batch and return an id to key mapping.

    Each request is derived independently from its own root key and path; no
    state is shared between requests.
    """
    if not isinstance(requests, (list, tuple)):
        raise TypeError("requests must be a sequence")

    results = {}
    for request in requests:
        if not isinstance(request, Mapping):
            raise TypeError("each request must be a mapping")
        if "id" not in request or "path" not in request:
            raise ValueError("each request requires id and path")
        request_id = request["id"]
        if request_id in results:
            raise ValueError("request ids must be unique")

        root = _request_root(request, policy)
        results[request_id] = derive_path(root, request["path"], policy)

    return results
