"""Public acceptance tests for the key tree helpers."""

import pytest

from keytree import (
    DEFAULT_POLICY,
    check_label,
    derive_batch,
    derive_child,
    derive_path,
    parse_path,
)

ROOT = bytes(range(32))
POLICY = dict(DEFAULT_POLICY)


def test_public_parse_path_splits_segments():
    assert parse_path("tenant/dept/user") == ["tenant", "dept", "user"]
    with pytest.raises(ValueError):
        parse_path("tenant//user")


def test_public_check_label_rejects_bad_chars():
    assert check_label("tenant_1", POLICY) is True
    assert check_label("tenant!", POLICY) is False
    assert check_label("tenant label", POLICY) is False


def test_public_derive_child_is_label_bound():
    alpha = derive_child(ROOT, "alpha")
    beta = derive_child(ROOT, "beta")

    assert alpha != beta
    assert len(alpha) == 32
    assert alpha == derive_child(ROOT, "alpha")


def test_public_derive_path_disambiguates_segments():
    split = derive_path(ROOT, "alpha/beta", POLICY)
    joined = derive_path(ROOT, "alphabeta", POLICY)

    assert split != joined
    assert split == derive_path(ROOT, "alpha/beta", POLICY)


def test_public_batch_keeps_requests_independent():
    requests = [
        {"id": "one", "path": "alpha"},
        {"id": "two", "path": "beta"},
    ]
    result = derive_batch(requests, {**POLICY, "root_key": ROOT})

    assert result["one"] == derive_path(ROOT, "alpha", POLICY)
    assert result["two"] == derive_path(ROOT, "beta", POLICY)
    assert result["one"] != result["two"]