"""Invariant tests for domain separation, depth limits and batch isolation."""

import pytest

from keytree import (
    DEFAULT_POLICY,
    check_depth,
    check_isolation,
    check_label,
    derive_batch,
    derive_child,
    derive_path,
    parse_path,
    validate_path,
)

ROOT = bytes(range(32))
ROOT2 = bytes(range(1, 33))
P = dict(DEFAULT_POLICY)


# --- determinism: same input twice -> same output ---------------------------

def test_child_deterministic():
    assert derive_child(ROOT, "alpha") == derive_child(ROOT, "alpha")
    assert len(derive_child(ROOT, "alpha")) == 32


def test_path_deterministic():
    assert derive_path(ROOT, "a/b/c", P) == derive_path(ROOT, "a/b/c", P)
    assert len(derive_path(ROOT, "a/b/c", P)) == 32


# --- domain separation: distinct paths/parents -> distinct keys --------------

def test_distinct_labels_under_same_parent_differ():
    assert check_isolation(derive_child(ROOT, "alpha"), derive_child(ROOT, "beta"))


def test_same_label_under_distinct_parents_differ():
    assert check_isolation(derive_child(ROOT, "x"), derive_child(ROOT2, "x"))


@pytest.mark.parametrize(
    "p1,p2",
    [
        ("alpha/beta", "alphabeta"),       # segment boundary vs concatenation
        ("alpha/beta", "alpha/beta/gamma"),  # prefix path vs deeper path
        ("a/b", "a/c"),
        ("ab/c", "a/bc"),                  # same chars, different split
        ("a/b/c", "a/b/d"),
        ("Alpha/Beta", "alpha/beta"),      # case folds to same path -> EQUAL
    ],
)
def test_distinct_paths_collision_free(p1, p2):
    k1, k2 = derive_path(ROOT, p1, P), derive_path(ROOT, p2, P)
    if p1.lower() == p2.lower():
        assert k1 == k2
    else:
        assert check_isolation(k1, k2)


def test_case_insensitive_normalization():
    assert derive_path(ROOT, "Tenant/User", P) == derive_path(ROOT, "tenant/user", P)
    assert derive_child(ROOT, "LABEL") == derive_child(ROOT, "label")
    assert parse_path("A/B") == ["a", "b"]


def test_distinct_roots_same_path_differ():
    assert check_isolation(
        derive_path(ROOT, "tenant/x", P), derive_path(ROOT2, "tenant/x", P)
    )


# --- path integrity: no layer skipping ---------------------------------------

@pytest.mark.parametrize("bad", ["", "/", "a//b", "a/", "/a", "a/./b", "a/../b", ".", ".."])
def test_parse_path_rejects_malformed(bad):
    with pytest.raises(ValueError):
        parse_path(bad)
    assert validate_path(bad)


def test_validate_path_ok():
    assert validate_path("tenant/dept/user_1") == []


def test_path_too_long_rejected():
    long_path = "a/" * 128 + "a"
    assert len(long_path) > 256
    with pytest.raises(ValueError):
        parse_path(long_path)


def test_check_label_alphabet_and_length():
    assert check_label("tenant_1", P)
    assert check_label("TENANT-1", P)          # uppercase folds into alphabet
    assert not check_label("tenant!", P)
    assert not check_label("tenant/user", P)
    assert not check_label("", P)
    tight = {**P, "max_label_len": 3}
    assert check_label("abc", tight)
    assert not check_label("abcd", tight)


# --- depth cap ----------------------------------------------------------------

def test_depth_limit_enforced():
    assert check_depth("a/b/c", {**P, "max_depth": 3})
    assert not check_depth("a/b/c/d", {**P, "max_depth": 3})
    with pytest.raises(ValueError):
        derive_path(ROOT, "a/b/c/d", {**P, "max_depth": 3})


def test_zero_depth_rejects_any_path():
    assert not check_depth("a", {**P, "max_depth": 0})
    with pytest.raises(ValueError):
        derive_path(ROOT, "a", {**P, "max_depth": 0})


def test_default_depth_cap():
    ok = "/".join("x" for _ in range(8))
    too_deep = "/".join("x" for _ in range(9))
    assert check_depth(ok, P)
    assert not check_depth(too_deep, P)


# --- batch independence --------------------------------------------------------

def test_batch_each_request_independent():
    requests = [
        {"id": "one", "path": "alpha"},
        {"id": "two", "path": "beta"},
        {"id": "three", "path": "alpha/beta"},
    ]
    result = derive_batch(requests, {**P, "root_key": ROOT})
    assert result["one"] == derive_path(ROOT, "alpha", P)
    assert result["two"] == derive_path(ROOT, "beta", P)
    assert result["three"] == derive_path(ROOT, "alpha/beta", P)
    assert len({result["one"], result["two"], result["three"]}) == 3


def test_batch_per_request_root_override():
    result = derive_batch(
        [
            {"id": "a", "path": "x", "root_key": ROOT},
            {"id": "b", "path": "x", "root_key": ROOT2},
        ],
        P,
    )
    assert check_isolation(result["a"], result["b"])


def test_batch_rejects_duplicate_ids():
    with pytest.raises(ValueError):
        derive_batch(
            [{"id": "a", "path": "x"}, {"id": "a", "path": "y"}],
            {**P, "root_key": ROOT},
        )
