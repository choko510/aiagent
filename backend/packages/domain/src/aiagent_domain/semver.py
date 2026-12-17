"""Pure-Python SemVer 2.0.0 parser, comparator, and range matcher.

1:1 parity with Rust ``client-ui-model/src/semver.rs`` and ADR-044 (zero external
dependencies). Supports:
- Strict SemVer 2.0.0 parsing (no leading ``v``, no leading zeros on numeric
  version or numeric prerelease identifiers, optional ``-prerelease`` and
  ``+build`` metadata).
- Exact SemVer 2.0.0 precedence comparison (build metadata ignored in ordering).
- Range requirements with ``^``, ``~``, ``>=``, ``<=``, ``>``, ``<``, ``=``,
  ``==``, ``*``, and comma-separated AND clauses.
- Legacy 0064 non-SemVer version detection (``is_legacy_v1_version``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_IDENT_RE = re.compile(r"^[0-9A-Za-z-]+$")
_NUMERIC_RE = re.compile(r"^[0-9]+$")
_LEGACY_SAFE_RE = re.compile(r"^[A-Za-z0-9._:/+-]{1,64}$")

MAX_SEMVER_LEN = 256
MAX_REQ_CLAUSES = 16


class SemVerError(ValueError):
    """Raised when a SemVer version or version requirement string is invalid."""


def _parse_nonneg_int_no_leading_zero(token: str, label: str) -> int:
    if not token or not _NUMERIC_RE.fullmatch(token):
        raise SemVerError(f"invalid {label} component: {token!r}")
    if len(token) > 1 and token[0] == "0":
        raise SemVerError(f"leading zero forbidden in {label}: {token!r}")
    val = int(token)
    if val > (1 << 64) - 1:
        raise SemVerError(f"{label} overflows u64: {token!r}")
    return val


@dataclass(frozen=True, slots=True)
class SemVer:
    """Immutable SemVer 2.0.0 version."""

    major: int
    minor: int
    patch: int
    prerelease: tuple[str, ...] = ()
    build: tuple[str, ...] = ()

    def __str__(self) -> str:
        base = f"{self.major}.{self.minor}.{self.patch}"
        if self.prerelease:
            base += "-" + ".".join(self.prerelease)
        if self.build:
            base += "+" + ".".join(self.build)
        return base

    def is_prerelease(self) -> bool:
        return bool(self.prerelease)

    def precedence_eq(self, other: SemVer) -> bool:
        return compare_semver(self, other) == 0

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return compare_semver(self, other) < 0

    def __le__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return compare_semver(self, other) <= 0

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return compare_semver(self, other) > 0

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return compare_semver(self, other) >= 0


def parse_semver(raw: str) -> SemVer:
    """Parse a strict SemVer 2.0.0 string.

    Raises:
        SemVerError: if ``raw`` does not conform strictly to SemVer 2.0.0.
    """
    if not isinstance(raw, str) or not raw or len(raw) > MAX_SEMVER_LEN:
        raise SemVerError(f"invalid SemVer string: {raw!r}")
    if raw != raw.strip():
        raise SemVerError(f"leading/trailing whitespace forbidden in SemVer: {raw!r}")

    # Split build metadata (+) first
    build_parts: tuple[str, ...] = ()
    if "+" in raw:
        main_and_pre, build_str = raw.split("+", 1)
        if not build_str:
            raise SemVerError("empty build metadata after '+'")
        raw_build = build_str.split(".")
        for ident in raw_build:
            if not ident or not _IDENT_RE.fullmatch(ident):
                raise SemVerError(f"invalid build metadata identifier: {ident!r}")
        build_parts = tuple(raw_build)
    else:
        main_and_pre = raw

    # Split prerelease (-) next
    pre_parts: tuple[str, ...] = ()
    if "-" in main_and_pre:
        core_str, pre_str = main_and_pre.split("-", 1)
        if not pre_str:
            raise SemVerError("empty prerelease after '-'")
        raw_pre = pre_str.split(".")
        for ident in raw_pre:
            if not ident or not _IDENT_RE.fullmatch(ident):
                raise SemVerError(f"invalid prerelease identifier: {ident!r}")
            if _NUMERIC_RE.fullmatch(ident) and len(ident) > 1 and ident[0] == "0":
                raise SemVerError(f"leading zero forbidden in numeric prerelease identifier: {ident!r}")
        pre_parts = tuple(raw_pre)
    else:
        core_str = main_and_pre

    core_parts = core_str.split(".")
    if len(core_parts) != 3:
        raise SemVerError(f"SemVer core must have exactly 3 numeric parts: {raw!r}")

    major = _parse_nonneg_int_no_leading_zero(core_parts[0], "major")
    minor = _parse_nonneg_int_no_leading_zero(core_parts[1], "minor")
    patch = _parse_nonneg_int_no_leading_zero(core_parts[2], "patch")

    return SemVer(major=major, minor=minor, patch=patch, prerelease=pre_parts, build=build_parts)


def compare_semver(a: SemVer | str, b: SemVer | str) -> int:
    """Compare two SemVer 2.0.0 versions per Section 11 precedence rules.

    Returns ``-1`` if ``a < b``, ``0`` if ``a == b`` (ignoring build metadata),
    and ``1`` if ``a > b``.
    """
    va = parse_semver(a) if isinstance(a, str) else a
    vb = parse_semver(b) if isinstance(b, str) else b

    for x, y in ((va.major, vb.major), (va.minor, vb.minor), (va.patch, vb.patch)):
        if x < y:
            return -1
        if x > y:
            return 1

    # No prerelease has higher precedence than prerelease
    if not va.prerelease and not vb.prerelease:
        return 0
    if not va.prerelease:
        return 1
    if not vb.prerelease:
        return -1

    for id_a, id_b in zip(va.prerelease, vb.prerelease, strict=False):
        num_a = bool(_NUMERIC_RE.fullmatch(id_a))
        num_b = bool(_NUMERIC_RE.fullmatch(id_b))
        if num_a and num_b:
            ia, ib = int(id_a), int(id_b)
            if ia < ib:
                return -1
            if ia > ib:
                return 1
        elif num_a and not num_b:
            return -1
        elif not num_a and num_b:
            return 1
        else:
            if id_a < id_b:
                return -1
            if id_a > id_b:
                return 1

    if len(va.prerelease) < len(vb.prerelease):
        return -1
    if len(va.prerelease) > len(vb.prerelease):
        return 1
    return 0


@dataclass(frozen=True, slots=True)
class _Comparator:
    op: str
    major: int
    minor: int | None
    patch: int | None
    prerelease: tuple[str, ...] = ()

    def as_lower_bound(self) -> SemVer:
        return SemVer(
            major=self.major,
            minor=self.minor or 0,
            patch=self.patch or 0,
            prerelease=self.prerelease,
        )

    def matches_core(self, v: SemVer) -> bool:
        if self.op == "*":
            return True

        lb = self.as_lower_bound()

        if self.op == "=":
            if self.minor is None:
                return v.major == self.major
            if self.patch is None:
                return v.major == self.major and v.minor == self.minor
            return compare_semver(v, lb) == 0

        if self.op == ">":
            if self.minor is None:
                return v.major > self.major
            if self.patch is None:
                return (v.major, v.minor) > (self.major, self.minor)
            return compare_semver(v, lb) > 0

        if self.op == ">=":
            return compare_semver(v, lb) >= 0

        if self.op == "<":
            return compare_semver(v, lb) < 0

        if self.op == "<=":
            if self.minor is None:
                return v.major <= self.major
            if self.patch is None:
                return (v.major, v.minor) <= (self.major, self.minor)
            return compare_semver(v, lb) <= 0

        if self.op == "^":
            if compare_semver(v, lb) < 0:
                return False
            if self.major > 0:
                upper = SemVer(self.major + 1, 0, 0)
            elif self.minor is None:
                upper = SemVer(1, 0, 0)
            elif self.minor > 0:
                upper = SemVer(0, self.minor + 1, 0)
            elif self.patch is None:
                upper = SemVer(0, 1, 0)
            else:
                upper = SemVer(0, 0, self.patch + 1)
            return compare_semver(v, upper) < 0

        if self.op == "~":
            if compare_semver(v, lb) < 0:
                return False
            upper = SemVer(self.major + 1, 0, 0) if self.minor is None else SemVer(self.major, self.minor + 1, 0)
            return compare_semver(v, upper) < 0

        raise SemVerError(f"unsupported comparator operator: {self.op!r}")


def _parse_partial_version(raw: str) -> tuple[int, int | None, int | None, tuple[str, ...]]:
    """Parse X, X.Y, or X.Y.Z[-pre][+build] for range comparators."""
    if not raw:
        raise SemVerError("empty version in requirement comparator")

    # Strip build metadata if present (validating it)
    if "+" in raw:
        main_and_pre, build_str = raw.split("+", 1)
        if not build_str:
            raise SemVerError("empty build metadata after '+'")
        for ident in build_str.split("."):
            if not ident or not _IDENT_RE.fullmatch(ident):
                raise SemVerError(f"invalid build metadata identifier: {ident!r}")
    else:
        main_and_pre = raw

    pre_parts: tuple[str, ...] = ()
    if "-" in main_and_pre:
        core_str, pre_str = main_and_pre.split("-", 1)
        if not pre_str:
            raise SemVerError("empty prerelease after '-'")
        raw_pre = pre_str.split(".")
        for ident in raw_pre:
            if not ident or not _IDENT_RE.fullmatch(ident):
                raise SemVerError(f"invalid prerelease identifier: {ident!r}")
            if _NUMERIC_RE.fullmatch(ident) and len(ident) > 1 and ident[0] == "0":
                raise SemVerError(f"leading zero forbidden in numeric prerelease identifier: {ident!r}")
        pre_parts = tuple(raw_pre)
    else:
        core_str = main_and_pre

    parts = core_str.split(".")
    if len(parts) not in (1, 2, 3):
        raise SemVerError(f"invalid version component count in requirement: {raw!r}")

    major = _parse_nonneg_int_no_leading_zero(parts[0], "major")
    minor = _parse_nonneg_int_no_leading_zero(parts[1], "minor") if len(parts) >= 2 else None
    patch = _parse_nonneg_int_no_leading_zero(parts[2], "patch") if len(parts) == 3 else None

    if pre_parts and patch is None:
        raise SemVerError(f"prerelease requires full MAJOR.MINOR.PATCH: {raw!r}")

    return major, minor, patch, pre_parts


def _parse_comparator(clause: str) -> _Comparator:
    s = clause.strip()
    if not s:
        raise SemVerError("empty comparator clause in version requirement")
    if s == "*":
        return _Comparator(op="*", major=0, minor=None, patch=None)

    op = "="
    rest = s
    for prefix in (">=", "<=", "==", ">", "<", "^", "~", "="):
        if s.startswith(prefix):
            op = "=" if prefix == "==" else prefix
            rest = s[len(prefix) :].strip()
            break

    if not rest:
        raise SemVerError(f"missing version after operator {op!r}")

    major, minor, patch, pre = _parse_partial_version(rest)
    return _Comparator(op=op, major=major, minor=minor, patch=patch, prerelease=pre)


def parse_req(req: str) -> tuple[_Comparator, ...]:
    """Parse a comma-separated SemVer 2.0.0 requirement string."""
    if not isinstance(req, str) or not req.strip() or len(req) > MAX_SEMVER_LEN:
        raise SemVerError(f"invalid version requirement: {req!r}")
    clauses = req.split(",")
    if len(clauses) > MAX_REQ_CLAUSES:
        raise SemVerError(f"too many comparator clauses ({len(clauses)} > {MAX_REQ_CLAUSES})")
    return tuple(_parse_comparator(c) for c in clauses)


def matches_req(version: SemVer | str, req: str) -> bool:
    """Return True if ``version`` satisfies all comma-separated clauses in ``req``.

    Follows Cargo/npm SemVer prerelease matching rules: a candidate version with
    a prerelease tag only matches if at least one comparator in ``req`` specifies
    a prerelease tag on the same ``(major, minor, patch)`` tuple.
    """
    v = parse_semver(version) if isinstance(version, str) else version
    comparators = parse_req(req)

    if v.is_prerelease():
        has_matching_pre_tuple = any(
            bool(c.prerelease) and c.major == v.major and (c.minor or 0) == v.minor and (c.patch or 0) == v.patch
            for c in comparators
        )
        if not has_matching_pre_tuple:
            return False

    return all(c.matches_core(v) for c in comparators)


def is_legacy_v1_version(version: str) -> bool:
    """Return True if ``version`` is a non-SemVer legacy 0064 release version string.

    Valid strict SemVer 2.0.0 strings return ``False``. Empty, overly long, or
    control-character-bearing strings also return ``False``.
    """
    if not isinstance(version, str) or not version or len(version) > 64:
        return False
    if not _LEGACY_SAFE_RE.fullmatch(version):
        return False
    try:
        parse_semver(version)
        return False
    except SemVerError:
        return True
