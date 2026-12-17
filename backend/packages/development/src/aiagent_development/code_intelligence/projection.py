"""Fail-closed snapshot inventory for a future isolated indexer.

This module does not launch commands, authenticate claims, transfer source, or
represent an execution receipt. The caller must obtain identity from authority.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import PurePosixPath

from aiagent_domain import sha256_hex

from ..contracts import InvalidPath
from ..ntlint_limits import MAX_NTLINT_FILES
from ..paths import safe_relative_path
from .git_reader import GitSnapshot
from .models import Coverage, Identity, ReadError
from .paths import display_path


@dataclass(frozen=True, slots=True)
class ProjectionFile:
    path: str
    blob_id: str
    sha256: str
    size: int


@dataclass(frozen=True, slots=True)
class ProjectionManifest:
    identity: Identity
    tree: str
    files: tuple[ProjectionFile, ...]
    total_bytes: int
    coverage: Coverage
    issues: tuple[str, ...]
    policy: str = "python-scip-v1"


def projection_manifest_digest(manifest: ProjectionManifest) -> str:
    """Digest the canonical source identity and selected files."""
    if manifest.policy not in ("python-scip-v1", "ntlint-selected-v1"):
        raise ReadError("unsupported projection policy")
    payload: dict[str, object] = {
        "version": "dev13-source-manifest-v1",
        "identity": {
            "tenant": manifest.identity.tenant_id,
            "owner": manifest.identity.owner_id,
            "binding": manifest.identity.binding_id,
            "revision": manifest.identity.revision,
            "commit": manifest.identity.commit,
        },
        "tree": manifest.tree,
        "files": [{"path": f.path, "blob": f.blob_id, "sha256": f.sha256, "size": f.size} for f in manifest.files],
        "total_bytes": manifest.total_bytes,
    }
    if manifest.policy != "python-scip-v1":
        payload["selection_policy"] = manifest.policy
    return sha256_hex(payload)


def projection_path_selected(path: str, policy: str = "python-scip-v1") -> bool:
    """Fixed B2 source policy; this is not proof that selected content is secret-free."""
    p = PurePosixPath(path)
    parts = tuple(part.lower() for part in p.parts)
    name = parts[-1]
    sensitive = (
        name.startswith(".env")
        or name in {"credentials", "id_rsa", "id_ed25519"}
        or name.endswith((".pem", ".key", ".p12", ".pfx"))
        or any(word in name for word in ("credential", "secret", "private_key", "token"))
        or any(part in {".ssh", ".aws", ".config", "secrets", "credentials"} for part in parts)
    )
    if policy == "python-scip-v1":
        return not sensitive and (p.suffix.lower() in {".py", ".pyi"} or name == "pyproject.toml")
    if policy == "ntlint-selected-v1":
        return not sensitive and p.suffix in {
            ".py",
            ".rs",
            ".go",
            ".ts",
            ".mts",
            ".cts",
            ".tsx",
            ".js",
            ".mjs",
            ".cjs",
            ".jsx",
        }
    raise ReadError("unsupported projection policy")


def _requested_paths(policy: str, paths: tuple[str, ...] | None) -> set[str] | None:
    if policy == "ntlint-selected-v1":
        if not isinstance(paths, tuple) or not 1 <= len(paths) <= MAX_NTLINT_FILES:
            raise ReadError("invalid ntlint projection scope")
        try:
            if any(safe_relative_path(path) != path or path.startswith("-") for path in paths):
                raise ReadError("invalid ntlint projection scope")
        except InvalidPath as exc:
            raise ReadError("invalid ntlint projection scope") from exc
        if len(set(paths)) != len(paths) or any(not projection_path_selected(path, policy) for path in paths):
            raise ReadError("invalid ntlint projection scope")
        return set(paths)
    elif policy == "python-scip-v1" and paths is None:
        return None
    raise ReadError("unsupported projection policy")


def prepare_projection(
    reader: GitSnapshot,
    identity: Identity,
    tree: str,
    *,
    policy: str = "python-scip-v1",
    paths: tuple[str, ...] | None = None,
) -> ProjectionManifest:
    """Verify every tree entry before a future broker may materialize a projection.

    This is deliberately all-or-nothing. The manifest is not an authorization
    grant and does not prove a Cell, source immutability, or toolchain identity.
    """
    if identity != reader.snapshot.identity or tree != reader.tree:
        raise ReadError("snapshot scope or tree mismatch")
    requested = _requested_paths(policy, paths)
    entries, tree_issues = reader.entries()
    if tree_issues:
        raise ReadError("incomplete snapshot tree")
    files: list[ProjectionFile] = []
    total = 0
    issues = ["source content has not been verified secret-free"]
    for entry in entries:
        if entry.kind != "BLOB" or entry.mode not in ("100644", "100755"):
            raise ReadError("unsupported snapshot entry")
        if not projection_path_selected(entry.path, policy) or (requested is not None and entry.path not in requested):
            issues.append(f"{display_path(entry.path)}: excluded by source policy")
            continue
        data = reader.read(entry)
        # Heuristics only: a hit is a rejection, absence of a hit is not proof of safety.
        lowered = data.lower()
        if b"-----begin " in lowered and b"private key-----" in lowered:
            raise ReadError("private key material in selected source")
        if re.search(
            rb"(?:api[_-]?key|access[_-]?token|password|client[_-]?secret)\s*[:=]\s*['\"][^'\"\r\n]{4,}", lowered
        ):
            raise ReadError("possible credential in selected source")
        if data.startswith(b"version https://git-lfs.github.com/spec/v1\n") or data.startswith(
            b"version https://git-lfs.github.com/spec/v1\r\n"
        ):
            raise ReadError("LFS content unavailable")
        total += len(data)
        if total > reader.limits.total_bytes:
            raise ReadError("projection byte budget exceeded")
        files.append(ProjectionFile(entry.path, entry.oid, hashlib.sha256(data).hexdigest(), len(data)))
    if requested is not None and {item.path for item in files} != requested:
        raise ReadError("ntlint projection scope unavailable")
    return ProjectionManifest(identity, tree, tuple(files), total, Coverage.PARTIAL, tuple(issues), policy)
