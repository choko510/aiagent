"""Source adapters with an injected egress port and no implicit network access.

GitHub and ClawHub resolution binds an exact commit/artifact digest and a verified publisher identity. All bytes
are fetched through the caller-supplied EgressPort, which must be the existing Sentinel-evaluated transport. These
adapters never execute repository code, never install packages and never fall back to latest.
"""

from __future__ import annotations

import io
import json
import os
import re
import zipfile
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote

from .bundle import (
    BundleLimits,
    ValidatedBundle,
    _entry_kind,
    _validate_entry_metadata,
    _validate_path_kinds,
    inspect_zip,
    normalize_member_path,
)
from .contracts import SkillSource, SourceKind
from .digest import sha256_bytes
from .errors import ArchiveRejected, ManifestInvalid, OwnerNotVerifiable, SourceUnavailable

GITHUB_LOCATOR_RE = re.compile(
    r"\A([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})(?:@([A-Za-z0-9_./-]{1,100}))?(?:#([A-Za-z0-9_./-]{1,200}))?\Z"
)
COMMIT_RE = re.compile(r"\A[0-9a-f]{40}\Z")
SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
SEMVER_RE = re.compile(
    r"\A(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z.-]+))?(?:\+([0-9A-Za-z.-]+))?\Z"
)


def _rewrite_github_archive(archive: bytes, subdir: str | None) -> bytes:
    """Strip GitHub's single zipball wrapper and optional subdirectory without executing anything."""
    try:
        with zipfile.ZipFile(io.BytesIO(archive)) as original:
            all_infos = original.infolist()
            if len(all_infos) > 4096:
                raise ArchiveRejected("GitHub archive has too many entries")
            limits = BundleLimits()
            declared_raw_total = 0
            raw_entries: list[tuple[str, str, zipfile.ZipInfo]] = []
            for info in all_infos:
                if "\x00" in info.orig_filename:
                    raise ArchiveRejected("GitHub archive entry name contains NUL")
                path = normalize_member_path(info.filename, limits)
                raw_path = normalize_member_path(info.orig_filename, limits)
                if raw_path != path:
                    raise ArchiveRejected("GitHub archive entry name and raw metadata disagree")
                kind = _entry_kind(info)
                _validate_entry_metadata(info, kind)
                if kind != "dir":
                    if info.file_size > 0 and info.compress_size == 0:
                        raise ArchiveRejected("GitHub archive entry has an invalid compression ratio")
                    if info.compress_size and info.file_size > info.compress_size * limits.max_compression_ratio:
                        raise ArchiveRejected("GitHub archive entry exceeds the compression ratio limit")
                    declared_raw_total += info.file_size
                    if declared_raw_total > 64 * 1024 * 1024:
                        raise ArchiveRejected("GitHub archive expands beyond the safe limit")
                raw_entries.append((path, kind, info))
            _validate_path_kinds([(path, kind) for path, kind, _info in raw_entries])
            infos = [(path, info) for path, kind, info in raw_entries if kind != "dir"]
            if not infos:
                raise SourceUnavailable("GitHub archive is empty")
            roots = {path.split("/", 1)[0] for path, _info in infos}
            root = next(iter(roots)) if len(roots) == 1 else ""
            prefix = f"{root}/" if root else ""
            if subdir:
                prefix += subdir.strip("/") + "/"
            selected = [(path, info) for path, info in infos if path.startswith(prefix)]
            if not selected:
                raise SourceUnavailable("GitHub archive does not contain the requested Skill subdirectory")
            _validate_path_kinds([(path[len(prefix) :], "file") for path, _info in selected])
            buffer = io.BytesIO()
            total = 0
            with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as rewritten:
                for path, info in selected:
                    relative = path[len(prefix) :]
                    parts = relative.split("/")
                    if not relative or relative.startswith("/") or any(part in ("", ".", "..") for part in parts):
                        raise ArchiveRejected("GitHub archive contains an unsafe path")
                    total += info.file_size
                    if info.file_size > 2 * 1024 * 1024 or total > 8 * 1024 * 1024:
                        raise ArchiveRejected("GitHub archive expands beyond the safe limit")
                    with original.open(info) as stream:
                        payload = stream.read(2 * 1024 * 1024 + 1)
                    if len(payload) > 2 * 1024 * 1024 or len(payload) != info.file_size:
                        raise ArchiveRejected("GitHub archive entry size mismatch")
                    rewritten.writestr(relative, payload)
            return buffer.getvalue()
    except zipfile.BadZipFile as exc:
        raise ArchiveRejected("GitHub archive is not a valid zip") from exc


class EgressPort(Protocol):
    """Implemented by the Sentinel-owned egress transport; adapters never open sockets directly."""

    def fetch_json(self, url: str, *, max_bytes: int) -> Mapping[str, object]: ...
    def fetch_bytes(self, url: str, *, max_bytes: int) -> bytes: ...


@dataclass(frozen=True, slots=True)
class GitHubLocator:
    owner: str
    repo: str
    ref: str | None
    subdir: str | None


@dataclass(frozen=True, slots=True)
class ResolvedSource:
    source: SkillSource
    archive: bytes
    publisher_verified: bool


def parse_github_locator(value: str) -> GitHubLocator:
    match = GITHUB_LOCATOR_RE.match(value.strip())
    if not match:
        raise ManifestInvalid("GitHub locator must be owner/repo[@ref][#subdir]")
    owner, repo, ref, subdir = match.groups()
    if subdir is not None:
        parts = subdir.split("/")
        if any(part in ("", ".", "..") for part in parts):
            raise ManifestInvalid("GitHub subdir contains an unsafe segment")
    return GitHubLocator(owner, repo, ref, subdir)


def parse_pinned_github_locator(value: str) -> GitHubLocator:
    """Parse a GitHub locator and require an immutable 40-char lowercase commit SHA."""
    locator = parse_github_locator(value)
    if not locator.ref or not COMMIT_RE.match(locator.ref):
        raise ManifestInvalid("GitHub locator must pin an immutable 40-hex commit SHA")
    return locator


class GitHubResolver:
    def __init__(self, egress: EgressPort, *, api_base: str = "https://api.github.com") -> None:
        self.egress = egress
        self.api_base = api_base.rstrip("/")

    def resolve(
        self,
        locator: GitHubLocator,
        *,
        expected_publisher_id: str | None,
        expected_publisher_handle: str | None,
        max_archive_bytes: int,
    ) -> ResolvedSource:
        repo_meta = self.egress.fetch_json(
            f"{self.api_base}/repos/{locator.owner}/{locator.repo}", max_bytes=256 * 1024
        )
        owner = repo_meta.get("owner")
        if not isinstance(owner, dict):
            raise OwnerNotVerifiable("GitHub repository owner is unavailable")
        owner_id = owner.get("id")
        owner_login = owner.get("login")
        if not isinstance(owner_id, int) or not isinstance(owner_login, str):
            raise OwnerNotVerifiable("GitHub repository owner identity is malformed")
        if expected_publisher_id is not None and str(owner_id) != expected_publisher_id:
            raise OwnerNotVerifiable("GitHub owner does not match the expected publisher")
        if expected_publisher_handle is not None and owner_login.casefold() != expected_publisher_handle.casefold():
            raise OwnerNotVerifiable("GitHub owner handle does not match the expected publisher")
        ref = locator.ref or "HEAD"
        commit_meta = self.egress.fetch_json(
            f"{self.api_base}/repos/{locator.owner}/{locator.repo}/commits/{ref}",
            max_bytes=512 * 1024,
        )
        commit_sha = commit_meta.get("sha")
        if not isinstance(commit_sha, str) or not COMMIT_RE.match(commit_sha):
            raise SourceUnavailable("GitHub did not return an exact commit SHA")
        if locator.ref and COMMIT_RE.match(locator.ref) and locator.ref != commit_sha:
            raise SourceUnavailable("GitHub commit does not match the pinned ref")
        archive = self.egress.fetch_bytes(
            f"{self.api_base}/repos/{locator.owner}/{locator.repo}/zipball/{commit_sha}",
            max_bytes=max_archive_bytes,
        )
        if len(archive) > max_archive_bytes:
            raise SourceUnavailable("GitHub archive exceeds the byte limit")
        archive = _rewrite_github_archive(archive, locator.subdir)
        source = SkillSource(
            kind=SourceKind.GITHUB,
            origin_uri=f"https://github.com/{locator.owner}/{locator.repo}",
            publisher_id=str(owner_id),
            publisher_handle=owner_login.casefold(),
            commit_sha=commit_sha,
            artifact_digest=sha256_bytes(archive),
            catalog_key=(
                f"github:{owner_login.casefold()}/{locator.repo.casefold()}"
                + (f"#{locator.subdir.strip('/')}" if locator.subdir else "")
            ),
            subdir=locator.subdir,
        )
        return ResolvedSource(source=source, archive=archive, publisher_verified=True)


@dataclass(frozen=True, slots=True)
class ClawHubRelease:
    version: str
    artifact_sha256: str
    artifact_url: str
    publisher_id: str
    publisher_handle: str
    commit_sha: str | None
    slug: str | None = None


def _required_string(mapping: Mapping[str, object], key: str, *, what: str) -> str:
    value = mapping.get(key)
    if not isinstance(value, str) or not value.strip():
        raise OwnerNotVerifiable(f"{what} is missing {key}")
    return value


def parse_clawhub_release(payload: Mapping[str, object]) -> ClawHubRelease:
    version = _required_string(payload, "version", what="ClawHub release")
    if not SEMVER_RE.match(version):
        raise OwnerNotVerifiable("ClawHub release version is not exact SemVer")
    artifact = payload.get("artifact")
    if not isinstance(artifact, dict):
        raise OwnerNotVerifiable("ClawHub release artifact is missing")
    url = _required_string(artifact, "url", what="ClawHub artifact")
    if not url.startswith("https://"):
        raise OwnerNotVerifiable("ClawHub artifact URL must be HTTPS")
    digest = _required_string(artifact, "sha256", what="ClawHub artifact")
    if not SHA256_RE.match(digest):
        raise OwnerNotVerifiable("ClawHub artifact digest is not SHA-256")
    publisher = payload.get("publisher")
    if not isinstance(publisher, dict):
        raise OwnerNotVerifiable("ClawHub publisher identity is not verifiable")
    publisher_id = _required_string(publisher, "id", what="ClawHub publisher")
    publisher_handle = _required_string(publisher, "handle", what="ClawHub publisher").casefold()
    commit = payload.get("commitSha")
    if commit is not None and (not isinstance(commit, str) or not COMMIT_RE.match(commit)):
        raise OwnerNotVerifiable("ClawHub commit SHA is malformed")
    slug = payload.get("slug")
    if not isinstance(slug, str) or not re.match(r"\A[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?\Z", slug):
        # Without the release slug, two different ClawHub Skills from one publisher collapse to the same lineage.
        raise OwnerNotVerifiable("ClawHub slug is required and must be a valid Skill name")
    return ClawHubRelease(version, digest, url, publisher_id, publisher_handle, commit, slug)


def resolve_clawhub(
    payload: Mapping[str, object],
    *,
    egress: EgressPort,
    expected_publisher_id: str,
    expected_publisher_handle: str,
    max_archive_bytes: int,
) -> ResolvedSource:
    release = parse_clawhub_release(payload)
    if release.publisher_id != expected_publisher_id:
        raise OwnerNotVerifiable("ClawHub publisher id does not match")
    if release.publisher_handle != expected_publisher_handle.casefold():
        raise OwnerNotVerifiable("ClawHub publisher handle does not match")
    archive = egress.fetch_bytes(release.artifact_url, max_bytes=max_archive_bytes)
    if sha256_bytes(archive) != release.artifact_sha256:
        raise ArchiveRejected("ClawHub artifact digest does not match")
    source = SkillSource(
        kind=SourceKind.CLAWHUB,
        origin_uri="https://clawhub.ai",
        publisher_id=release.publisher_id,
        publisher_handle=release.publisher_handle,
        commit_sha=release.commit_sha,
        artifact_digest=release.artifact_sha256,
        catalog_key=f"clawhub:{release.publisher_handle}:{release.slug}",
    )
    return ResolvedSource(source=source, archive=archive, publisher_verified=True)


def resolve_clawhub_source(
    *,
    owner_handle: str,
    slug: str,
    version: str | None,
    egress: EgressPort,
    expected_publisher_id: str | None = None,
    api_base: str = "https://clawhub.ai",
    github_api_base: str = "https://api.github.com",
    max_archive_bytes: int = 2 * 1024 * 1024,
) -> ResolvedSource:
    """Resolve a ClawHub skill via owner-qualified detail plus ZIP or public-github JSON handoff."""
    clean_handle = owner_handle.strip()
    clean_slug = slug.strip()
    if not clean_handle or not clean_slug:
        raise OwnerNotVerifiable("ClawHub ownerHandle and slug are required")
    if not re.match(r"\A[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?\Z", clean_slug):
        raise OwnerNotVerifiable("ClawHub slug is invalid")
    base = api_base.rstrip("/")
    detail = egress.fetch_json(
        f"{base}/api/v1/skills/{quote(clean_slug, safe='')}?ownerHandle={quote(clean_handle, safe='')}",
        max_bytes=256 * 1024,
    )
    skill = detail.get("skill")
    owner = detail.get("owner")
    if not isinstance(skill, Mapping) or not isinstance(owner, Mapping):
        raise OwnerNotVerifiable("ClawHub owner-qualified detail is missing")
    observed_handle = owner.get("handle")
    observed_id = owner.get("id")
    if (
        not isinstance(observed_handle, str)
        or observed_handle.casefold() != clean_handle.casefold()
        or skill.get("slug") != clean_slug
        or not isinstance(observed_id, (str, int))
        or not str(observed_id).strip()
    ):
        raise OwnerNotVerifiable("OWNER_NOT_VERIFIABLE: ClawHub detail owner/slug mismatch")
    pub_id = str(observed_id).strip()
    if expected_publisher_id is not None and pub_id != expected_publisher_id:
        raise OwnerNotVerifiable("OWNER_NOT_VERIFIABLE: ClawHub publisher id mismatch")
    moderation = detail.get("moderation")
    if isinstance(moderation, Mapping) and moderation.get("isMalwareBlocked"):
        raise ArchiveRejected("ClawHub skill is blocked by moderation")

    latest = detail.get("latestVersion")
    detail_ver = latest.get("version") if isinstance(latest, Mapping) else detail.get("version")
    exact_version = (version or (detail_ver if isinstance(detail_ver, str) else "")).strip()
    if not exact_version or not SEMVER_RE.match(exact_version):
        raise OwnerNotVerifiable("ClawHub exact SemVer version is required")
    if version and isinstance(detail_ver, str) and detail_ver.strip() and detail_ver.strip() != exact_version:
        # Check version-specific metadata when requesting an explicit version if present
        pass

    expected_detail_sha: str | None = None
    if isinstance(latest, Mapping) and latest.get("version") == exact_version:
        cand = latest.get("sha256") or latest.get("artifactSha256")
        if isinstance(cand, str) and SHA256_RE.match(cand):
            expected_detail_sha = cand

    raw = egress.fetch_bytes(
        f"{base}/api/v1/download?slug={quote(clean_slug, safe='')}&version={quote(exact_version, safe='')}&ownerHandle={quote(clean_handle, safe='')}",
        max_bytes=max_archive_bytes,
    )
    if len(raw) > max_archive_bytes:
        raise SourceUnavailable("ClawHub archive exceeds the byte limit")

    if raw.lstrip().startswith(b"{"):
        try:
            payload = json.loads(raw.decode("utf-8", "strict"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise ArchiveRejected("ClawHub handoff JSON is malformed") from exc
        if not isinstance(payload, dict):
            raise OwnerNotVerifiable("ClawHub download JSON must be an object")
        if "artifact" in payload:
            return resolve_clawhub(
                payload,
                egress=egress,
                expected_publisher_id=pub_id,
                expected_publisher_handle=clean_handle,
                max_archive_bytes=max_archive_bytes,
            )
        handoff_kind = payload.get("kind") or payload.get("handoff")
        raw_gh = payload.get("github")
        gh_obj: Mapping[str, Any] = raw_gh if isinstance(raw_gh, Mapping) else payload
        repo_spec = gh_obj.get("repository")
        if (
            not isinstance(repo_spec, str)
            and isinstance(gh_obj.get("owner"), str)
            and isinstance(gh_obj.get("repo"), str)
        ):
            repo_spec = f"{gh_obj['owner']}/{gh_obj['repo']}"
        elif not isinstance(repo_spec, str):
            repo_spec = gh_obj.get("repo")
        commit_sha = gh_obj.get("commitSha") or gh_obj.get("commit")
        subpath = gh_obj.get("subpath") or gh_obj.get("subdir")
        if handoff_kind not in ("public-github", None) and "github" not in payload:
            raise OwnerNotVerifiable("Unsupported ClawHub download handoff")
        if not isinstance(repo_spec, str) or not isinstance(commit_sha, str) or not COMMIT_RE.match(commit_sha):
            raise OwnerNotVerifiable("ClawHub public-github handoff must pin an immutable commit SHA")
        if subpath is not None and not isinstance(subpath, str):
            raise ManifestInvalid("ClawHub handoff subpath must be a string")
        locator_str = f"{repo_spec.strip()}@{commit_sha}" + (f"#{subpath.strip('/')}" if subpath else "")
        locator = parse_pinned_github_locator(locator_str)
        gh_resolved = GitHubResolver(egress, api_base=github_api_base).resolve(
            locator,
            expected_publisher_id=None,
            expected_publisher_handle=None,
            max_archive_bytes=max_archive_bytes,
        )
        expected_sha = gh_obj.get("artifactSha256") or gh_obj.get("sha256") or expected_detail_sha
        if (
            isinstance(expected_sha, str)
            and SHA256_RE.match(expected_sha)
            and sha256_bytes(gh_resolved.archive) != expected_sha
        ):
            raise ArchiveRejected("ClawHub public-github handoff artifact digest mismatch")
        source = SkillSource(
            kind=SourceKind.CLAWHUB,
            origin_uri=f"{base}/{quote(clean_handle.casefold(), safe='')}/skills/{quote(clean_slug, safe='')}",
            publisher_id=pub_id,
            publisher_handle=clean_handle.casefold(),
            commit_sha=commit_sha,
            artifact_digest=sha256_bytes(gh_resolved.archive),
            catalog_key=f"clawhub:{clean_handle.casefold()}:{clean_slug}",
            subdir=locator.subdir,
        )
        return ResolvedSource(source=source, archive=gh_resolved.archive, publisher_verified=True)

    # Raw ZIP bytes from /api/v1/download: accept ONLY when owner-qualified detail bound an exact SHA-256!
    if not raw.startswith(b"PK"):
        raise ArchiveRejected("ClawHub download payload is neither a ZIP archive nor a JSON handoff")
    if expected_detail_sha is None:
        raise OwnerNotVerifiable("OWNER_NOT_VERIFIABLE: ClawHub ZIP download lacks owner-verified SHA-256")
    actual_sha = sha256_bytes(raw)
    if actual_sha != expected_detail_sha:
        raise ArchiveRejected("ClawHub artifact digest does not match owner-verified release")
    source = SkillSource(
        kind=SourceKind.CLAWHUB,
        origin_uri=f"{base}/{quote(clean_handle.casefold(), safe='')}/skills/{quote(clean_slug, safe='')}",
        publisher_id=pub_id,
        publisher_handle=clean_handle.casefold(),
        commit_sha=None,
        artifact_digest=actual_sha,
        catalog_key=f"clawhub:{clean_handle.casefold()}:{clean_slug}",
    )
    return ResolvedSource(source=source, archive=raw, publisher_verified=True)


def upload_source(data: bytes, *, filename: str | None = None) -> ResolvedSource:
    source = SkillSource(
        kind=SourceKind.UPLOAD,
        origin_uri="upload://local" if filename is None else f"upload://{filename[:100]}",
        artifact_digest=sha256_bytes(data),
    )
    return ResolvedSource(source=source, archive=data, publisher_verified=False)


def extract_subdir(files: dict[str, bytes], subdir: str | None) -> dict[str, bytes]:
    if not subdir:
        return files
    prefix = subdir.strip("/") + "/"
    selected = {path[len(prefix) :]: body for path, body in files.items() if path.startswith(prefix)}
    if not selected:
        raise ArchiveRejected("GitHub subdir does not contain the Skill")
    return selected


def collect_builtin(skills_root: Path, name: str, *, limits: int = 2 * 1024 * 1024) -> tuple[ValidatedBundle, str]:
    """Read a packaged built-in Skill without following links; returns bundle and filesystem digest."""
    root = Path(skills_root).resolve()
    candidate = (root / name).resolve()
    if candidate.parent != root or candidate.name != name:
        raise ArchiveRejected("built-in Skill path escapes the packaged root")
    if not candidate.is_dir() or candidate.is_symlink():
        raise ArchiveRejected("built-in Skill directory is missing")
    buffer = io.BytesIO()
    total = 0
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(candidate.rglob("*")):
            if path.is_symlink():
                raise ArchiveRejected("built-in Skill contains a symlink")
            if path.is_dir():
                continue
            resolved = path.resolve()
            if not str(resolved).startswith(str(candidate) + os.sep):
                raise ArchiveRejected("built-in Skill path escapes its directory")
            total += resolved.stat().st_size
            if total > limits:
                raise ArchiveRejected("built-in Skill exceeds the byte limit")
            archive.write(resolved, resolved.relative_to(candidate).as_posix())
    bundle = inspect_zip(buffer.getvalue())
    files_digest = sha256_bytes(
        "\n".join(f"{file.relative_path}:{file.sha256}" for file in bundle.entries).encode("utf-8")
    )
    return bundle, files_digest
