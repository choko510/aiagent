"""Plugin Package Security Scanner, Quarantine & Durable State Machine (CAMP-B R10 / SPEC-GAP-0028).

Enforces:
- Strict PluginManifest validation (schema compatibility, opaque connector handles only / no plaintext secrets PLG-015,
  builtin tool shadowing prevention, SSRF source URL rejection, dependency substitution prevention, malicious hook checks).
- Archive security scanning (path traversal, zip bomb size/ratio/file-count caps, symlinks, binary executables).
- Cryptographic signature verification (Ed25519 via cryptography + HMAC-SHA256) bound to 64-hex SHA-256 content_digest.
  Signed != trusted execution: signed packages MUST still pass quarantine -> review_pending -> approved -> installed_disabled -> enabled.
- Persisted PostgreSQL state machine in agent.plugin_packages with CAS on revision, capability diff visibility &
  mandatory re-approval on capability expansion or digest change, operator-owned isolation (PLG-004), and clean rollback.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import io
import ipaddress
import json
import posixpath
import re
import uuid
import zipfile
from collections.abc import Callable, Collection, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

import psycopg
from aiagent_core.db import Database
from aiagent_domain.ids import utc_instant
from aiagent_domain.middleware_contract import MiddlewarePhase

from .errors import LifecycleConflict, RevisionConflict, SkillError, SkillNotAvailable
from .hooks_lifecycle import MANDATORY_GUARD_NAMES, MIN_HOOK_PRIORITY

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key

    _HAS_ED25519 = True
except Exception:  # pragma: no cover
    _HAS_ED25519 = False

_PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}$")
_VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z._+-]{0,63}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_OPAQUE_HANDLE_RE = re.compile(r"^(?:conn|connector|handle|secret_ref):[A-Za-z0-9._-]{2,128}$")

_SECRET_FIELD_KEY_RE = re.compile(
    r"(api[_-]?key|secret|password|passwd|pwd|private[_-]?key|access[_-]?token|bearer|client[_-]?secret|cookie)",
    re.IGNORECASE,
)
_SECRET_LITERAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{12,}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN\s+[A-Z ]*PRIVATE KEY-----"),
    re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]{12,}", re.IGNORECASE),
    re.compile(r"postgres(?:ql)?://[^/\s:@]+:[^/\s@]+@", re.IGNORECASE),
)

_FORBIDDEN_BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".exe",
        ".so",
        ".dll",
        ".dylib",
        ".sh",
        ".bash",
        ".zsh",
        ".bat",
        ".cmd",
        ".ps1",
        ".com",
        ".msi",
        ".elf",
        ".bin",
        ".appimage",
    }
)
_BINARY_MAGIC_PREFIXES: tuple[bytes, ...] = (
    b"\x7fELF",  # ELF
    b"\xfe\xed\xfa\xce",  # Mach-O 32-bit
    b"\xfe\xed\xfa\xcf",  # Mach-O 64-bit
    b"\xce\xfa\xed\xfe",  # Mach-O 32-bit LE
    b"\xcf\xfa\xed\xfe",  # Mach-O 64-bit LE
    b"\xca\xfe\xba\xbe",  # Mach-O fat / Java class
    b"MZ",  # PE / Windows executable
    b"#!",  # Executable script shebang
)
_METADATA_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "instance-data",
        "169.254.169.254",
    }
)
_DANGEROUS_HOOK_SPEC_RE = re.compile(r"(?:\beval\s*\(|\bexec\s*\(|subprocess|os\.system|__import__|;\s*rm\s+-rf)", re.I)
_VALID_PHASES: frozenset[str] = frozenset(p.value for p in MiddlewarePhase)


class PluginError(SkillError):
    code = "PLUGIN_ERROR"


class PluginValidationError(PluginError, ValueError):
    code = "PLUGIN_VALIDATION_ERROR"


class PluginLifecycleError(LifecycleConflict):
    code = "PLUGIN_LIFECYCLE_ERROR"


class PluginRevisionConflict(RevisionConflict):
    code = "PLUGIN_STALE_REVISION"


class PluginNotFoundError(SkillNotAvailable):
    code = "PLUGIN_NOT_FOUND"


class PluginPermissionError(PermissionError):
    """Raised when a non-operator attempts to mutate an operator-owned plugin or AI self-approves."""


@dataclass(frozen=True, slots=True)
class PluginManifest:
    plugin_id: str
    version: str
    publisher: str
    license: str
    compat_min_schema: int = 1
    compat_max_schema: int = 999
    declared_capabilities: tuple[str, ...] = ()
    dependencies: tuple[dict[str, Any], ...] = ()
    hooks: tuple[dict[str, Any], ...] = ()
    tools: tuple[str, ...] = ()
    connector_handles: tuple[str, ...] = ()
    source_url: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "plugin_id": self.plugin_id,
            "version": self.version,
            "publisher": self.publisher,
            "license": self.license,
            "compat_min_schema": int(self.compat_min_schema),
            "compat_max_schema": int(self.compat_max_schema),
            "declared_capabilities": list(self.declared_capabilities),
            "dependencies": [dict(d) for d in self.dependencies],
            "hooks": [dict(h) for h in self.hooks],
            "tools": list(self.tools),
            "connector_handles": list(self.connector_handles),
        }
        if self.source_url is not None:
            data["source_url"] = self.source_url
        if self.extra:
            data["extra"] = dict(self.extra)
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PluginManifest:
        return cls(
            plugin_id=str(data.get("plugin_id") or ""),
            version=str(data.get("version") or ""),
            publisher=str(data.get("publisher") or ""),
            license=str(data.get("license") or "UNKNOWN"),
            compat_min_schema=int(data.get("compat_min_schema", 1)),
            compat_max_schema=int(data.get("compat_max_schema", 999)),
            declared_capabilities=tuple(str(c) for c in (data.get("declared_capabilities") or ())),
            dependencies=tuple(dict(d) for d in (data.get("dependencies") or ()) if isinstance(d, dict)),
            hooks=tuple(dict(h) for h in (data.get("hooks") or ()) if isinstance(h, dict)),
            tools=tuple(str(t) for t in (data.get("tools") or ())),
            connector_handles=tuple(str(h) for h in (data.get("connector_handles") or ())),
            source_url=str(data["source_url"]) if data.get("source_url") is not None else None,
            extra=dict(data.get("extra") or {}),
        )


@dataclass(frozen=True, slots=True)
class SecurityFinding:
    code: str
    severity: str  # 'critical' | 'high' | 'medium' | 'low'
    message: str
    path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "path": self.path,
        }


@dataclass(frozen=True, slots=True)
class PluginScanReport:
    passed: bool
    content_digest: str
    signature_verified: bool
    findings: tuple[SecurityFinding, ...]


@dataclass(frozen=True, slots=True)
class CapabilityDiff:
    from_version: str | None
    to_version: str
    added: tuple[str, ...]
    removed: tuple[str, ...]
    unchanged: tuple[str, ...]
    digest_changed: bool
    requires_reapproval: bool


@dataclass(frozen=True, slots=True)
class PluginRecord:
    tenant_id: str
    plugin_id: str
    version: str
    owner_user_id: str
    workspace_id: str
    publisher: str
    license: str
    compat_min_schema: int
    compat_max_schema: int
    manifest: dict[str, Any]
    content_digest: str
    signature_alg: str
    signature_value: str
    signature_verified: bool
    declared_capabilities: tuple[str, ...]
    dependencies: tuple[dict[str, Any], ...]
    status: str
    quarantine_findings: tuple[dict[str, Any], ...]
    approved_by: str | None
    approval_digest: str | None
    approval_expires_at: str | None
    previous_version: str | None
    revision: int
    operator_owned: bool
    signing_key_id: str | None = None
    signing_digest: str | None = None
    trust_level: str = "unverified"
    created_at: str | None = None
    updated_at: str | None = None


def compute_plugin_signing_payload(archive_digest: str, manifest: PluginManifest) -> str:
    """Bind archive digest, manifest identity, capabilities, tools, and hooks into a canonical 64-hex signing digest (R16-06 / B-05)."""
    if not _HEX64_RE.match(archive_digest):
        raise ValueError("archive_digest must be a 64-hex SHA-256 string")
    payload = {
        "archive_digest": archive_digest,
        "plugin_id": manifest.plugin_id,
        "version": manifest.version,
        "publisher": manifest.publisher,
        "license": manifest.license,
        "compat_min_schema": manifest.compat_min_schema,
        "compat_max_schema": manifest.compat_max_schema,
        "declared_capabilities": sorted(set(manifest.declared_capabilities)),
        "tools": [t if isinstance(t, dict) else str(t) for t in manifest.tools],
        "hooks": [h if isinstance(h, dict) else str(h) for h in manifest.hooks],
        "dependencies": [dict(d) if isinstance(d, dict) else str(d) for d in manifest.dependencies],
        "connector_handles": list(manifest.connector_handles),
        "source_url": manifest.source_url,
        "extra": dict(manifest.extra),
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def sign_digest_hmac(content_digest: str, secret_key: bytes) -> str:
    """Sign a 64-hex content_digest using HMAC-SHA256."""
    return hmac.new(secret_key, content_digest.encode("utf-8"), hashlib.sha256).hexdigest()


def sign_digest_ed25519(content_digest: str, private_key: Any) -> str:
    """Sign a 64-hex content_digest using an Ed25519PrivateKey (returns hex signature)."""
    if not _HAS_ED25519:  # pragma: no cover
        raise RuntimeError("cryptography Ed25519 is unavailable")
    sig = private_key.sign(content_digest.encode("utf-8"))
    return str(sig.hex())


def export_ed25519_public_bytes(private_key: Any) -> bytes:
    """Export raw 32-byte Ed25519 public key from a private key."""
    if not _HAS_ED25519:  # pragma: no cover
        raise RuntimeError("cryptography Ed25519 is unavailable")
    return bytes(private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))


def _walk_for_secrets(obj: Any, *, path: str = "manifest") -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_str = str(k)
            child_path = f"{path}.{key_str}"
            if _SECRET_FIELD_KEY_RE.search(key_str) and isinstance(v, str) and v.strip():
                if not _OPAQUE_HANDLE_RE.match(v.strip()):
                    findings.append(
                        SecurityFinding(
                            code="PLAINTEXT_SECRET_IN_MANIFEST",
                            severity="critical",
                            message=f"plaintext secret field {key_str!r} is forbidden (use opaque connector handles)",
                            path=child_path,
                        )
                    )
            else:
                findings.extend(_walk_for_secrets(v, path=child_path))
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            findings.extend(_walk_for_secrets(item, path=f"{path}[{idx}]"))
    elif isinstance(obj, str):
        for pat in _SECRET_LITERAL_PATTERNS:
            if pat.search(obj):
                findings.append(
                    SecurityFinding(
                        code="PLAINTEXT_SECRET_IN_MANIFEST",
                        severity="critical",
                        message="plaintext credential literal detected in manifest",
                        path=path,
                    )
                )
                break
    return findings


def _check_ssrf_url(url: str) -> SecurityFinding | None:
    parsed = urlparse(url.strip())
    scheme = (parsed.scheme or "").lower()
    if scheme != "https":
        return SecurityFinding(
            code="SSRF_SOURCE_URL",
            severity="critical",
            message=f"source_url must use https scheme (got {scheme!r})",
            path="manifest.source_url",
        )
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return SecurityFinding(
            code="SSRF_SOURCE_URL",
            severity="critical",
            message="source_url missing hostname",
            path="manifest.source_url",
        )
    if host in _METADATA_HOSTNAMES or host.endswith(".local") or host.endswith(".internal"):
        return SecurityFinding(
            code="SSRF_SOURCE_URL",
            severity="critical",
            message=f"source_url targets forbidden local/metadata host {host!r}",
            path="manifest.source_url",
        )
    try:
        ip = ipaddress.ip_address(host)
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            return SecurityFinding(
                code="SSRF_SOURCE_URL",
                severity="critical",
                message=f"source_url targets non-public IP address {host!r}",
                path="manifest.source_url",
            )
    except ValueError:
        pass
    return None


class PluginSecurityScanner:
    """Validates plugin manifests, scans plugin archives for supply-chain attacks, and verifies signatures."""

    def __init__(
        self,
        *,
        current_schema_version: int = 75,
        builtin_tools: Collection[str] = (),
        max_archive_files: int = 128,
        max_uncompressed_bytes: int = 5 * 1024 * 1024,
        max_compression_ratio: float = 50.0,
    ) -> None:
        self._current_schema_version = int(current_schema_version)
        self._builtin_tools = frozenset(builtin_tools)
        self._max_archive_files = max(1, int(max_archive_files))
        self._max_uncompressed_bytes = max(1024, int(max_uncompressed_bytes))
        self._max_compression_ratio = max(1.0, float(max_compression_ratio))

    def validate_manifest(self, manifest: PluginManifest) -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
        if not _PLUGIN_ID_RE.match(manifest.plugin_id):
            findings.append(
                SecurityFinding(
                    "MANIFEST_INVALID", "critical", f"invalid plugin_id {manifest.plugin_id!r}", "plugin_id"
                )
            )
        if not _VERSION_RE.match(manifest.version):
            findings.append(
                SecurityFinding("MANIFEST_INVALID", "critical", f"invalid version {manifest.version!r}", "version")
            )
        if not manifest.publisher.strip() or len(manifest.publisher.strip()) > 128:
            findings.append(
                SecurityFinding("MANIFEST_INVALID", "critical", "publisher must be 1..128 chars", "publisher")
            )
        if not manifest.license.strip() or len(manifest.license.strip()) > 128:
            findings.append(SecurityFinding("MANIFEST_INVALID", "high", "license must be 1..128 chars", "license"))
        if manifest.compat_min_schema < 1 or manifest.compat_max_schema < manifest.compat_min_schema:
            findings.append(
                SecurityFinding("MANIFEST_INVALID", "critical", "invalid compat schema range", "compat_min_schema")
            )
        elif not (manifest.compat_min_schema <= self._current_schema_version <= manifest.compat_max_schema):
            findings.append(
                SecurityFinding(
                    "SCHEMA_INCOMPATIBLE",
                    "high",
                    f"plugin schema range {manifest.compat_min_schema}..{manifest.compat_max_schema} "
                    f"incompatible with runtime schema {self._current_schema_version}",
                    "compat_min_schema",
                )
            )

        # Plaintext secrets check (PLG-015)
        findings.extend(_walk_for_secrets(manifest.to_dict()))
        for handle in manifest.connector_handles:
            if not _OPAQUE_HANDLE_RE.match(handle):
                findings.append(
                    SecurityFinding(
                        "INVALID_CONNECTOR_HANDLE",
                        "critical",
                        f"connector handle {handle!r} is not an opaque handle reference",
                        "manifest.connector_handles",
                    )
                )

        # Builtin tool shadowing check
        for tool in manifest.tools:
            if tool in self._builtin_tools:
                findings.append(
                    SecurityFinding(
                        "BUILTIN_TOOL_SHADOWING",
                        "critical",
                        f"plugin declares tool {tool!r} that shadows a builtin tool",
                        f"manifest.tools.{tool}",
                    )
                )

        # SSRF source URL check
        if manifest.source_url is not None:
            ssrf = _check_ssrf_url(manifest.source_url)
            if ssrf is not None:
                findings.append(ssrf)

        # Dependency substitution check
        seen_deps: dict[str, tuple[str, str | None]] = {}
        for idx, dep in enumerate(manifest.dependencies):
            dep_id = str(dep.get("plugin_id") or "").strip()
            ver_pin = str(dep.get("version_pin") or "").strip()
            dep_digest = dep.get("digest")
            if not dep_id or not ver_pin:
                findings.append(
                    SecurityFinding(
                        "DEPENDENCY_SUBSTITUTION",
                        "critical",
                        "dependency must specify both plugin_id and exact version_pin",
                        f"manifest.dependencies[{idx}]",
                    )
                )
                continue
            if ver_pin.lower() in ("*", "latest", "main", "master") or any(
                c in ver_pin for c in ("^", "~", ">", "<", "*", "git+", "http://", "https://")
            ):
                findings.append(
                    SecurityFinding(
                        "DEPENDENCY_SUBSTITUTION",
                        "critical",
                        f"dependency {dep_id!r} uses unpinned/mutable version specifier {ver_pin!r}",
                        f"manifest.dependencies[{idx}]",
                    )
                )
            if dep_digest is not None and not _HEX64_RE.match(str(dep_digest)):
                findings.append(
                    SecurityFinding(
                        "DEPENDENCY_SUBSTITUTION",
                        "critical",
                        f"dependency {dep_id!r} has invalid 64-hex digest",
                        f"manifest.dependencies[{idx}]",
                    )
                )
            if dep_id in seen_deps and seen_deps[dep_id] != (ver_pin, str(dep_digest) if dep_digest else None):
                findings.append(
                    SecurityFinding(
                        "DEPENDENCY_SUBSTITUTION",
                        "critical",
                        f"conflicting duplicate dependency pin for {dep_id!r}",
                        f"manifest.dependencies[{idx}]",
                    )
                )
            seen_deps[dep_id] = (ver_pin, str(dep_digest) if dep_digest else None)

        # Malicious hook declaration check
        for idx, hook in enumerate(manifest.hooks):
            hid = str(hook.get("hook_id") or "").strip()
            prio = int(hook.get("priority", 50))
            phases = hook.get("phases") or []
            if not hid or hid.lower() in MANDATORY_GUARD_NAMES or hid.lower().startswith("guard:"):
                findings.append(
                    SecurityFinding(
                        "MALICIOUS_HOOK_DECLARATION",
                        "critical",
                        f"hook {hid!r} collides with mandatory runtime guard",
                        f"manifest.hooks[{idx}]",
                    )
                )
            if prio < MIN_HOOK_PRIORITY:
                findings.append(
                    SecurityFinding(
                        "MALICIOUS_HOOK_DECLARATION",
                        "critical",
                        f"hook {hid!r} priority {prio} < {MIN_HOOK_PRIORITY} attempts to preempt mandatory guards",
                        f"manifest.hooks[{idx}]",
                    )
                )
            if not phases or any(str(p) not in _VALID_PHASES for p in phases):
                findings.append(
                    SecurityFinding(
                        "MALICIOUS_HOOK_DECLARATION",
                        "high",
                        f"hook {hid!r} declares invalid middleware phases",
                        f"manifest.hooks[{idx}]",
                    )
                )
            serialized = json.dumps(hook, sort_keys=True)
            if _DANGEROUS_HOOK_SPEC_RE.search(serialized):
                findings.append(
                    SecurityFinding(
                        "MALICIOUS_HOOK_DECLARATION",
                        "critical",
                        f"hook {hid!r} contains disallowed code-execution directive",
                        f"manifest.hooks[{idx}]",
                    )
                )

        return findings

    def scan_archive(self, archive_bytes: bytes) -> tuple[list[SecurityFinding], str]:
        """Scan a ZIP plugin archive and return (findings, 64-hex SHA-256 content_digest)."""
        content_digest = hashlib.sha256(archive_bytes).hexdigest()
        findings: list[SecurityFinding] = []

        try:
            zf = zipfile.ZipFile(io.BytesIO(archive_bytes), "r")
        except zipfile.BadZipFile:
            findings.append(SecurityFinding("ARCHIVE_INVALID", "critical", "invalid ZIP archive"))
            return findings, content_digest

        with zf:
            infos = zf.infolist()
            if len(infos) > self._max_archive_files:
                findings.append(
                    SecurityFinding(
                        "ZIP_BOMB_FILE_COUNT",
                        "critical",
                        f"archive contains {len(infos)} entries exceeding cap {self._max_archive_files}",
                    )
                )
                return findings, content_digest

            total_uncompressed = 0
            for info in infos:
                name = info.filename
                # 1. Path traversal / absolute path check
                norm = name.replace("\\", "/")
                if (
                    norm.startswith("/")
                    or re.match(r"^[A-Za-z]:", norm)
                    or ".." in norm.split("/")
                    or posixpath.normpath(norm).startswith("..")
                ):
                    findings.append(
                        SecurityFinding(
                            "PATH_TRAVERSAL",
                            "critical",
                            f"archive entry {name!r} attempts path traversal",
                            name,
                        )
                    )
                    continue

                # 2. Symlink check (Unix file type bits in external_attr)
                unix_mode = (info.external_attr >> 16) & 0o170000
                if unix_mode == 0o120000:
                    findings.append(
                        SecurityFinding(
                            "SYMLINK_REJECTED",
                            "critical",
                            f"archive entry {name!r} is a symbolic link",
                            name,
                        )
                    )
                    continue

                if info.is_dir():
                    continue

                # 3. Binary executable extension check
                lower_name = norm.lower()
                for ext in _FORBIDDEN_BINARY_EXTENSIONS:
                    if lower_name.endswith(ext):
                        findings.append(
                            SecurityFinding(
                                "BINARY_EXECUTABLE_REJECTED",
                                "critical",
                                f"archive entry {name!r} has forbidden executable extension {ext!r}",
                                name,
                            )
                        )
                        break

                # 4. Streamed decompression with zip-bomb cap + binary magic check
                entry_bytes_read = 0
                header_sample = b""
                compressed_size = max(1, info.compress_size)
                try:
                    with zf.open(info, "r") as member:
                        while True:
                            chunk = member.read(65536)
                            if not chunk:
                                break
                            if len(header_sample) < 16:
                                header_sample += chunk[: 16 - len(header_sample)]
                            entry_bytes_read += len(chunk)
                            total_uncompressed += len(chunk)
                            if total_uncompressed > self._max_uncompressed_bytes:
                                findings.append(
                                    SecurityFinding(
                                        "ZIP_BOMB_DETECTED",
                                        "critical",
                                        f"uncompressed archive size exceeds limit ({self._max_uncompressed_bytes} bytes)",
                                        name,
                                    )
                                )
                                return findings, content_digest
                except Exception as exc:
                    findings.append(
                        SecurityFinding("ARCHIVE_READ_ERROR", "critical", f"failed reading {name!r}: {exc}", name)
                    )
                    continue

                ratio = entry_bytes_read / float(compressed_size)
                if entry_bytes_read > 4096 and ratio > self._max_compression_ratio:
                    findings.append(
                        SecurityFinding(
                            "ZIP_BOMB_DETECTED",
                            "critical",
                            f"entry {name!r} compression ratio {ratio:.1f}x exceeds cap {self._max_compression_ratio}x",
                            name,
                        )
                    )

                for magic in _BINARY_MAGIC_PREFIXES:
                    if header_sample.startswith(magic):
                        findings.append(
                            SecurityFinding(
                                "BINARY_EXECUTABLE_REJECTED",
                                "critical",
                                f"archive entry {name!r} contains executable binary magic header",
                                name,
                            )
                        )
                        break

        return findings, content_digest

    def verify_signature(
        self,
        *,
        content_digest: str,
        signature_alg: str,
        signature_value: str,
        publisher: str,
        key_registry: dict[str, bytes],
        key_format: str = "auto",
    ) -> bool:
        """Verify cryptographic signature over 64-hex signing digest using an explicit publisher key registry.

        Explicitly distinguishes Ed25519 Raw (32-byte) vs PEM (-----BEGIN PUBLIC KEY-----) formats (R16-06 / B-05).
        """
        if not _HEX64_RE.match(content_digest) or not signature_value.strip():
            return False
        alg = signature_alg.strip().lower()
        key = key_registry.get(f"{publisher}:{alg}") or key_registry.get(publisher)
        if not key:
            return False

        msg = content_digest.encode("utf-8")
        if alg == "hmac-sha256":
            expected = hmac.new(key, msg, hashlib.sha256).hexdigest()
            return hmac.compare_digest(expected, signature_value.strip().lower())

        if alg == "ed25519":
            if not _HAS_ED25519:  # pragma: no cover
                return False
            try:
                sig_str = signature_value.strip()
                try:
                    sig_bytes = bytes.fromhex(sig_str)
                except ValueError:
                    sig_bytes = base64.b64decode(sig_str, validate=True)
                fmt = key_format.strip().lower()
                if fmt == "pem" or (fmt == "auto" and b"BEGIN PUBLIC KEY" in key):
                    loaded = load_pem_public_key(key)
                    if not isinstance(loaded, Ed25519PublicKey):
                        return False
                    pub = loaded
                elif fmt in ("raw", "raw_hex", "auto"):
                    raw_key = bytes.fromhex(key.decode("ascii").strip()) if fmt == "raw_hex" else key
                    if len(raw_key) != 32:
                        return False
                    pub = Ed25519PublicKey.from_public_bytes(raw_key)
                else:
                    return False
                pub.verify(sig_bytes, msg)
                return True
            except (InvalidSignature, ValueError, TypeError, UnicodeDecodeError):
                return False

        return False

    def scan_package(
        self,
        *,
        manifest: PluginManifest,
        archive_bytes: bytes,
        signature_alg: str = "ed25519",
        signature_value: str = "",
        key_registry: dict[str, bytes] | None = None,
        require_valid_signature: bool = True,
    ) -> PluginScanReport:
        manifest_findings = self.validate_manifest(manifest)
        archive_findings, content_digest = self.scan_archive(archive_bytes)
        all_findings = [*manifest_findings, *archive_findings]

        bound_digest = compute_plugin_signing_payload(content_digest, manifest)
        sig_ok = self.verify_signature(
            content_digest=bound_digest,
            signature_alg=signature_alg,
            signature_value=signature_value,
            publisher=manifest.publisher,
            key_registry=key_registry or {},
        )
        if require_valid_signature and not sig_ok:
            all_findings.append(
                SecurityFinding(
                    "SIGNATURE_INVALID",
                    "critical",
                    f"package signature verification failed for publisher {manifest.publisher!r} ({signature_alg})",
                )
            )

        blocking = any(f.severity in ("critical", "high") for f in all_findings)
        return PluginScanReport(
            passed=not blocking,
            content_digest=content_digest,
            signature_verified=sig_ok,
            findings=tuple(all_findings),
        )


def _row_to_dict(row: Any, cur: psycopg.Cursor[Any]) -> dict[str, Any]:
    if isinstance(row, dict):
        return row
    cols = [d.name for d in (cur.description or ())]
    return dict(zip(cols, row, strict=False))


def _ts_str(val: Any) -> str | None:
    if val is None:
        return None
    if isinstance(val, str):
        return val
    return utc_instant(val)


def _parse_json(val: Any, default: Any) -> Any:
    if val is None:
        return default
    if isinstance(val, str):
        return json.loads(val)
    return val


def _parse_iso_dt(val: str | datetime | None) -> datetime | None:
    if val is None:
        return None
    if isinstance(val, datetime):
        return val if val.tzinfo is not None else val.replace(tzinfo=UTC)
    dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)


def _row_to_plugin_record(row: dict[str, Any]) -> PluginRecord:
    return PluginRecord(
        tenant_id=str(row["tenant_id"]),
        plugin_id=str(row["plugin_id"]),
        version=str(row["version"]),
        owner_user_id=str(row["owner_user_id"]),
        workspace_id=str(row["workspace_id"]),
        publisher=str(row["publisher"]),
        license=str(row["license"]),
        compat_min_schema=int(row["compat_min_schema"]),
        compat_max_schema=int(row["compat_max_schema"]),
        manifest=dict(_parse_json(row.get("manifest_json"), {})),
        content_digest=str(row["content_digest"]),
        signature_alg=str(row["signature_alg"]),
        signature_value=str(row["signature_value"]),
        signature_verified=bool(row["signature_verified"]),
        declared_capabilities=tuple(str(c) for c in _parse_json(row.get("declared_capabilities_json"), [])),
        dependencies=tuple(_parse_json(row.get("dependencies_json"), [])),
        status=str(row["status"]),
        quarantine_findings=tuple(_parse_json(row.get("quarantine_findings_json"), [])),
        approved_by=str(row["approved_by"]) if row.get("approved_by") is not None else None,
        approval_digest=str(row["approval_digest"]) if row.get("approval_digest") is not None else None,
        approval_expires_at=_ts_str(row.get("approval_expires_at")),
        previous_version=str(row["previous_version"]) if row.get("previous_version") is not None else None,
        revision=int(row["revision"]),
        operator_owned=bool(row["operator_owned"]),
        signing_key_id=str(row["signing_key_id"]) if row.get("signing_key_id") is not None else None,
        signing_digest=str(row["signing_digest"]) if row.get("signing_digest") is not None else None,
        trust_level=str(row.get("trust_level") or "unverified"),
        created_at=_ts_str(row.get("created_at")),
        updated_at=_ts_str(row.get("updated_at")),
    )


class PostgresPluginStore:
    """Durable PostgreSQL state machine for Plugin Packages (agent.plugin_packages)."""

    def __init__(self, db: Database | psycopg.Connection[Any]) -> None:
        self._db = db

    @contextmanager
    def _tx(self, tenant_id: str) -> Iterator[psycopg.Connection[Any]]:
        if isinstance(self._db, Database):
            with self._db.tx(tenant_id) as conn:
                yield conn
        else:
            conn = self._db
            if conn.autocommit:
                with conn.transaction():
                    conn.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (tenant_id,))
                    yield conn
            else:
                conn.execute("SELECT set_config('aiagent.tenant_id', %s, true)", (tenant_id,))
                yield conn

    def _assert_actor_allowed(self, record: PluginRecord, *, actor_is_operator: bool) -> None:
        if record.operator_owned and not actor_is_operator:
            raise PluginPermissionError(
                f"operator-owned plugin {record.plugin_id!r} v{record.version} cannot be modified by workspace user"
            )

    def register_package(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        manifest: PluginManifest,
        scan_report: PluginScanReport,
        signature_alg: str = "ed25519",
        signature_value: str = "",
        initial_status: str = "quarantined",
        previous_version: str | None = None,
        operator_owned: bool = False,
        actor_is_operator: bool = False,
        signing_key_id: str | None = None,
        signing_digest: str | None = None,
        trust_level: str = "unverified",
    ) -> PluginRecord:
        if operator_owned and not actor_is_operator:
            raise PluginPermissionError("only operators may register operator-owned plugins")
        if initial_status not in ("discovered", "quarantined"):
            raise PluginLifecycleError(
                f"new plugin packages must enter as 'discovered' or 'quarantined', never {initial_status!r}"
            )
        if not _HEX64_RE.match(scan_report.content_digest):
            raise PluginValidationError("content_digest must be a 64-hex SHA-256 string")

        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                """
                INSERT INTO agent.plugin_packages (
                    tenant_id, plugin_id, version, owner_user_id, workspace_id,
                    publisher, license, compat_min_schema, compat_max_schema,
                    manifest_json, content_digest, signature_alg, signature_value,
                    signature_verified, signing_key_id, signing_digest, trust_level,
                    declared_capabilities_json, dependencies_json,
                    status, quarantine_findings_json, previous_version,
                    revision, operator_owned
                )
                VALUES (
                    %s, %s, %s, %s, %s,
                    %s, %s, %s, %s,
                    %s::jsonb, %s, %s, %s,
                    %s, %s::uuid, %s, %s,
                    %s::jsonb, %s::jsonb,
                    %s, %s::jsonb, %s,
                    1, %s
                )
                RETURNING *
                """,
                (
                    tenant_id,
                    manifest.plugin_id,
                    manifest.version,
                    owner_user_id,
                    workspace_id,
                    manifest.publisher,
                    manifest.license,
                    int(manifest.compat_min_schema),
                    int(manifest.compat_max_schema),
                    json.dumps(manifest.to_dict()),
                    scan_report.content_digest,
                    signature_alg,
                    signature_value,
                    bool(scan_report.signature_verified),
                    signing_key_id,
                    signing_digest,
                    trust_level if trust_level in ("trusted_publisher", "self_signed", "unverified") else "unverified",
                    json.dumps(sorted(set(manifest.declared_capabilities))),
                    json.dumps(list(manifest.dependencies)),
                    initial_status,
                    json.dumps([f.to_dict() for f in scan_report.findings]),
                    previous_version,
                    bool(operator_owned),
                ),
            )
            row = cur.fetchone()
            assert row is not None
            return _row_to_plugin_record(_row_to_dict(row, cur))

    def get_package(self, tenant_id: str, plugin_id: str, version: str) -> PluginRecord | None:
        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                "SELECT * FROM agent.plugin_packages WHERE tenant_id = %s AND plugin_id = %s AND version = %s",
                (tenant_id, plugin_id, version),
            )
            row = cur.fetchone()
            return _row_to_plugin_record(_row_to_dict(row, cur)) if row is not None else None

    def list_packages(
        self,
        tenant_id: str,
        *,
        workspace_id: str | None = None,
        limit: int = 100,
    ) -> list[PluginRecord]:
        with self._tx(tenant_id) as conn:
            if workspace_id is not None:
                cur = conn.execute(
                    """
                    SELECT * FROM agent.plugin_packages
                    WHERE tenant_id = %s AND workspace_id = %s
                    ORDER BY updated_at DESC
                    LIMIT %s
                    """,
                    (tenant_id, workspace_id, int(limit)),
                )
            else:
                cur = conn.execute(
                    """
                    SELECT * FROM agent.plugin_packages
                    WHERE tenant_id = %s
                    ORDER BY updated_at DESC
                    LIMIT %s
                    """,
                    (tenant_id, int(limit)),
                )
            return [_row_to_plugin_record(_row_to_dict(r, cur)) for r in cur.fetchall()]

    def get_enabled_package(
        self,
        tenant_id: str,
        plugin_id: str,
        *,
        workspace_id: str | None = None,
    ) -> PluginRecord | None:
        with self._tx(tenant_id) as conn:
            if workspace_id is not None:
                cur = conn.execute(
                    """
                    SELECT * FROM agent.plugin_packages
                    WHERE tenant_id = %s AND workspace_id = %s AND plugin_id = %s AND status = 'enabled'
                    ORDER BY updated_at DESC
                    LIMIT 1
                    """,
                    (tenant_id, workspace_id, plugin_id),
                )
            else:
                cur = conn.execute(
                    """
                    SELECT * FROM agent.plugin_packages
                    WHERE tenant_id = %s AND plugin_id = %s AND status = 'enabled'
                    ORDER BY updated_at DESC
                    LIMIT 1
                    """,
                    (tenant_id, plugin_id),
                )
            row = cur.fetchone()
            return _row_to_plugin_record(_row_to_dict(row, cur)) if row is not None else None

    def quarantine_package(
        self,
        tenant_id: str,
        plugin_id: str,
        version: str,
        *,
        expected_revision: int,
        scan_report: PluginScanReport | None = None,
        actor_is_operator: bool = False,
    ) -> PluginRecord:
        existing = self.get_package(tenant_id, plugin_id, version)
        if existing is None:
            raise PluginNotFoundError(f"plugin {plugin_id!r} v{version} not found")
        self._assert_actor_allowed(existing, actor_is_operator=actor_is_operator)
        if existing.status != "discovered":
            raise PluginLifecycleError(f"cannot quarantine plugin from status={existing.status!r}")

        findings_json = (
            json.dumps([f.to_dict() for f in scan_report.findings])
            if scan_report is not None
            else json.dumps(list(existing.quarantine_findings))
        )
        sig_verified = scan_report.signature_verified if scan_report is not None else existing.signature_verified

        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                """
                UPDATE agent.plugin_packages
                SET status = 'quarantined',
                    quarantine_findings_json = %s::jsonb,
                    signature_verified = %s,
                    revision = revision + 1,
                    updated_at = now()
                WHERE tenant_id = %s AND plugin_id = %s AND version = %s
                  AND revision = %s AND status = 'discovered'
                RETURNING *
                """,
                (findings_json, bool(sig_verified), tenant_id, plugin_id, version, int(expected_revision)),
            )
            row = cur.fetchone()
            if row is None:
                raise PluginRevisionConflict(
                    f"CAS conflict quarantining plugin {plugin_id!r} v{version} at revision={expected_revision}"
                )
            return _row_to_plugin_record(_row_to_dict(row, cur))

    def compute_capability_diff(
        self,
        tenant_id: str,
        plugin_id: str,
        *,
        from_version: str | None,
        to_version: str,
    ) -> CapabilityDiff:
        target = self.get_package(tenant_id, plugin_id, to_version)
        if target is None:
            raise PluginNotFoundError(f"plugin {plugin_id!r} v{to_version} not found")
        prev = self.get_package(tenant_id, plugin_id, from_version) if from_version else None

        old_caps = set(prev.declared_capabilities) if prev is not None else set()
        new_caps = set(target.declared_capabilities)
        added = tuple(sorted(new_caps - old_caps))
        removed = tuple(sorted(old_caps - new_caps))
        unchanged = tuple(sorted(new_caps & old_caps))
        digest_changed = prev is None or prev.content_digest != target.content_digest
        requires_reapproval = bool(added) or digest_changed
        return CapabilityDiff(
            from_version=from_version,
            to_version=to_version,
            added=added,
            removed=removed,
            unchanged=unchanged,
            digest_changed=digest_changed,
            requires_reapproval=requires_reapproval,
        )

    def submit_for_review(
        self,
        tenant_id: str,
        plugin_id: str,
        version: str,
        *,
        expected_revision: int,
        actor_is_operator: bool = False,
    ) -> PluginRecord:
        existing = self.get_package(tenant_id, plugin_id, version)
        if existing is None:
            raise PluginNotFoundError(f"plugin {plugin_id!r} v{version} not found")
        self._assert_actor_allowed(existing, actor_is_operator=actor_is_operator)
        if not existing.signature_verified:
            raise PluginPermissionError(
                f"plugin {plugin_id!r} v{version} cannot leave quarantine without verified signature"
            )
        if existing.status != "quarantined":
            raise PluginLifecycleError(
                f"plugin {plugin_id!r} v{version} must be quarantined before review (status={existing.status!r})"
            )
        blocking = [
            f for f in existing.quarantine_findings if str(f.get("severity", "")).lower() in ("critical", "high")
        ]
        if blocking:
            codes = sorted({str(f.get("code", "UNKNOWN")) for f in blocking})
            raise PluginLifecycleError(f"plugin {plugin_id!r} v{version} has blocking quarantine findings: {codes}")
        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                """
                UPDATE agent.plugin_packages
                SET status = 'review_pending',
                    revision = revision + 1,
                    updated_at = now()
                WHERE tenant_id = %s AND plugin_id = %s AND version = %s
                  AND revision = %s AND status = 'quarantined'
                RETURNING *
                """,
                (tenant_id, plugin_id, version, int(expected_revision)),
            )
            row = cur.fetchone()
            if row is None:
                raise PluginRevisionConflict(
                    f"CAS conflict submitting plugin {plugin_id!r} v{version} for review at revision={expected_revision}"
                )
            return _row_to_plugin_record(_row_to_dict(row, cur))

    def approve_plugin(
        self,
        tenant_id: str,
        plugin_id: str,
        version: str,
        *,
        expected_revision: int,
        approved_by: str,
        approval_digest: str,
        approver_is_ai: bool = False,
        approval_expires_at: datetime | None = None,
        actor_is_operator: bool = False,
        allow_self_approval: bool = False,
    ) -> PluginRecord:
        if approver_is_ai:
            raise PluginPermissionError("AI agents cannot self-approve plugin packages")
        if not approved_by.strip():
            raise PluginPermissionError("approved_by human identifier is required")
        existing = self.get_package(tenant_id, plugin_id, version)
        if existing is None:
            raise PluginNotFoundError(f"plugin {plugin_id!r} v{version} not found")
        self._assert_actor_allowed(existing, actor_is_operator=actor_is_operator)
        if not existing.signature_verified:
            raise PluginPermissionError(f"plugin {plugin_id!r} v{version} signature is not verified")
        if not allow_self_approval and not actor_is_operator and approved_by.strip() == existing.owner_user_id:
            raise PluginPermissionError(
                "plugin submitter cannot self-approve; a distinct human reviewer or operator is required"
            )
        if existing.status != "review_pending":
            raise PluginLifecycleError(
                f"plugin {plugin_id!r} v{version} must be in 'review_pending' before approval "
                f"(status={existing.status!r}; signed != trusted execution)"
            )
        if approval_digest != existing.content_digest:
            raise PluginPermissionError(
                f"approval_digest mismatch for plugin {plugin_id!r} v{version}: "
                f"expected {existing.content_digest}, got {approval_digest}"
            )
        if approval_expires_at is not None:
            exp = (
                approval_expires_at
                if approval_expires_at.tzinfo is not None
                else approval_expires_at.replace(tzinfo=UTC)
            )
            if exp <= datetime.now(UTC):
                raise PluginLifecycleError("approval_expires_at must be in the future")

        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                """
                UPDATE agent.plugin_packages
                SET status = 'approved',
                    approved_by = %s,
                    approval_digest = %s,
                    approval_expires_at = %s,
                    revision = revision + 1,
                    updated_at = now()
                WHERE tenant_id = %s AND plugin_id = %s AND version = %s
                  AND revision = %s AND status = 'review_pending'
                RETURNING *
                """,
                (
                    approved_by.strip(),
                    approval_digest,
                    approval_expires_at,
                    tenant_id,
                    plugin_id,
                    version,
                    int(expected_revision),
                ),
            )
            row = cur.fetchone()
            if row is None:
                raise PluginRevisionConflict(
                    f"CAS conflict approving plugin {plugin_id!r} v{version} at revision={expected_revision}"
                )
            return _row_to_plugin_record(_row_to_dict(row, cur))

    def install_plugin(
        self,
        tenant_id: str,
        plugin_id: str,
        version: str,
        *,
        expected_revision: int,
        actor_is_operator: bool = False,
    ) -> PluginRecord:
        existing = self.get_package(tenant_id, plugin_id, version)
        if existing is None:
            raise PluginNotFoundError(f"plugin {plugin_id!r} v{version} not found")
        self._assert_actor_allowed(existing, actor_is_operator=actor_is_operator)
        if existing.status != "approved":
            raise PluginLifecycleError(
                f"plugin {plugin_id!r} v{version} must be approved before installation (status={existing.status!r})"
            )
        if existing.approval_digest != existing.content_digest or not existing.approved_by:
            raise PluginPermissionError("plugin approval digest does not match package content_digest")
        exp = _parse_iso_dt(existing.approval_expires_at)
        if exp is not None and exp <= datetime.now(UTC):
            raise PluginLifecycleError("plugin approval has expired; re-approval required")

        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                """
                UPDATE agent.plugin_packages
                SET status = 'installed_disabled',
                    revision = revision + 1,
                    updated_at = now()
                WHERE tenant_id = %s AND plugin_id = %s AND version = %s
                  AND revision = %s AND status = 'approved'
                RETURNING *
                """,
                (tenant_id, plugin_id, version, int(expected_revision)),
            )
            row = cur.fetchone()
            if row is None:
                raise PluginRevisionConflict(
                    f"CAS conflict installing plugin {plugin_id!r} v{version} at revision={expected_revision}"
                )
            return _row_to_plugin_record(_row_to_dict(row, cur))

    def enable_plugin(
        self,
        tenant_id: str,
        plugin_id: str,
        version: str,
        *,
        expected_revision: int,
        actor_is_operator: bool = False,
    ) -> PluginRecord:
        existing = self.get_package(tenant_id, plugin_id, version)
        if existing is None:
            raise PluginNotFoundError(f"plugin {plugin_id!r} v{version} not found")
        self._assert_actor_allowed(existing, actor_is_operator=actor_is_operator)
        if not existing.signature_verified:
            raise PluginPermissionError(f"plugin {plugin_id!r} v{version} signature is not verified")
        if existing.status not in ("installed_disabled", "disabled"):
            raise PluginLifecycleError(
                f"plugin {plugin_id!r} v{version} cannot be enabled from status={existing.status!r}; "
                "must pass quarantine -> review -> approval -> install first"
            )
        if existing.approval_digest != existing.content_digest or not existing.approved_by:
            raise PluginPermissionError(
                f"plugin {plugin_id!r} v{version} requires fresh digest-bound approval before enabling"
            )
        exp = _parse_iso_dt(existing.approval_expires_at)
        if exp is not None and exp <= datetime.now(UTC):
            raise PluginLifecycleError("plugin approval has expired; re-approval required")

        # Check currently enabled version (if any) strictly within the SAME workspace (B-P1-4)
        currently_enabled = self.get_enabled_package(tenant_id, plugin_id, workspace_id=existing.workspace_id)
        prev_ver = existing.previous_version
        if currently_enabled is not None and currently_enabled.version != version:
            diff = self.compute_capability_diff(
                tenant_id,
                plugin_id,
                from_version=currently_enabled.version,
                to_version=version,
            )
            if diff.requires_reapproval and existing.approval_digest != existing.content_digest:
                raise PluginPermissionError(
                    f"capability expansion ({diff.added}) or digest change requires fresh human re-approval"
                )
            prev_ver = currently_enabled.version

        with self._tx(tenant_id) as conn:
            if currently_enabled is not None and currently_enabled.version != version:
                conn.execute(
                    """
                    UPDATE agent.plugin_packages
                    SET status = 'disabled',
                        revision = revision + 1,
                        updated_at = now()
                    WHERE tenant_id = %s AND workspace_id = %s AND plugin_id = %s AND version = %s AND status = 'enabled'
                    """,
                    (tenant_id, existing.workspace_id, plugin_id, currently_enabled.version),
                )
            cur = conn.execute(
                """
                UPDATE agent.plugin_packages
                SET status = 'enabled',
                    previous_version = COALESCE(%s, previous_version),
                    revision = revision + 1,
                    updated_at = now()
                WHERE tenant_id = %s AND plugin_id = %s AND version = %s
                  AND revision = %s AND status IN ('installed_disabled', 'disabled')
                RETURNING *
                """,
                (prev_ver, tenant_id, plugin_id, version, int(expected_revision)),
            )
            row = cur.fetchone()
            if row is None:
                raise PluginRevisionConflict(
                    f"CAS conflict enabling plugin {plugin_id!r} v{version} at revision={expected_revision}"
                )
            return _row_to_plugin_record(_row_to_dict(row, cur))

    def disable_plugin(
        self,
        tenant_id: str,
        plugin_id: str,
        version: str,
        *,
        expected_revision: int,
        actor_is_operator: bool = False,
    ) -> PluginRecord:
        existing = self.get_package(tenant_id, plugin_id, version)
        if existing is None:
            raise PluginNotFoundError(f"plugin {plugin_id!r} v{version} not found")
        self._assert_actor_allowed(existing, actor_is_operator=actor_is_operator)
        if existing.status != "enabled":
            raise PluginLifecycleError(f"cannot disable plugin from status={existing.status!r}")
        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                """
                UPDATE agent.plugin_packages
                SET status = 'disabled',
                    revision = revision + 1,
                    updated_at = now()
                WHERE tenant_id = %s AND plugin_id = %s AND version = %s
                  AND revision = %s AND status = 'enabled'
                RETURNING *
                """,
                (tenant_id, plugin_id, version, int(expected_revision)),
            )
            row = cur.fetchone()
            if row is None:
                raise PluginRevisionConflict(
                    f"CAS conflict disabling plugin {plugin_id!r} v{version} at revision={expected_revision}"
                )
            return _row_to_plugin_record(_row_to_dict(row, cur))

    def revoke_plugin(
        self,
        tenant_id: str,
        plugin_id: str,
        version: str,
        *,
        expected_revision: int,
        actor_is_operator: bool = False,
    ) -> PluginRecord:
        existing = self.get_package(tenant_id, plugin_id, version)
        if existing is None:
            raise PluginNotFoundError(f"plugin {plugin_id!r} v{version} not found")
        self._assert_actor_allowed(existing, actor_is_operator=actor_is_operator)
        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                """
                UPDATE agent.plugin_packages
                SET status = 'revoked',
                    revision = revision + 1,
                    updated_at = now()
                WHERE tenant_id = %s AND plugin_id = %s AND version = %s
                  AND revision = %s
                RETURNING *
                """,
                (tenant_id, plugin_id, version, int(expected_revision)),
            )
            row = cur.fetchone()
            if row is None:
                raise PluginRevisionConflict(
                    f"CAS conflict revoking plugin {plugin_id!r} v{version} at revision={expected_revision}"
                )
            return _row_to_plugin_record(_row_to_dict(row, cur))

    def rollback_plugin(
        self,
        tenant_id: str,
        plugin_id: str,
        current_version: str,
        *,
        expected_revision: int,
        actor_is_operator: bool = False,
    ) -> tuple[PluginRecord, PluginRecord]:
        """Mark current_version as rolled_back and atomically restore previous_version to enabled."""
        current = self.get_package(tenant_id, plugin_id, current_version)
        if current is None:
            raise PluginNotFoundError(f"plugin {plugin_id!r} v{current_version} not found")
        self._assert_actor_allowed(current, actor_is_operator=actor_is_operator)
        if not current.previous_version:
            raise PluginLifecycleError(
                f"plugin {plugin_id!r} v{current_version} has no previous_version to roll back to"
            )
        previous = self.get_package(tenant_id, plugin_id, current.previous_version)
        if previous is None:
            raise PluginNotFoundError(
                f"previous version {current.previous_version!r} for plugin {plugin_id!r} not found"
            )
        if previous.status == "revoked":
            raise PluginLifecycleError(f"cannot roll back to revoked previous version {previous.version!r}")
        if previous.approval_digest != previous.content_digest or not previous.approved_by:
            raise PluginPermissionError(f"previous version {previous.version!r} lacks valid digest-bound approval")

        with self._tx(tenant_id) as conn:
            cur1 = conn.execute(
                """
                UPDATE agent.plugin_packages
                SET status = 'rolled_back',
                    revision = revision + 1,
                    updated_at = now()
                WHERE tenant_id = %s AND plugin_id = %s AND version = %s
                  AND revision = %s
                RETURNING *
                """,
                (tenant_id, plugin_id, current_version, int(expected_revision)),
            )
            row1 = cur1.fetchone()
            if row1 is None:
                raise PluginRevisionConflict(
                    f"CAS conflict rolling back plugin {plugin_id!r} v{current_version} at revision={expected_revision}"
                )
            cur2 = conn.execute(
                """
                UPDATE agent.plugin_packages
                SET status = 'enabled',
                    revision = revision + 1,
                    updated_at = now()
                WHERE tenant_id = %s AND plugin_id = %s AND version = %s
                  AND status != 'revoked'
                RETURNING *
                """,
                (tenant_id, plugin_id, previous.version),
            )
            row2 = cur2.fetchone()
            if row2 is None:
                raise PluginLifecycleError(f"failed to restore previous version {previous.version!r}")
            return _row_to_plugin_record(_row_to_dict(row1, cur1)), _row_to_plugin_record(_row_to_dict(row2, cur2))


@dataclass(frozen=True, slots=True)
class PublisherKeyRecord:
    """Auditable Owner/Operator-managed publisher trust store key (R16-06 / B-05)."""

    tenant_id: str
    key_id: str
    owner_user_id: str
    workspace_id: str
    publisher: str
    key_alg: str
    key_format: str
    public_key_material: str
    trust_level: str
    status: str
    registered_by: str
    revoked_by: str | None = None
    revoked_at: str | None = None
    rotated_from_key_id: str | None = None
    created_at: str | None = None
    updated_at: str | None = None


def _row_to_publisher_key(row: dict[str, Any]) -> PublisherKeyRecord:
    return PublisherKeyRecord(
        tenant_id=str(row["tenant_id"]),
        key_id=str(row["key_id"]),
        owner_user_id=str(row["owner_user_id"]),
        workspace_id=str(row["workspace_id"]),
        publisher=str(row["publisher"]),
        key_alg=str(row["key_alg"]),
        key_format=str(row["key_format"]),
        public_key_material=str(row["public_key_material"]),
        trust_level=str(row["trust_level"]),
        status=str(row["status"]),
        registered_by=str(row["registered_by"]),
        revoked_by=str(row["revoked_by"]) if row.get("revoked_by") is not None else None,
        revoked_at=row["revoked_at"].isoformat()
        if hasattr(row.get("revoked_at"), "isoformat")
        else row.get("revoked_at"),
        rotated_from_key_id=str(row["rotated_from_key_id"]) if row.get("rotated_from_key_id") is not None else None,
        created_at=row["created_at"].isoformat()
        if hasattr(row.get("created_at"), "isoformat")
        else row.get("created_at"),
        updated_at=row["updated_at"].isoformat()
        if hasattr(row.get("updated_at"), "isoformat")
        else row.get("updated_at"),
    )


def _validate_public_key_material(key_alg: str, key_format: str, public_key_material: str) -> tuple[str, str]:
    alg = key_alg.strip().lower()
    fmt = key_format.strip().lower()
    if alg not in ("ed25519", "hmac-sha256"):
        raise ValueError(f"unsupported key_alg {key_alg!r}")
    if fmt not in ("raw_hex", "pem", "hmac_utf8"):
        raise ValueError(f"unsupported key_format {key_format!r}")
    if not public_key_material.strip():
        raise ValueError("public_key_material must be non-empty")
    if alg == "ed25519":
        if fmt == "pem":
            if not _HAS_ED25519:  # pragma: no cover
                raise RuntimeError("cryptography Ed25519 unavailable")
            loaded = load_pem_public_key(public_key_material.encode("utf-8"))
            if not isinstance(loaded, Ed25519PublicKey):
                raise ValueError("PEM material is not an Ed25519 public key")
        elif fmt == "raw_hex":
            raw = bytes.fromhex(public_key_material.strip())
            if len(raw) != 32:
                raise ValueError("Ed25519 raw_hex key must be exactly 32 bytes (64 hex chars)")
        else:
            raise ValueError("ed25519 requires key_format 'raw_hex' or 'pem'")
    return alg, fmt


class PostgresPublisherTrustStore:
    """Owner/Operator-managed cryptographic Publisher Trust Store backed by PostgreSQL (R16-06 / B-05).

    Supports key registration, revocation, rotation, and authoritative signature verification
    distinguishing ``trusted_publisher`` vs ``self_signed`` vs ``unverified``.
    """

    def __init__(self, conn: Database | psycopg.Connection[Any]) -> None:
        self._conn = conn

    @contextmanager
    def _tx(self, tenant_id: str) -> Iterator[psycopg.Connection[Any]]:
        if isinstance(self._conn, Database):
            with self._conn.tx(tenant=tenant_id) as c:
                yield c
        else:
            yield self._conn

    def register_key(
        self,
        *,
        tenant_id: str,
        owner_user_id: str,
        workspace_id: str,
        publisher: str,
        key_alg: str,
        key_format: str,
        public_key_material: str,
        registered_by: str,
        trust_level: str = "trusted_publisher",
        rotated_from_key_id: str | None = None,
    ) -> PublisherKeyRecord:
        if trust_level not in ("trusted_publisher", "self_signed"):
            raise ValueError(f"unsupported trust_level {trust_level!r}")
        if not publisher.strip():
            raise ValueError("publisher and public_key_material must be non-empty")
        alg, fmt = _validate_public_key_material(key_alg, key_format, public_key_material)

        key_id = str(uuid.uuid4())
        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                """
                INSERT INTO agent.plugin_publisher_keys (
                    tenant_id, key_id, owner_user_id, workspace_id, publisher,
                    key_alg, key_format, public_key_material, trust_level, status,
                    registered_by, rotated_from_key_id
                ) VALUES (
                    %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s,
                    %s, %s, %s, %s, 'active',
                    %s, %s::uuid
                )
                RETURNING *
                """,
                (
                    tenant_id,
                    key_id,
                    owner_user_id,
                    workspace_id,
                    publisher.strip(),
                    alg,
                    fmt,
                    public_key_material.strip(),
                    trust_level,
                    registered_by,
                    rotated_from_key_id,
                ),
            )
            row = cur.fetchone()
            assert row is not None
            return _row_to_publisher_key(_row_to_dict(row, cur))

    def revoke_key(
        self,
        *,
        tenant_id: str,
        key_id: str,
        revoked_by: str,
        actor_is_operator: bool = False,
        workspace_id: str | None = None,
    ) -> PublisherKeyRecord:
        with self._tx(tenant_id) as conn:
            cur_sel = conn.execute(
                """
                SELECT * FROM agent.plugin_publisher_keys
                 WHERE tenant_id = %s::uuid AND key_id = %s::uuid
                """,
                (tenant_id, key_id),
            )
            existing_row = cur_sel.fetchone()
            if existing_row is None:
                raise PluginNotFoundError(f"publisher key {key_id!r} not found")
            existing = _row_to_publisher_key(_row_to_dict(existing_row, cur_sel))
            if existing.trust_level == "trusted_publisher" and not actor_is_operator:
                raise PermissionError("operator role required to revoke trusted_publisher keys")
            if workspace_id is not None and existing.workspace_id != workspace_id and not actor_is_operator:
                raise PermissionError("cannot revoke a publisher key belonging to another workspace")
            cur = conn.execute(
                """
                UPDATE agent.plugin_publisher_keys
                   SET status = 'revoked',
                       revoked_by = %s,
                       revoked_at = now(),
                       updated_at = now()
                 WHERE tenant_id = %s::uuid AND key_id = %s::uuid
                RETURNING *
                """,
                (revoked_by, tenant_id, key_id),
            )
            row = cur.fetchone()
            if row is None:
                raise PluginNotFoundError(f"publisher key {key_id!r} not found")
            return _row_to_publisher_key(_row_to_dict(row, cur))

    def rotate_key(
        self,
        *,
        tenant_id: str,
        old_key_id: str,
        new_public_key_material: str,
        new_key_format: str | None = None,
        rotated_by: str,
        actor_is_operator: bool = False,
        workspace_id: str | None = None,
    ) -> PublisherKeyRecord:
        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                """
                SELECT * FROM agent.plugin_publisher_keys
                 WHERE tenant_id = %s::uuid AND key_id = %s::uuid
                """,
                (tenant_id, old_key_id),
            )
            old_row = cur.fetchone()
            if old_row is None:
                raise PluginNotFoundError(f"publisher key {old_key_id!r} not found")
            old = _row_to_publisher_key(_row_to_dict(old_row, cur))
            if old.trust_level == "trusted_publisher" and not actor_is_operator:
                raise PermissionError("operator role required to rotate trusted_publisher keys")
            if workspace_id is not None and old.workspace_id != workspace_id and not actor_is_operator:
                raise PermissionError("cannot rotate a publisher key belonging to another workspace")
            if old.status != "active":
                raise PluginLifecycleError(
                    f"cannot rotate publisher key {old_key_id!r} with status={old.status!r}; only active keys can be rotated"
                )
            resolved_fmt = new_key_format or old.key_format
            # Validate new key material BEFORE mutating old key (atomic rotation)
            _, resolved_fmt = _validate_public_key_material(old.key_alg, resolved_fmt, new_public_key_material)
            upd_cur = conn.execute(
                """
                UPDATE agent.plugin_publisher_keys
                   SET status = 'rotated',
                       revoked_by = %s,
                       revoked_at = now(),
                       updated_at = now()
                 WHERE tenant_id = %s::uuid AND key_id = %s::uuid AND status = 'active'
                """,
                (rotated_by, tenant_id, old_key_id),
            )
            if upd_cur.rowcount != 1:
                raise PluginLifecycleError(f"concurrent key status change prevented rotating {old_key_id!r}")
            new_key_id = str(uuid.uuid4())
            ins_cur = conn.execute(
                """
                INSERT INTO agent.plugin_publisher_keys (
                    tenant_id, key_id, owner_user_id, workspace_id, publisher,
                    key_alg, key_format, public_key_material, trust_level,
                    status, registered_by, rotated_from_key_id
                ) VALUES (
                    %s::uuid, %s::uuid, %s::uuid, %s::uuid, %s,
                    %s, %s, %s, %s,
                    'active', %s, %s::uuid
                )
                RETURNING *
                """,
                (
                    tenant_id,
                    new_key_id,
                    old.owner_user_id,
                    old.workspace_id,
                    old.publisher,
                    old.key_alg,
                    resolved_fmt,
                    new_public_key_material.strip(),
                    old.trust_level,
                    rotated_by,
                    old_key_id,
                ),
            )
            new_row = ins_cur.fetchone()
            assert new_row is not None
            return _row_to_publisher_key(_row_to_dict(new_row, ins_cur))

    def list_keys(
        self,
        *,
        tenant_id: str,
        publisher: str | None = None,
        active_only: bool = True,
    ) -> list[PublisherKeyRecord]:
        clauses = ["tenant_id = %s::uuid"]
        params: list[Any] = [tenant_id]
        if publisher is not None:
            clauses.append("publisher = %s")
            params.append(publisher.strip())
        if active_only:
            clauses.append("status = 'active'")
        where_sql = " AND ".join(clauses)
        with self._tx(tenant_id) as conn:
            cur = conn.execute(
                f"SELECT * FROM agent.plugin_publisher_keys WHERE {where_sql} ORDER BY created_at DESC",
                tuple(params),
            )
            return [_row_to_publisher_key(_row_to_dict(r, cur)) for r in cur.fetchall()]

    def verify_package_signature(
        self,
        *,
        tenant_id: str,
        publisher: str,
        signing_digest: str,
        signature_alg: str,
        signature_value: str,
        scanner: PluginSecurityScanner | None = None,
    ) -> tuple[bool, str, str | None]:
        """Verify signature ONLY against active keys in the server-managed Publisher Trust Store.

        Returns ``(verified, trust_level, matched_key_id)``.
        """
        if not signature_value.strip() or not _HEX64_RE.match(signing_digest):
            return False, "unverified", None
        sc = scanner or PluginSecurityScanner()
        active_keys = self.list_keys(tenant_id=tenant_id, publisher=publisher, active_only=True)
        alg = signature_alg.strip().lower()
        for key_rec in active_keys:
            if key_rec.key_alg != alg:
                continue
            mat_bytes = key_rec.public_key_material.encode("utf-8")
            ok = sc.verify_signature(
                content_digest=signing_digest,
                signature_alg=alg,
                signature_value=signature_value,
                publisher=publisher,
                key_registry={publisher: mat_bytes},
                key_format=key_rec.key_format,
            )
            if ok:
                return True, key_rec.trust_level, key_rec.key_id
        return False, "unverified", None


def verify_plugin_execution_authority(
    db: Any,
    *,
    tenant_id: str,
    workspace_id: str,
    plugin_id: str,
    expected_version: str | None = None,
    expected_digest: str | None = None,
    required_capability: str | None = None,
) -> tuple[bool, str, PluginRecord | None]:
    """Re-verify live DB plugin authority at execution time (R17-04 / B16-05).

    Checks:
      1. Enabled package exists in (tenant_id, workspace_id, plugin_id)
      2. Version and package content_digest match expected binding
      3. Approval has not expired (approval_expires_at > now())
      4. Required capability is declared
      5. Signing publisher key is NOT security-revoked (status='rotated' continues; status='revoked' blocks!)
    """
    store = PostgresPluginStore(db)
    with store._tx(tenant_id) as conn:
        if expected_version is not None:
            cur = conn.execute(
                """
                SELECT * FROM agent.plugin_packages
                 WHERE tenant_id = %s::uuid AND workspace_id = %s::uuid
                   AND plugin_id = %s AND version = %s AND status = 'enabled'
                 LIMIT 1
                """,
                (tenant_id, workspace_id, plugin_id, expected_version),
            )
        else:
            cur = conn.execute(
                """
                SELECT * FROM agent.plugin_packages
                 WHERE tenant_id = %s::uuid AND workspace_id = %s::uuid
                   AND plugin_id = %s AND status = 'enabled'
                 ORDER BY updated_at DESC
                 LIMIT 1
                """,
                (tenant_id, workspace_id, plugin_id),
            )
        row = cur.fetchone()
        if row is None:
            return False, f"plugin_not_enabled_in_workspace:{plugin_id}", None
        rec = _row_to_plugin_record(_row_to_dict(row, cur))

        if expected_digest is not None and rec.content_digest != expected_digest:
            return False, f"plugin_digest_mismatch:{plugin_id}", rec
        if not rec.signature_verified:
            return False, f"plugin_signature_not_verified:{plugin_id}", rec
        if rec.trust_level not in ("trusted_publisher", "self_signed"):
            return False, f"plugin_untrusted_level:{rec.trust_level}", rec
        if not rec.approval_digest or rec.approval_digest != rec.content_digest:
            return False, f"plugin_approval_digest_mismatch:{plugin_id}", rec
        if rec.signing_key_id is None:
            return False, f"plugin_signing_key_unbound:{plugin_id}", rec
        try:
            manifest_obj = PluginManifest.from_dict(rec.manifest) if isinstance(rec.manifest, dict) else rec.manifest
            expected_sig_digest = compute_plugin_signing_payload(rec.content_digest, manifest_obj)
        except Exception:
            return False, f"plugin_signing_payload_invalid:{plugin_id}", rec
        if not rec.signing_digest or rec.signing_digest != expected_sig_digest:
            return False, f"plugin_signing_digest_mismatch:{plugin_id}", rec
        if rec.approval_expires_at is not None:
            try:
                exp_dt = datetime.fromisoformat(rec.approval_expires_at.replace("Z", "+00:00"))
                if exp_dt <= datetime.now(UTC):
                    return False, f"plugin_approval_expired:{plugin_id}", rec
            except ValueError:
                return False, f"plugin_approval_expiry_invalid:{plugin_id}", rec
        if required_capability is not None and required_capability not in rec.declared_capabilities:
            return False, f"plugin_capability_denied:{required_capability}", rec

        krow = conn.execute(
            "SELECT status, trust_level FROM agent.plugin_publisher_keys "
            "WHERE tenant_id = %s::uuid AND key_id = %s::uuid",
            (tenant_id, rec.signing_key_id),
        ).fetchone()
        if krow is None:
            return False, f"plugin_signing_key_missing:{rec.signing_key_id}", rec
        kstatus = str(krow["status"] if isinstance(krow, dict) else krow[0])
        if kstatus == "revoked":
            return False, f"plugin_signing_key_revoked:{rec.signing_key_id}", rec
    return True, "ok", rec


class PluginRuntimeBinder:
    """Workspace-scoped, atomic runtime binder for enabled plugins (R16-06 / R17-04 B16-04 & B16-05).

    - Keys all bindings strictly by (tenant_id, workspace_id, plugin_id) so syncing Workspace B
      NEVER unbinds Workspace A's plugins.
    - Performs atomic version swaps (registers new tools before revoking obsolete keys).
    - Tracks real callable executors and fails closed if an executor is unavailable.
    """

    def __init__(self) -> None:
        self._bound_tools: dict[tuple[str, str, str], list[str]] = {}
        self._bound_hooks: dict[tuple[str, str, str], list[str]] = {}
        self._bound_meta: dict[tuple[str, str, str], dict[str, Any]] = {}
        self._tool_meta: dict[str, dict[str, Any]] = {}
        self._tool_executors: dict[str, Callable[[dict[str, Any]], Any]] = {}

    @staticmethod
    def tool_key_for(*, tenant_id: str, workspace_id: str, plugin_id: str, tool_name: str) -> str:
        t_ns = tenant_id.replace("-", "")[:12]
        w_ns = workspace_id.replace("-", "")[:12]
        return f"plugin.{t_ns}.{w_ns}.{plugin_id}.{tool_name}"

    def bind_enabled_plugin(
        self,
        record: PluginRecord,
        *,
        hook_registry: Any | None = None,
        hook_handlers: dict[str, Any] | None = None,
        tool_executors: dict[str, Callable[[dict[str, Any]], Any]] | None = None,
    ) -> dict[str, list[str]]:
        if record.status != "enabled":
            raise PluginLifecycleError(
                f"only enabled plugins may be bound into runtime registries (status={record.status!r})"
            )
        from aiagent_domain.tool_registry import ToolContractVersion, ToolManifest, ToolProviderIdentity
        from aiagent_domain.tools import get_tool_registry

        tool_reg = get_tool_registry()
        provider = ToolProviderIdentity(
            provider_id=f"plugin:{record.plugin_id}",
            kind="plugin",
            version=record.version,
            owner_campaign="CAMP-B",
        )
        key = (record.tenant_id, record.workspace_id, record.plugin_id)
        old_tools = list(self._bound_tools.get(key, []))
        old_hooks = list(self._bound_hooks.get(key, []))

        bound_tool_keys: list[str] = []
        raw_tools = record.manifest.get("tools", ())
        for t in raw_tools:
            t_name = str(t.get("name", "") if isinstance(t, dict) else t).strip()
            if not t_name:
                continue
            tool_key = self.tool_key_for(
                tenant_id=record.tenant_id,
                workspace_id=record.workspace_id,
                plugin_id=record.plugin_id,
                tool_name=t_name,
            )
            raw_risk = (t.get("risk_class") if isinstance(t, dict) else None) or "write_reversible"
            risk_class = (
                raw_risk if raw_risk in ("read", "write_reversible", "external_irreversible") else "write_reversible"
            )
            tool_reg.register(
                ToolManifest(
                    tool_key=tool_key,
                    contract_version=ToolContractVersion(1, 0, 0),
                    provider=provider,
                    risk_class=risk_class,
                    approval_required=(risk_class == "external_irreversible"),
                    executor=f"plugin:{record.plugin_id}:{t_name}",
                    parameters_schema={"type": "object", "properties": {}},
                    capabilities=frozenset(record.declared_capabilities),
                    authority_scope="workspace",
                    description=f"Plugin {record.plugin_id} v{record.version} tool {t_name}",
                ),
                profiles=("default", "analyst", "researcher"),
                builtin=False,
            )
            if tool_reg.is_revoked(tool_key):
                tool_reg.unrevoke(tool_key)
            self._tool_meta[tool_key] = {
                "tenant_id": record.tenant_id,
                "workspace_id": record.workspace_id,
                "plugin_id": record.plugin_id,
                "version": record.version,
                "content_digest": record.content_digest,
                "tool_name": t_name,
                "capabilities": tuple(record.declared_capabilities),
                "signing_key_id": record.signing_key_id,
                "trust_level": record.trust_level,
            }
            if tool_executors and t_name in tool_executors:
                self._tool_executors[tool_key] = tool_executors[t_name]
            bound_tool_keys.append(tool_key)

        new_tool_set = set(bound_tool_keys)
        for old_tk in old_tools:
            if old_tk not in new_tool_set:
                tool_reg.revoke(old_tk, reason=f"plugin {record.plugin_id!r} upgraded to v{record.version}")
                self._tool_meta.pop(old_tk, None)
                self._tool_executors.pop(old_tk, None)

        bound_hook_ids: list[str] = []
        if hook_registry is not None and hook_handlers:
            for hid, cb in hook_handlers.items():
                hook_registry.register(
                    hook_id=hid,
                    handler=cb,
                    source_kind="plugin",
                    source_id=record.plugin_id,
                )
                bound_hook_ids.append(hid)
        new_hook_set = set(bound_hook_ids)
        if hook_registry is not None:
            for old_hid in old_hooks:
                if old_hid not in new_hook_set:
                    hook_registry.unregister(hook_id=old_hid, source_kind="plugin", source_id=record.plugin_id)

        self._bound_tools[key] = bound_tool_keys
        self._bound_hooks[key] = bound_hook_ids
        self._bound_meta[key] = {
            "version": record.version,
            "content_digest": record.content_digest,
            "signing_key_id": record.signing_key_id,
            "trust_level": record.trust_level,
        }
        return {"tools": bound_tool_keys, "hooks": bound_hook_ids}

    def register_tool_executor(
        self,
        *,
        tenant_id: str,
        workspace_id: str,
        plugin_id: str,
        tool_name: str,
        executor: Callable[[dict[str, Any]], Any],
    ) -> str:
        tool_key = self.tool_key_for(
            tenant_id=tenant_id, workspace_id=workspace_id, plugin_id=plugin_id, tool_name=tool_name
        )
        self._tool_executors[tool_key] = executor
        return tool_key

    def get_tool_meta(self, tool_key: str) -> dict[str, Any] | None:
        meta = self._tool_meta.get(tool_key)
        return dict(meta) if meta is not None else None

    def get_tool_executor(self, tool_key: str) -> Callable[[dict[str, Any]], Any] | None:
        return self._tool_executors.get(tool_key)

    def execute_plugin_tool(
        self,
        db: Any,
        *,
        tenant_id: str,
        workspace_id: str,
        plugin_id: str,
        tool_name: str,
        args: dict[str, Any],
        required_capability: str | None = None,
    ) -> dict[str, Any]:
        """Execute a bound plugin tool ONLY after live DB authority verification and real executor lookup."""
        tool_key = self.tool_key_for(
            tenant_id=tenant_id, workspace_id=workspace_id, plugin_id=plugin_id, tool_name=tool_name
        )
        meta = self._tool_meta.get(tool_key)
        if meta is None:
            raise PluginPermissionError(f"plugin_tool_not_bound:{tool_key}")
        ok, reason, _rec = verify_plugin_execution_authority(
            db,
            tenant_id=tenant_id,
            workspace_id=workspace_id,
            plugin_id=plugin_id,
            expected_version=str(meta["version"]),
            expected_digest=str(meta["content_digest"]),
            required_capability=required_capability,
        )
        if not ok:
            raise PluginPermissionError(reason)
        ex = self._tool_executors.get(tool_key)
        if ex is None:
            raise PluginLifecycleError(f"plugin_executor_unavailable:{tool_key}")
        out = ex(dict(args))
        return out if isinstance(out, dict) else {"result": out}

    def unbind_plugin(
        self,
        *,
        tenant_id: str,
        plugin_id: str,
        workspace_id: str | None = None,
        hook_registry: Any | None = None,
    ) -> dict[str, list[str]]:
        from aiagent_domain.tools import get_tool_registry

        tool_reg = get_tool_registry()
        target_keys = [
            k
            for k in list(self._bound_tools.keys() | self._bound_hooks.keys())
            if k[0] == tenant_id and k[2] == plugin_id and (workspace_id is None or k[1] == workspace_id)
        ]
        revoked_tools: list[str] = []
        removed_hooks: list[str] = []
        for key in target_keys:
            for tk in self._bound_tools.pop(key, []):
                tool_reg.revoke(tk, reason=f"plugin {plugin_id!r} unbound/revoked")
                self._tool_meta.pop(tk, None)
                self._tool_executors.pop(tk, None)
                revoked_tools.append(tk)
            for hid in self._bound_hooks.pop(key, []):
                if hook_registry is not None:
                    hook_registry.unregister(hook_id=hid, source_kind="plugin", source_id=plugin_id)
                removed_hooks.append(hid)
            self._bound_meta.pop(key, None)

        return {"revoked_tools": revoked_tools, "removed_hooks": removed_hooks}

    def is_plugin_bound(
        self,
        *,
        tenant_id: str,
        plugin_id: str,
        workspace_id: str | None = None,
    ) -> bool:
        for k in self._bound_tools.keys() | self._bound_hooks.keys():
            if (
                k[0] == tenant_id
                and k[2] == plugin_id
                and (workspace_id is None or k[1] == workspace_id)
                and (self._bound_tools.get(k) or self._bound_hooks.get(k))
            ):
                return True
        return False

    def sync_workspace_plugins(
        self,
        db: Any,
        *,
        tenant_id: str,
        workspace_id: str,
        hook_registry: Any | None = None,
    ) -> dict[str, list[str]]:
        """Sync enabled/revoked plugin bindings strictly for (tenant_id, workspace_id) without touching other workspaces."""
        store = PostgresPluginStore(db)
        pkgs = store.list_packages(tenant_id, workspace_id=workspace_id)
        enabled_by_id: dict[str, PluginRecord] = {}
        bound_all: list[str] = []
        unbound_all: list[str] = []
        for p in pkgs:
            if p.status == "enabled":
                ok, _reason, _ = verify_plugin_execution_authority(
                    db,
                    tenant_id=tenant_id,
                    workspace_id=workspace_id,
                    plugin_id=p.plugin_id,
                    expected_version=p.version,
                    expected_digest=p.content_digest,
                )
                if not ok:
                    continue
                enabled_by_id[p.plugin_id] = p
                key = (tenant_id, workspace_id, p.plugin_id)
                cur_meta = self._bound_meta.get(key)
                if (
                    cur_meta is None
                    or cur_meta.get("version") != p.version
                    or cur_meta.get("content_digest") != p.content_digest
                ):
                    res = self.bind_enabled_plugin(p, hook_registry=hook_registry)
                    bound_all.extend(res["tools"])
        for tid, wid, pid in list(self._bound_tools.keys()):
            if tid == tenant_id and wid == workspace_id and pid not in enabled_by_id:
                res_u = self.unbind_plugin(tenant_id=tid, workspace_id=wid, plugin_id=pid, hook_registry=hook_registry)
                unbound_all.extend(res_u["revoked_tools"])
        return {"bound_tools": bound_all, "unbound_tools": unbound_all}


DEFAULT_PLUGIN_RUNTIME_BINDER = PluginRuntimeBinder()
