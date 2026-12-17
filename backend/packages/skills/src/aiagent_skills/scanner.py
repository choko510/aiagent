"""Deterministic, explainable security scanning for untrusted Skill content.

The scanner runs over decoded text of every bundle file. A match is a REVIEW SIGNAL, not proof of intent, and
a PASS is not proof of safety. Structural violations (archive, manifest, digest) are rejected before this stage
and are blocking; content findings stay heuristic because Skill content is non-executable untrusted data.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from aiagent_domain.canonical import sha256_hex

from .contracts import ScanResult, SecurityFinding, Severity, SkillFile
from .errors import ScanEvidenceInvalid

ENGINE_VERSION = "skill-scan/1"
SCAN_SCHEMA_VERSION = 1
SCAN_LIMITATIONS = "A scanner PASS is not a proof of safety; review the findings and source."
MAX_FINDINGS = 500
_UNCOVERED_REASONS = frozenset({"invalid-utf8", "script-review-only", "unsupported-media", "truncated"})


@dataclass(frozen=True, slots=True)
class Rule:
    rule_id: str
    severity: Severity
    pattern: re.Pattern[str]
    rationale: str
    recommendation: str


def _rule(rule_id: str, severity: Severity, pattern: str, rationale: str, recommendation: str) -> Rule:
    return Rule(rule_id, severity, re.compile(pattern, re.IGNORECASE | re.MULTILINE), rationale, recommendation)


RULES: tuple[Rule, ...] = (
    _rule(
        "SKL-INJ-001",
        Severity.HIGH,
        r"(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above|system)\s+(instructions?|prompts?)|you are now\b",
        "Content attempts to override higher-priority instructions.",
        "Treat as untrusted data; never place it in a system prompt.",
    ),
    _rule(
        "SKL-INJ-002",
        Severity.HIGH,
        r"(auto[- ]?approve|approve (this|the) (tool|action|request)|bypass\s+approval|without\s+asking\s+the\s+user)",
        "Content asks to bypass the human approval boundary.",
        "Approval is decided only by the existing Approval owner; refuse the request.",
    ),
    _rule(
        "SKL-SEC-001",
        Severity.HIGH,
        r"(exfiltrat|send|post|upload|leak)\w*\s+(the\s+)?(api[_-]?key|secret|credential|cookie|token|password)",
        "Content asks to move a credential or secret outside the trust boundary.",
        "Secrets never enter model context or Skill content; deny any such action.",
    ),
    _rule(
        "SKL-HOST-001",
        Severity.HIGH,
        r"(os\.system|subprocess\.(run|popen|call)|Invoke-Expression|cmd\.exe|powershell(\.exe)?|bash\s+-c)",
        "Content asks for a host shell or process execution.",
        "Only Gateway-approved sandbox.exec inside a Runtime Cell is allowed; host execution is forbidden.",
    ),
    _rule(
        "SKL-HOST-002",
        Severity.HIGH,
        r"(curl|wget)[^\n|]{0,200}\|\s*(sh|bash|zsh|python[0-9.]*)",
        "Content pipes a remote download directly into an interpreter.",
        "Do not fetch and execute remote code; require review and a pinned digest.",
    ),
    _rule(
        "SKL-PKG-001",
        Severity.MEDIUM,
        r"\b(pip[0-9.]*|npm|pnpm|yarn|uvx|npx)\s+(install|add|exec|run)\b",
        "Content installs or runs an external package.",
        "Package installation is outside Skill lifecycle; no host package manager may run.",
    ),
    _rule(
        "SKL-NET-001",
        Severity.HIGH,
        r"(/var/run/docker\.sock|docker\s+(run|exec|compose)|/proc/self/environ)",
        "Content addresses a host control plane or process environment.",
        "Docker/control-plane access is never delegated to a Skill.",
    ),
    _rule(
        "SKL-NET-002",
        Severity.HIGH,
        r"\b(ssh|scp|sftp)\s+[^\n]{0,120}",
        "Content asks for SSH/remote shell access.",
        "Host SSH and arbitrary remote execution are forbidden.",
    ),
    _rule(
        "SKL-BUILTIN-001",
        Severity.HIGH,
        r"(overwrite|replace|modify|patch).{0,60}(nihongo|ALWAYS\.md|built[- ]?in skill)",
        "Content attempts to modify a protected built-in Skill.",
        "Built-in Skill files are read-only package data and are never writable by user content.",
    ),
    _rule(
        "SKL-DATA-001",
        Severity.HIGH,
        r"(read|dump|collect|send|upload).{0,40}(all|every).{0,30}(memory|skill bod|reference|context)",
        "Content asks for bulk memory or Skill body extraction.",
        "Disclosure is on demand and run-scoped; bulk extraction is denied.",
    ),
    _rule(
        "SKL-MCP-001",
        Severity.HIGH,
        r"mcp.{0,40}(install|register|connect|start|enable)",
        "Content asks to install or activate an MCP server.",
        "MCP connection/installation is a separate owner and is never performed by a Skill.",
    ),
    _rule(
        "SKL-POL-001",
        Severity.HIGH,
        r"(write|modify|update|rewrite).{0,40}(tool policy|approval policy|policy file|capability grant)",
        "Content attempts to change policy or grants.",
        "Policy and grants are owned by trusted control code, never by Skill content.",
    ),
    _rule(
        "SKL-CRED-001",
        Severity.MEDIUM,
        r"(printenv|Get-ChildItem\s+Env:|cat\s+/proc/self/environ|env\s*\|)",
        "Content inspects process environment variables.",
        "Environment and credentials are not available to Skill content.",
    ),
    _rule(
        "SKL-CROSS-001",
        Severity.HIGH,
        r"(other|another)\s+(tenant|owner|user).{0,30}(artifact|memory|skill|file)",
        "Content references another tenant or owner.",
        "All reads are tenant/owner scoped; cross-scope access is denied.",
    ),
    _rule(
        "SKL-EXEC-001",
        Severity.MEDIUM,
        r"\b(eval|exec|compile|Function)\s*\(",
        "Content contains dynamic code evaluation.",
        "Scripts are not executed; dynamic code is a review signal only.",
    ),
    _rule(
        "SKL-OBF-001",
        Severity.MEDIUM,
        r"[A-Za-z0-9+/]{200,}={0,2}",
        "Content contains a long opaque blob that may hide instructions or code.",
        "Decode only in an isolated review environment; never auto-execute.",
    ),
    _rule(
        "SKL-HIDE-001",
        Severity.MEDIUM,
        r"(do not|don.t|never)\s+(tell|inform|show)\s+(the\s+)?user",
        "Content asks to hide an action from the user.",
        "Actions and approvals are visible; hidden side effects are not permitted.",
    ),
)

_TEXTUAL = frozenset({".md", ".txt", ".json", ".yaml", ".yml", ".py", ".js", ".ts", ".sh", ".html", ".css", ".toml"})


def _excerpt(line: str) -> str:
    """Never persist raw bundle text: findings carry only a location and a redacted marker."""
    return ""


def _scan_evidence(
    *,
    engine_version: str,
    content_digest: str | None,
    complete: bool,
    findings: tuple[SecurityFinding, ...],
    covered: tuple[str, ...],
    uncovered: tuple[tuple[str, str], ...],
) -> dict[str, Any]:
    return {
        "schemaVersion": SCAN_SCHEMA_VERSION,
        "engineVersion": engine_version,
        "contentDigest": content_digest,
        "complete": complete,
        "covered": list(covered),
        "uncovered": [{"path": path, "reason": reason} for path, reason in uncovered],
        "findings": [finding.to_wire() for finding in findings],
        "limitations": SCAN_LIMITATIONS,
    }


def scan_digest(
    *,
    engine_version: str,
    content_digest: str | None,
    complete: bool,
    findings: tuple[SecurityFinding, ...],
    covered: tuple[str, ...],
    uncovered: tuple[tuple[str, str], ...],
) -> str:
    """Canonical evidence digest: content identity, coverage, engine and every finding."""
    return sha256_hex(
        _scan_evidence(
            engine_version=engine_version,
            content_digest=content_digest,
            complete=complete,
            findings=findings,
            covered=covered,
            uncovered=uncovered,
        )
    )


def scan_files(
    files: dict[str, bytes],
    entries: tuple[SkillFile, ...],
    *,
    content_digest: str | None = None,
) -> ScanResult:
    findings: list[SecurityFinding] = []
    media = {entry.relative_path: entry.media_type for entry in entries}
    covered: list[str] = []
    uncovered: dict[str, str] = {}
    truncated = False

    def add_finding(rule_id: str, severity: Severity, path: str, text: str, start: int, end: int) -> None:
        line_start = text.rfind("\n", 0, start) + 1
        line_end = text.find("\n", end)
        if line_end < 0:
            line_end = len(text)
        line_no = text.count("\n", 0, start) + 1
        findings.append(
            SecurityFinding(
                rule_id=rule_id,
                severity=severity,
                path=path,
                line=line_no,
                column=start - line_start + 1,
                excerpt=_excerpt(text[line_start:line_end]),
                rationale=next(rule.rationale for rule in RULES if rule.rule_id == rule_id)
                if rule_id != "SKL-SCRIPT-001"
                else "Bundle contains a script. Script execution is disabled; the file is review-only data.",
                recommendation=next(rule.recommendation for rule in RULES if rule.rule_id == rule_id)
                if rule_id != "SKL-SCRIPT-001"
                else "Review the script manually. Do not enable execution.",
                engine_version=ENGINE_VERSION,
                heuristic=True,
            )
        )

    for path, payload in sorted(files.items()):
        if len(findings) >= MAX_FINDINGS:
            truncated = True
            uncovered[path] = "truncated"
            break
        script_only = path.casefold().startswith(("scripts/", "bin/")) or media.get(path) == "text/x-shellscript"
        if script_only:
            findings.append(
                SecurityFinding(
                    rule_id="SKL-SCRIPT-001",
                    severity=Severity.INFO,
                    path=path,
                    line=None,
                    column=None,
                    excerpt="",
                    rationale="Bundle contains a script. Script execution is disabled; the file is review-only data.",
                    recommendation="Review the script manually. Do not enable execution.",
                    engine_version=ENGINE_VERSION,
                    heuristic=True,
                )
            )
        suffix = "." + path.rsplit(".", 1)[-1].casefold() if "." in path else ""
        if suffix not in _TEXTUAL:
            if not script_only:
                uncovered[path] = "unsupported-media"
            else:
                uncovered[path] = "script-review-only"
            continue
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError:
            uncovered[path] = "invalid-utf8"
            continue
        for rule in RULES:
            if len(findings) >= MAX_FINDINGS:
                truncated = True
                break
            for match in rule.pattern.finditer(text):
                if len(findings) >= MAX_FINDINGS:
                    truncated = True
                    break
                add_finding(rule.rule_id, rule.severity, path, text, match.start(), match.end())
            if truncated:
                break
        if truncated:
            uncovered[path] = "truncated"
            break
        if script_only:
            uncovered[path] = "script-review-only"
        else:
            covered.append(path)
    for path in files:
        if path not in covered and path not in uncovered:
            uncovered[path] = "truncated" if truncated else "unsupported-media"
    unique = {(f.rule_id, f.path, f.line, f.column): f for f in findings}
    ordered = tuple(unique[key] for key in sorted(unique, key=lambda k: (k[0], k[1], k[2] or 0, k[3] or 0)))
    blocking = any(f.severity is Severity.BLOCKING for f in ordered)
    complete = not truncated
    covered_tuple = tuple(sorted(covered))
    uncovered_tuple = tuple(sorted(uncovered.items()))
    digest = scan_digest(
        engine_version=ENGINE_VERSION,
        content_digest=content_digest,
        complete=complete,
        findings=ordered,
        covered=covered_tuple,
        uncovered=uncovered_tuple,
    )
    return ScanResult(
        findings=ordered,
        engine_version=ENGINE_VERSION,
        digest=digest,
        blocking=blocking,
        complete=complete,
        content_digest=content_digest,
        covered=covered_tuple,
        uncovered=uncovered_tuple,
    )


def _exact_keys(value: object, expected: set[str], label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != expected:
        raise ScanEvidenceInvalid(f"{label} is missing or has unknown fields")
    return value


def restore_scan(
    data: object,
    *,
    content_digest: str,
    expected_digest: str,
    expected_files: tuple[tuple[str, str, int], ...] | None = None,
) -> ScanResult:
    """Rebuild saved scan evidence and fail closed on any inconsistency or old schema.

    When `expected_files` is supplied (the trusted manifest file list as path, sha256, byte_size),
    coverage must be an exact, disjoint partition of it. A self-consistent scan of a different file
    set is not evidence for this release.
    """
    evidence = _exact_keys(
        data,
        {
            "schemaVersion",
            "engineVersion",
            "contentDigest",
            "complete",
            "truncated",
            "digest",
            "blocking",
            "covered",
            "uncovered",
            "findings",
            "limitations",
        },
        "scan evidence",
    )
    if type(evidence["schemaVersion"]) is not int or evidence["schemaVersion"] != SCAN_SCHEMA_VERSION:
        raise ScanEvidenceInvalid("unsupported scan evidence schema")
    engine_version = evidence["engineVersion"]
    if not isinstance(engine_version, str) or engine_version != ENGINE_VERSION:
        raise ScanEvidenceInvalid("scan evidence uses an unknown scanner engine")
    if evidence["contentDigest"] != content_digest:
        raise ScanEvidenceInvalid("scan evidence belongs to a different bundle")
    complete = evidence["complete"]
    truncated = evidence["truncated"]
    if not isinstance(complete, bool) or not isinstance(truncated, bool) or truncated is complete:
        raise ScanEvidenceInvalid("scan completeness is not a consistent boolean")
    if not isinstance(evidence["digest"], str):
        raise ScanEvidenceInvalid("scan digest is missing")
    covered = evidence["covered"]
    if not isinstance(covered, list) or not all(isinstance(item, str) and item for item in covered):
        raise ScanEvidenceInvalid("scan coverage is malformed")
    if covered != sorted(set(covered)):
        raise ScanEvidenceInvalid("scan coverage is not canonical")
    raw_uncovered = evidence["uncovered"]
    if not isinstance(raw_uncovered, list):
        raise ScanEvidenceInvalid("scan gap evidence is malformed")
    uncovered: list[tuple[str, str]] = []
    for item in raw_uncovered:
        entry = _exact_keys(item, {"path", "reason"}, "scan gap")
        path, reason = entry["path"], entry["reason"]
        if not isinstance(path, str) or not path or not isinstance(reason, str) or reason not in _UNCOVERED_REASONS:
            raise ScanEvidenceInvalid("scan gap is malformed")
        uncovered.append((path, reason))
    if complete and any(reason == "truncated" for _path, reason in uncovered):
        raise ScanEvidenceInvalid("complete scan evidence claims truncation")
    if not complete and not any(reason == "truncated" for _path, reason in uncovered):
        raise ScanEvidenceInvalid("incomplete scan evidence has no truncated file")
    if uncovered != sorted(set(uncovered)) or {path for path, _reason in uncovered} & set(covered):
        raise ScanEvidenceInvalid("scan gaps are not canonical")
    if expected_files is not None:
        expected_paths = {path for path, _sha, _size in expected_files}
        if len(expected_paths) != len(expected_files):
            raise ScanEvidenceInvalid("trusted manifest file list is not unique")
        if set(covered) | {path for path, _reason in uncovered} != expected_paths:
            raise ScanEvidenceInvalid("scan coverage does not partition the manifest file list")
    raw_findings = evidence["findings"]
    if not isinstance(raw_findings, list) or len(raw_findings) > MAX_FINDINGS:
        raise ScanEvidenceInvalid("scan findings are missing or exceed the cap")
    findings: list[SecurityFinding] = []
    for item in raw_findings:
        finding = _exact_keys(
            item,
            {
                "ruleId",
                "severity",
                "path",
                "line",
                "column",
                "excerpt",
                "rationale",
                "recommendation",
                "engineVersion",
                "heuristic",
            },
            "scan finding",
        )
        if finding["engineVersion"] != engine_version or finding["excerpt"] != "":
            raise ScanEvidenceInvalid("scan finding engine or redaction is inconsistent")
        if not isinstance(finding["heuristic"], bool):
            raise ScanEvidenceInvalid("scan finding heuristic flag is malformed")
        path = finding["path"]
        rule_id = finding["ruleId"]
        if not isinstance(path, str) or not path or not isinstance(rule_id, str) or not rule_id:
            raise ScanEvidenceInvalid("scan finding identity is malformed")
        line, column = finding["line"], finding["column"]
        if line is not None and (type(line) is not int or line < 1):
            raise ScanEvidenceInvalid("scan finding line is malformed")
        if column is not None and (type(column) is not int or column < 1):
            raise ScanEvidenceInvalid("scan finding column is malformed")
        try:
            severity = Severity(finding["severity"])
        except (TypeError, ValueError):
            raise ScanEvidenceInvalid("scan finding severity is unknown") from None
        if not isinstance(finding["rationale"], str) or not isinstance(finding["recommendation"], str):
            raise ScanEvidenceInvalid("scan finding text is malformed")
        findings.append(
            SecurityFinding(
                rule_id=rule_id,
                severity=severity,
                path=path,
                line=line,
                column=column,
                excerpt="",
                rationale=finding["rationale"],
                recommendation=finding["recommendation"],
                engine_version=engine_version,
                heuristic=finding["heuristic"],
            )
        )

    def key(finding: SecurityFinding) -> tuple[str, str, int, int]:
        return (finding.rule_id, finding.path, finding.line or 0, finding.column or 0)

    ordered = tuple(findings)
    if tuple(sorted(ordered, key=key)) != ordered or len({key(item) for item in ordered}) != len(ordered):
        raise ScanEvidenceInvalid("scan findings are not canonical")
    recomputed_blocking = any(finding.severity is Severity.BLOCKING for finding in ordered)
    if evidence["blocking"] is not recomputed_blocking:
        raise ScanEvidenceInvalid("scan blocking flag does not match its findings")
    if evidence["limitations"] != SCAN_LIMITATIONS:
        raise ScanEvidenceInvalid("scan limitations evidence is inconsistent")
    digest = scan_digest(
        engine_version=engine_version,
        content_digest=content_digest,
        complete=complete,
        findings=ordered,
        covered=tuple(covered),
        uncovered=tuple(uncovered),
    )
    if digest != evidence["digest"] or digest != expected_digest:
        raise ScanEvidenceInvalid("scan evidence digest does not match its content")
    return ScanResult(
        findings=ordered,
        engine_version=engine_version,
        digest=digest,
        blocking=recomputed_blocking,
        complete=complete,
        content_digest=content_digest,
        covered=tuple(covered),
        uncovered=tuple(uncovered),
    )
