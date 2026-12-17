"""DEV-11 PR Guardian: strict HEAD-verified CI/conflict evaluation + Branch Protection/Ruleset/App ID (R2-08 / R3-10).

Hardens P1-09, R2-08, and R3-10:
- Refuses PASS if live PR head.sha != expected_head_sha (returns STALE_HEAD).
- Paginates check-runs and inspects GitHub commit statuses; returns UNKNOWN if pagination OR status API fails.
- Inspects `/branches/{base}` (`protected` flag), `/branches/{base}/protection/required_status_checks` (preserving
  `app_id`), AND `/rules/branches/{base}` (GitHub Rulesets `required_status_checks`, preserving `integration_id`).
  If `protected=True` and protection/ruleset reads return 403/404 (insufficient permissions), fails closed as UNKNOWN.
- Enforces `app_id` matching on required checks so a forged check from a different GitHub App cannot satisfy a rule.
- Refuses PASS when no authoritative required check policy is available, or on unknown conclusion / mergeable=blocked.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from .contracts import ProjectScope, ScopeDenied, require_sha

_SAFE_BRANCH_RE = re.compile(r"^[A-Za-z0-9._/-]{1,255}$")


def _is_valid_branch_name(branch: str) -> bool:
    if not _SAFE_BRANCH_RE.fullmatch(branch) or branch.startswith(("/", "-")) or branch.endswith("/"):
        return False
    lowered = branch.lower()
    if "%2e" in lowered or "%2f" in lowered or "%5c" in lowered or "%00" in lowered:
        return False
    segs = branch.split("/")
    return not any(s in ("", ".", "..") for s in segs)


_FAIL_CONCLUSIONS = frozenset({"failure", "timed_out", "action_required", "cancelled", "stale"})
_KNOWN_CONCLUSIONS = _FAIL_CONCLUSIONS | {"success", "neutral", "skipped"}
_PASS_MERGEABLE_STATES = frozenset({"clean"})
_BLOCKED_MERGEABLE_STATES = frozenset({"blocked", "behind", "draft", "unstable"})
_MAX_CHECK_PAGES = 10
_PER_PAGE = 100


@dataclass(frozen=True, slots=True)
class RequiredCheckRule:
    """Authoritative required CI check rule, optionally pinned to a specific GitHub App ID (R3-10)."""

    context: str
    app_id: int | None = None


@dataclass(frozen=True, slots=True)
class GuardianEvaluation:
    ci_state: str  # PASS | PENDING | FAIL | CONFLICT | STALE_HEAD | UNKNOWN | ESCALATED_LIMIT_REACHED
    failing_checks: tuple[str, ...]
    missing_required_checks: tuple[str, ...]
    observed_head_sha: str | None
    mergeable_state: str
    should_repair: bool
    escalated: bool
    merge_readiness: str = "UNKNOWN"  # MERGEABLE | CONFLICT | PENDING | BLOCKED | UNKNOWN
    observed_at: str | None = None
    protection_revision: str | None = None
    expected_base_branch: str | None = None


def _classify_merge_readiness(mergeable: Any, mergeable_state: str) -> str:
    """Separately classify PR merge readiness using an explicit PASS allowlist (R4-07)."""
    if mergeable is False or mergeable_state == "dirty":
        return "CONFLICT"
    if mergeable is None or mergeable_state == "unknown":
        return "PENDING"
    if mergeable is True and mergeable_state in _PASS_MERGEABLE_STATES:
        return "MERGEABLE"
    if mergeable_state in _BLOCKED_MERGEABLE_STATES:
        return "BLOCKED"
    return "UNKNOWN"


def _merge_required_rules(
    required_checks: Sequence[str],
    required_check_rules: Sequence[RequiredCheckRule],
) -> tuple[RequiredCheckRule, ...]:
    merged: list[RequiredCheckRule] = []
    seen: set[tuple[str, int | None]] = set()
    for rule in required_check_rules:
        ctx = rule.context.strip()
        if not ctx:
            continue
        key = (ctx, rule.app_id)
        if key not in seen:
            seen.add(key)
            merged.append(RequiredCheckRule(ctx, rule.app_id))
    for name in required_checks:
        ctx = name.strip()
        if not ctx:
            continue
        # If an app-pinned rule already covers this context, keep the stricter app-pinned rule.
        if any(r.context == ctx for r in merged):
            continue
        key = (ctx, None)
        if key not in seen:
            seen.add(key)
            merged.append(RequiredCheckRule(ctx, None))
    return tuple(merged)


def evaluate_pr_checks(  # noqa: PLR0911, PLR0912, PLR0915
    *,
    pr_payload: dict[str, Any],
    check_runs_payload: dict[str, Any],
    expected_head_sha: str | None = None,
    commit_status_payload: dict[str, Any] | None = None,
    commit_status_ok: bool = True,
    required_checks: Sequence[str] = (),
    required_check_rules: Sequence[RequiredCheckRule] = (),
    repair_attempts: int,
    max_repair_attempts: int,
    pagination_complete: bool = True,
) -> GuardianEvaluation:
    """Pure fail-closed evaluation of GitHub PR, check-runs (with App ID), and commit statuses."""
    all_rules = _merge_required_rules(required_checks, required_check_rules)
    rule_names = tuple(r.context for r in all_rules)

    head_obj = pr_payload.get("head")
    observed_sha = str(head_obj.get("sha") or "") if isinstance(head_obj, dict) else None
    if expected_head_sha is not None:
        require_sha(expected_head_sha)
        if not observed_sha or observed_sha != expected_head_sha:
            return GuardianEvaluation(
                ci_state="STALE_HEAD",
                failing_checks=(),
                missing_required_checks=rule_names,
                observed_head_sha=observed_sha,
                mergeable_state=str(pr_payload.get("mergeable_state") or "unknown").lower(),
                should_repair=False,
                escalated=False,
            )

    mergeable_state = str(pr_payload.get("mergeable_state") or "unknown").lower()
    mergeable = pr_payload.get("mergeable")
    merge_readiness = _classify_merge_readiness(mergeable, mergeable_state)
    if merge_readiness == "CONFLICT":
        exhausted = repair_attempts >= max_repair_attempts
        return GuardianEvaluation(
            ci_state="ESCALATED_LIMIT_REACHED" if exhausted else "CONFLICT",
            failing_checks=("merge_conflict",),
            missing_required_checks=(),
            observed_head_sha=observed_sha,
            mergeable_state=mergeable_state,
            should_repair=not exhausted,
            escalated=exhausted,
            merge_readiness="CONFLICT",
        )

    runs = check_runs_payload.get("check_runs")
    if not isinstance(runs, list):
        return GuardianEvaluation(
            "UNKNOWN", (), rule_names, observed_sha, mergeable_state, False, False, merge_readiness
        )

    total_count = check_runs_payload.get("total_count")
    if not pagination_complete or (isinstance(total_count, int) and total_count > len(runs)):
        return GuardianEvaluation(
            "UNKNOWN", (), rule_names, observed_sha, mergeable_state, False, False, merge_readiness
        )

    failing: list[str] = []
    pending = False
    unknown_conclusion = False
    succeeded_names: set[str] = set()
    succeeded_app_checks: set[tuple[str, int]] = set()

    for r in runs:
        if not isinstance(r, dict):
            unknown_conclusion = True
            continue
        name = str(r.get("name") or "").strip() or "check"
        status = str(r.get("status") or "").lower()
        conclusion = str(r.get("conclusion") or "").lower()
        app_obj = r.get("app")
        app_id = app_obj.get("id") if isinstance(app_obj, dict) and type(app_obj.get("id")) is int else None
        if status != "completed":
            pending = True
        elif conclusion in _FAIL_CONCLUSIONS:
            failing.append(name)
        elif conclusion == "success":
            succeeded_names.add(name)
            if app_id is not None:
                succeeded_app_checks.add((name, app_id))
        elif conclusion in ("neutral", "skipped"):
            continue
        elif conclusion not in _KNOWN_CONCLUSIONS:
            unknown_conclusion = True

    if not commit_status_ok:
        unknown_conclusion = True
    elif commit_status_payload is not None:
        statuses = commit_status_payload.get("statuses")
        status_total = commit_status_payload.get("total_count")
        agg_state = str(commit_status_payload.get("state") or "").strip().lower()
        if not isinstance(statuses, list):
            unknown_conclusion = True
        else:
            if type(status_total) is int and status_total > len(statuses):
                unknown_conclusion = True
            for st_item in statuses:
                if not isinstance(st_item, dict):
                    unknown_conclusion = True
                    continue
                ctx = str(st_item.get("context") or "status")
                state = str(st_item.get("state") or "").lower()
                if state in ("failure", "error"):
                    failing.append(ctx)
                elif state == "pending":
                    pending = True
                elif state == "success":
                    succeeded_names.add(ctx)
                else:
                    unknown_conclusion = True
            # R4-07: Cross-check aggregate commit status `state` against individual `statuses` & `total_count`.
            if agg_state in ("failure", "error"):
                if not failing:
                    failing.append("commit_status:aggregate")
            elif agg_state == "pending":
                # GitHub returns state="pending" with total_count=0/statuses=[] when no commit statuses exist.
                if len(statuses) > 0 or (type(status_total) is int and status_total > 0):
                    pending = True
            elif agg_state == "success":
                if len(statuses) == 0 and (status_total is None or (type(status_total) is int and status_total > 0)):
                    unknown_conclusion = True
            elif agg_state:
                unknown_conclusion = True

    if failing:
        exhausted = repair_attempts >= max_repair_attempts
        return GuardianEvaluation(
            ci_state="ESCALATED_LIMIT_REACHED" if exhausted else "FAIL",
            failing_checks=tuple(dict.fromkeys(failing)),
            missing_required_checks=(),
            observed_head_sha=observed_sha,
            mergeable_state=mergeable_state,
            should_repair=not exhausted,
            escalated=exhausted,
            merge_readiness=merge_readiness,
        )

    missing_list: list[str] = []
    for rule in all_rules:
        if rule.app_id is not None:
            if (rule.context, rule.app_id) not in succeeded_app_checks:
                missing_list.append(f"{rule.context}(app:{rule.app_id})")
        elif rule.context not in succeeded_names:
            missing_list.append(rule.context)
    missing_req = tuple(missing_list)

    if pending or merge_readiness == "PENDING":
        return GuardianEvaluation(
            ci_state="PENDING",
            failing_checks=(),
            missing_required_checks=missing_req,
            observed_head_sha=observed_sha,
            mergeable_state=mergeable_state,
            should_repair=False,
            escalated=False,
            merge_readiness=merge_readiness,
        )

    # R2-08 / R3-10 / R4-07: Require complete authoritative required check policy, exact App ID match,
    # complete commit status visibility, AND explicit allowlisted merge_readiness == "MERGEABLE" for PASS.
    if unknown_conclusion or not all_rules or missing_req or merge_readiness != "MERGEABLE" or not succeeded_names:
        return GuardianEvaluation(
            ci_state="UNKNOWN",
            failing_checks=(),
            missing_required_checks=missing_req,
            observed_head_sha=observed_sha,
            mergeable_state=mergeable_state,
            should_repair=False,
            escalated=False,
            merge_readiness=merge_readiness,
        )

    return GuardianEvaluation(
        ci_state="PASS",
        failing_checks=(),
        missing_required_checks=(),
        observed_head_sha=observed_sha,
        mergeable_state=mergeable_state,
        should_repair=False,
        escalated=False,
        merge_readiness="MERGEABLE",
    )


class PrGuardian:
    """Inspects PR, paginated check-runs, commit statuses, branch protection, and rulesets via Sentinel GET transport."""

    def __init__(self, read_transport: Callable[[ProjectScope, str, str], tuple[int, Any]]) -> None:
        self._read = read_transport

    def _fetch_branch_protection_checks(  # noqa: PLR0912
        self, scope: ProjectScope, intent_ref: str, base_branch: str | None
    ) -> tuple[tuple[RequiredCheckRule, ...], bool]:
        """Fetch required status check rules from BOTH Branch Protection and GitHub Rulesets, preserving App IDs (R3-10)."""
        if not base_branch:
            return (), True

        # 1. Inspect branch metadata to distinguish genuinely unprotected branches from 404 due to missing permissions.
        st_br, br_data = self._read(scope, intent_ref, f"/repos/{scope.repository}/branches/{base_branch}")
        if st_br != 200 or not isinstance(br_data, dict):
            return (), False
        is_protected = bool(br_data.get("protected", False))

        rules: list[RequiredCheckRule] = []

        # 2. Classic Branch Protection required_status_checks (preserving app_id per check)
        st_bp, bp_data = self._read(
            scope,
            intent_ref,
            f"/repos/{scope.repository}/branches/{base_branch}/protection/required_status_checks",
        )
        if st_bp == 200 and isinstance(bp_data, dict):
            raw_checks = bp_data.get("checks")
            if isinstance(raw_checks, list):
                for item in raw_checks:
                    if isinstance(item, dict) and isinstance(item.get("context"), str) and item["context"].strip():
                        raw_app = item.get("app_id")
                        app_id = raw_app if type(raw_app) is int and raw_app > 0 else None
                        rules.append(RequiredCheckRule(item["context"].strip(), app_id))
            raw_contexts = bp_data.get("contexts")
            if isinstance(raw_contexts, list):
                for ctx in raw_contexts:
                    if isinstance(ctx, str) and ctx.strip() and not any(r.context == ctx.strip() for r in rules):
                        rules.append(RequiredCheckRule(ctx.strip(), None))
        elif st_bp == 404:
            if is_protected:
                # Branch is protected, yet protection endpoint returned 404 -> could be missing permission OR ruleset-only.
                # Verify rulesets below; if rulesets also yield no rule or fail, fail closed.
                pass
        else:
            return (), False

        # 3. GitHub Rulesets (`/repos/{repo}/rules/branches/{base}`) preserving integration_id
        st_rs, rs_data = self._read(scope, intent_ref, f"/repos/{scope.repository}/rules/branches/{base_branch}")
        ruleset_rules_found = False
        rs_entries: list[Any] | None = None
        if st_rs == 200:
            if isinstance(rs_data, list):
                rs_entries = rs_data
            elif isinstance(rs_data, dict) and isinstance(rs_data.get("items"), list):
                rs_entries = rs_data["items"]
        if rs_entries is not None:
            for entry in rs_entries:
                if not isinstance(entry, dict) or entry.get("type") != "required_status_checks":
                    continue
                params = entry.get("parameters")
                req_list = params.get("required_status_checks") if isinstance(params, dict) else None
                if isinstance(req_list, list):
                    for item in req_list:
                        if isinstance(item, dict) and isinstance(item.get("context"), str) and item["context"].strip():
                            raw_int = item.get("integration_id")
                            app_id = raw_int if type(raw_int) is int and raw_int > 0 else None
                            rules.append(RequiredCheckRule(item["context"].strip(), app_id))
                            ruleset_rules_found = True
        elif st_rs == 404 and not is_protected:
            pass
        else:
            return (), False

        if is_protected and st_bp == 404 and not ruleset_rules_found:
            # Protected branch whose protection rules could not be read (e.g. token lacks administration:read).
            return (), False

        return _merge_required_rules((), rules), True

    @staticmethod
    def _track_unique_ids(items: Sequence[Any], seen_ids: set[int]) -> bool:
        for item in items:
            if isinstance(item, dict) and type(item.get("id")) is int:
                sid = int(item["id"])
                if sid in seen_ids:
                    return False
                seen_ids.add(sid)
        return True

    def _fetch_commit_statuses(
        self, scope: ProjectScope, intent_ref: str, head_sha: str
    ) -> tuple[dict[str, Any] | None, bool]:
        """Fetch and paginate GitHub commit statuses, failing closed if total_count drifts or duplicates appear (R4-07/DEV-J03)."""
        st_status, status_data = self._read(
            scope,
            intent_ref,
            f"/repos/{scope.repository}/commits/{head_sha}/status?per_page={_PER_PAGE}&page=1",
        )
        raw_statuses = status_data.get("statuses") if isinstance(status_data, dict) else None
        if st_status != 200 or not isinstance(status_data, dict) or not isinstance(raw_statuses, list):
            return None, False
        all_statuses = list(raw_statuses)
        status_total = status_data.get("total_count")
        seen_ids: set[int] = set()
        ok = self._track_unique_ids(all_statuses, seen_ids)
        if ok and type(status_total) is int and status_total > len(all_statuses):
            for spage in range(2, _MAX_CHECK_PAGES + 1):
                st_s2, s2_data = self._read(
                    scope,
                    intent_ref,
                    f"/repos/{scope.repository}/commits/{head_sha}/status?per_page={_PER_PAGE}&page={spage}",
                )
                page_st = s2_data.get("statuses") if isinstance(s2_data, dict) else None
                page_total = s2_data.get("total_count") if isinstance(s2_data, dict) else None
                if (
                    st_s2 != 200
                    or not isinstance(page_st, list)
                    or (type(page_total) is int and page_total != status_total)
                    or not self._track_unique_ids(page_st, seen_ids)
                ):
                    ok = False
                    break
                all_statuses.extend(page_st)
                if not page_st or len(all_statuses) >= status_total:
                    break
            if len(all_statuses) < status_total:
                ok = False
        if not ok:
            return None, False
        return (
            {
                **status_data,
                "statuses": all_statuses,
                "total_count": status_total if type(status_total) is int else len(all_statuses),
            },
            True,
        )

    def _paginate_check_runs(
        self, scope: ProjectScope, intent_ref: str, head_sha: str, *, initial_ok: bool
    ) -> tuple[list[dict[str, Any]], int | None, bool]:
        all_runs: list[dict[str, Any]] = []
        total_count: int | None = None
        seen_run_ids: set[int] = set()
        pagination_complete = initial_ok
        for page in range(1, _MAX_CHECK_PAGES + 1):
            st_chk, chk_data = self._read(
                scope,
                intent_ref,
                f"/repos/{scope.repository}/commits/{head_sha}/check-runs?per_page={_PER_PAGE}&page={page}",
            )
            page_runs = chk_data.get("check_runs") if isinstance(chk_data, dict) else None
            if st_chk != 200 or not isinstance(chk_data, dict) or not isinstance(page_runs, list):
                pagination_complete = False
                break
            if isinstance(chk_data.get("total_count"), int):
                if total_count is not None and chk_data["total_count"] != total_count:
                    pagination_complete = False
                    break
                total_count = chk_data["total_count"]
            if not self._track_unique_ids(page_runs, seen_run_ids):
                pagination_complete = False
                break
            all_runs.extend(page_runs)
            if len(page_runs) < _PER_PAGE or (total_count is not None and len(all_runs) >= total_count):
                break
        else:
            if total_count is None or len(all_runs) < total_count:
                pagination_complete = False
        return all_runs, total_count, pagination_complete

    def _resolve_base_branch_checks(
        self, scope: ProjectScope, intent_ref: str, pr_data: dict[str, Any], base_branch: str | None
    ) -> tuple[tuple[RequiredCheckRule, ...], bool]:
        pr_base = pr_data.get("base")
        actual_base: str | None = None
        if isinstance(pr_base, dict) and isinstance(pr_base.get("ref"), str) and pr_base["ref"].strip():
            actual_base = pr_base["ref"].strip()
        if base_branch is not None and (
            not _is_valid_branch_name(base_branch) or (actual_base is not None and actual_base != base_branch)
        ):
            return (), False
        resolved_base = base_branch or actual_base
        if resolved_base is not None and not _is_valid_branch_name(resolved_base):
            return (), False
        return self._fetch_branch_protection_checks(scope, intent_ref, resolved_base)

    def inspect_pr(
        self,
        *,
        scope: ProjectScope,
        intent_ref: str,
        pr_number: int,
        head_sha: str,
        repair_attempts: int,
        max_repair_attempts: int,
        required_checks: Sequence[str] = (),
        base_branch: str | None = None,
    ) -> GuardianEvaluation:
        if pr_number < 1:
            raise ScopeDenied("invalid pr_number")
        require_sha(head_sha)
        observed_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        st_pr, pr_data = self._read(scope, intent_ref, f"/repos/{scope.repository}/pulls/{pr_number}")
        if st_pr != 200 or not isinstance(pr_data, dict):
            return GuardianEvaluation(
                "UNKNOWN",
                (),
                tuple(required_checks),
                None,
                "unknown",
                False,
                False,
                observed_at=observed_at,
                expected_base_branch=base_branch,
            )

        init_head = str((pr_data.get("head") or {}).get("sha") or "") if isinstance(pr_data.get("head"), dict) else ""
        init_base = str((pr_data.get("base") or {}).get("ref") or "") if isinstance(pr_data.get("base"), dict) else ""
        init_merged = bool(pr_data.get("merged", False))
        if base_branch is not None and init_base != base_branch:
            return GuardianEvaluation(
                "UNKNOWN",
                (),
                tuple(required_checks),
                init_head or None,
                str(pr_data.get("mergeable_state") or "unknown").lower(),
                False,
                False,
                observed_at=observed_at,
                expected_base_branch=base_branch,
            )

        bp_rules, bp_ok = self._resolve_base_branch_checks(scope, intent_ref, pr_data, base_branch)
        prot_payload = "|".join(f"{r.context}:{r.app_id or ''}" for r in bp_rules)
        protection_revision = hashlib.sha256(prot_payload.encode("utf-8")).hexdigest()[:16]
        all_runs, total_count, pagination_complete = self._paginate_check_runs(
            scope, intent_ref, head_sha, initial_ok=bp_ok
        )
        merged_status_payload, status_ok = self._fetch_commit_statuses(scope, intent_ref, head_sha)

        # DEV-J03: Re-verify PR head/base/merged state AFTER all protection/check/status pagination completes.
        st_final, final_pr = self._read(scope, intent_ref, f"/repos/{scope.repository}/pulls/{pr_number}")
        final_head = (
            str((final_pr.get("head") or {}).get("sha") or "")
            if isinstance(final_pr, dict) and isinstance(final_pr.get("head"), dict)
            else ""
        )
        final_base = (
            str((final_pr.get("base") or {}).get("ref") or "")
            if isinstance(final_pr, dict) and isinstance(final_pr.get("base"), dict)
            else ""
        )
        final_merged = bool(final_pr.get("merged", False)) if isinstance(final_pr, dict) else False
        if (
            st_final != 200
            or not isinstance(final_pr, dict)
            or final_head != init_head
            or final_head != head_sha
            or final_base != init_base
            or final_merged != init_merged
            or (base_branch is not None and final_base != base_branch)
        ):
            state_code = (
                "STALE_HEAD"
                if st_final == 200
                and isinstance(final_pr, dict)
                and (final_head != init_head or final_head != head_sha)
                else "UNKNOWN"
            )
            ms = str(final_pr.get("mergeable_state") or "unknown").lower() if isinstance(final_pr, dict) else "unknown"
            return GuardianEvaluation(
                state_code,
                (),
                tuple(r.context for r in bp_rules) or tuple(required_checks),
                (final_head or None) if isinstance(final_pr, dict) else (init_head or None),
                ms,
                False,
                False,
                observed_at=observed_at,
                protection_revision=protection_revision,
                expected_base_branch=base_branch or init_base or None,
            )

        ev = evaluate_pr_checks(
            pr_payload=final_pr,
            check_runs_payload={
                "total_count": total_count if total_count is not None else len(all_runs),
                "check_runs": all_runs,
            },
            expected_head_sha=head_sha,
            commit_status_payload=merged_status_payload if status_ok else None,
            commit_status_ok=status_ok,
            required_checks=required_checks,
            required_check_rules=bp_rules,
            repair_attempts=repair_attempts,
            max_repair_attempts=max_repair_attempts,
            pagination_complete=pagination_complete,
        )
        return GuardianEvaluation(
            ci_state=ev.ci_state,
            failing_checks=ev.failing_checks,
            missing_required_checks=ev.missing_required_checks,
            observed_head_sha=ev.observed_head_sha,
            mergeable_state=ev.mergeable_state,
            should_repair=ev.should_repair,
            escalated=ev.escalated,
            merge_readiness=ev.merge_readiness,
            observed_at=observed_at,
            protection_revision=protection_revision,
            expected_base_branch=base_branch or init_base or None,
        )
