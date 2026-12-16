#!/usr/bin/env python3
"""SPEC-AUDIT-01 / R17-06 Strengthened 20-Gate Quality Validator.

Separates:
  - Structural Integrity Gates (S01..S10): schema, 1:1 bijection, enum whitelist, DAG, count sync
  - Substantive Audit Accuracy Gates (A01..A10): concrete evidence for COMPLETE, disk/line-range check,
    bidirectional Finding<->Requirement refs, reviewer real-record & independence sync,
    strict PRODUCT_PATH_TESTED exclusion of INTEGRATION_TESTED, external-gate vs unimplemented separation.
"""
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent
REPO = OUT.parent.parent

SPEC_ENUM = {"ACTIVE_REQUIRED", "ACTIVE_RECOMMENDED", "ACTIVE_OPTIONAL", "CONDITIONAL_REQUIRED", "EXPERIMENTAL", "DEFERRED", "PROVISIONAL", "SUPERSEDED", "REJECTED", "AMBIGUOUS"}
IMPL_ENUM = {"SPEC_ONLY", "SKELETON_ONLY", "STUB_OR_NOOP", "SIMULATION_ONLY", "LIBRARY_ONLY", "PARTIALLY_IMPLEMENTED", "CONCRETE_IMPLEMENTED", "UPSTREAM_PROVIDED", "REPLACED_EQUIVALENT", "NOT_APPLICABLE", "UNCONFIRMED"}
REACH_ENUM = {"UNREACHABLE", "TEST_ONLY", "MANUAL_ONLY", "INITIALIZED_ONLY", "PARTIALLY_WIRED", "DEVELOPMENT_ONLY", "PRODUCTION_DISABLED", "PRODUCTION_CONDITIONAL", "PRODUCT_REACHABLE", "UNCONFIRMED"}
VER_ENUM = {"NOT_TESTED", "MOCK_TESTED", "UNIT_TESTED", "CONTRACT_TESTED", "INTEGRATION_TESTED", "PRODUCT_PATH_TESTED", "REAL_DEPENDENCY_TESTED", "LIVE_EXTERNAL_TESTED", "EXTERNAL_GATED", "VERIFICATION_FAILED", "UNCONFIRMED"}
BRANCH_ENUM = {"ON_MAIN", "IN_OPEN_PR", "ON_UNMERGED_BRANCH", "CLOSED_UNMERGED", "ABSENT", "UNKNOWN"}
CLS_ENUM = {"COMPLETE", "IMPLEMENTED_WITH_EXTERNAL_GATES", "IN_OPEN_PR", "CRITICAL_GAP", "MAJOR_GAP", "PARTIAL_GAP", "SUPERSEDED", "DEFERRED", "EXPERIMENTAL", "REJECTED", "AMBIGUOUS", "NOT_APPLICABLE", "UNCONFIRMED"}
TEST_EXEC_ENUM = {"EXECUTED_PASS", "EXECUTED_FAIL", "PRIOR_CI_RECORDED", "STATIC_EXISTENCE_ONLY", "NOT_TESTED"}
FIXED_SHA = "64cc9948cdb4f5ebab8084e2358809a7da663ceb"

canon = json.loads((OUT / "canonical-requirements.json").read_text())
trace = json.loads((OUT / "requirement-traceability.json").read_text())
findings_doc = json.loads((OUT / "findings.json").read_text())
cov = json.loads((OUT / "audit-coverage.json").read_text())
camps = json.loads((OUT / "development-campaigns.json").read_text())
ext_gates = json.loads((OUT / "external-gates.json").read_text())
rev_doc = json.loads((OUT / "review-results.json").read_text())

reqs = canon["requirements"]
entries = trace["entries"]
findings = findings_doc["findings"]
campaigns = camps["campaigns"]
reviews = rev_doc["reviews"]

structural = []
substantive = []

def check_s(name, ok, detail=""):
    structural.append((name, ok, detail))
    print(f"[STRUCTURAL {'PASS' if ok else 'FAIL'}] {name}: {detail}")

def check_a(name, ok, detail=""):
    substantive.append((name, ok, detail))
    print(f"[SUBSTANTIVE {'PASS' if ok else 'FAIL'}] {name}: {detail}")

# =========================================================================
# STRUCTURAL INTEGRITY GATES (S01..S10)
# =========================================================================
req_ids = [r["req_id"] for r in reqs]
trace_ids = [e["requirement_id"] for e in entries]
f_ids = [f["finding_id"] for f in findings]

# S01: Unique Requirement IDs & Unique Traceability IDs
check_s("S01_unique_req_and_trace_ids", len(req_ids) == len(set(req_ids)) and len(trace_ids) == len(set(trace_ids)),
        f"canonical={len(req_ids)}, trace={len(trace_ids)}")

# S02: Exact 1:1 bijection between canonical-requirements.json and requirement-traceability.json
check_s("S02_canonical_traceability_1to1_bijection", set(req_ids) == set(trace_ids) and len(req_ids) == len(trace_ids),
        f"only_in_canon={len(set(req_ids)-set(trace_ids))}, only_in_trace={len(set(trace_ids)-set(req_ids))}")

# S03: Unique Finding IDs & valid Requirement references
req_set = set(req_ids)
bad_f_refs = [f["finding_id"] for f in findings if not f.get("requirement_ids") or any(r not in req_set for r in f["requirement_ids"])]
check_s("S03_unique_findings_and_valid_req_refs", len(f_ids) == len(set(f_ids)) and len(bad_f_refs) == 0,
        f"findings={len(f_ids)}, bad_refs={len(bad_f_refs)}")

# S04: Strict Enum validation across ALL traceability entries AND ALL findings
enum_violations = []
for e in entries:
    for field, allowed in [("specification_status", SPEC_ENUM), ("implementation_status", IMPL_ENUM), ("reachability_status", REACH_ENUM), ("verification_status", VER_ENUM), ("branch_status", BRANCH_ENUM), ("final_classification", CLS_ENUM), ("test_execution_status", TEST_EXEC_ENUM)]:
        if e.get(field) not in allowed:
            enum_violations.append(f"trace:{e['requirement_id']}.{field}={e.get(field)}")
for f in findings:
    for field, allowed in [("specification_status", SPEC_ENUM), ("implementation_status", IMPL_ENUM), ("reachability_status", REACH_ENUM), ("verification_status", VER_ENUM), ("branch_status", BRANCH_ENUM)]:
        if f.get(field) not in allowed:
            enum_violations.append(f"finding:{f['finding_id']}.{field}={f.get(field)}")
check_s("S04_strict_enum_compliance", len(enum_violations) == 0, f"violations={len(enum_violations)} {enum_violations[:5]}")

# S05: All axis distributions recomputed from raw records match audit-coverage.json & requirement-traceability.json
axis_mismatch = []
for axis in ["specification_status", "implementation_status", "reachability_status", "verification_status", "test_execution_status", "branch_status", "final_classification"]:
    actual = dict(sorted(Counter(e[axis] for e in entries).items()))
    if cov["axis_distributions"].get(axis) != actual:
        axis_mismatch.append(f"cov.{axis}")
    if axis != "specification_status" and trace.get(f"counts_by_{axis}") != actual:
        axis_mismatch.append(f"trace.{axis}")
check_s("S05_all_axis_recomputation_match", len(axis_mismatch) == 0, f"mismatches={axis_mismatch}")

# S06: All completion rates recomputed from raw records match audit-coverage.json (INTEGRATION_TESTED excluded from strict product-path!)
ar = [e for e in entries if e["specification_status"] == "ACTIVE_REQUIRED"]
opt_exp = [e for e in entries if e["specification_status"] in ("ACTIVE_OPTIONAL", "EXPERIMENTAL")]
expected_nums = {
    "1_active_required_code_implementation_rate": (sum(1 for e in ar if e["implementation_status"] in ("CONCRETE_IMPLEMENTED", "UPSTREAM_PROVIDED", "REPLACED_EQUIVALENT")), len(ar)),
    "2_active_required_product_reachability_rate": (sum(1 for e in ar if e["reachability_status"] in ("PRODUCT_REACHABLE", "PRODUCTION_CONDITIONAL")), len(ar)),
    "3_active_required_strict_product_path_verification_rate": (sum(1 for e in ar if e["verification_status"] in ("PRODUCT_PATH_TESTED", "REAL_DEPENDENCY_TESTED", "LIVE_EXTERNAL_TESTED")), len(ar)),
    "3b_active_required_integration_or_product_path_verification_rate": (sum(1 for e in ar if e["verification_status"] in ("INTEGRATION_TESTED", "PRODUCT_PATH_TESTED", "REAL_DEPENDENCY_TESTED", "LIVE_EXTERNAL_TESTED")), len(ar)),
    "4_active_required_complete_including_external_gates_rate": (sum(1 for e in ar if e["final_classification"] in ("COMPLETE", "IMPLEMENTED_WITH_EXTERNAL_GATES")), len(ar)),
    "5_optional_and_experimental_implementation_rate": (sum(1 for e in opt_exp if e["implementation_status"] in ("CONCRETE_IMPLEMENTED", "PARTIALLY_IMPLEMENTED", "UPSTREAM_PROVIDED", "REPLACED_EQUIVALENT")), len(opt_exp)),
}
rate_mismatches = []
for k, (num, den) in expected_nums.items():
    got = cov["product_completion_rates_explicit_denominators"].get(k, {})
    exp_pct = round(100.0 * num / max(1, den), 2)
    if got.get("numerator") != num or got.get("denominator") != den or got.get("pct") != exp_pct:
        rate_mismatches.append(f"{k}: got {got} != {num}/{den} ({exp_pct}%)")
check_s("S06_completion_rates_recomputation_match", len(rate_mismatches) == 0, f"mismatches={rate_mismatches}")

# S07: Markdown <-> JSON numeric synchronization (final-report.md & production-completion-assessment.md)
final_md = (OUT / "final-report.md").read_text()
pca_md = (OUT / "production-completion-assessment.md").read_text()
md_mismatches = []
for k, (num, den) in expected_nums.items():
    if k == "3b_active_required_integration_or_product_path_verification_rate":
        continue
    pct = round(100.0 * num / max(1, den), 2)
    if f"{num} / {den} ({pct}%)" not in final_md:
        md_mismatches.append(f"final-report.md missing {k}={num}/{den} ({pct}%)")
    if f"| {num} | {den} | **{pct}%** |" not in pca_md:
        md_mismatches.append(f"production-completion-assessment.md missing {k}={num}/{den} ({pct}%)")
check_s("S07_markdown_json_numeric_sync", len(md_mismatches) == 0, f"mismatches={md_mismatches}")

# S08: Fixed SHA & Required minimum deliverables exist
required_files = [
    "README.md", "baseline.md", "audit-methodology.md", "repository-inventory.json",
    "specification-inventory.json", "production-module-inventory.json", "open-pr-inventory.json",
    "canonical-requirements.json", "requirement-traceability.json", "specification-conflicts.md",
    "superseded-requirements.json", "provisional-and-deferred-features.json", "oss-adoption-matrix.json",
    "dependency-reality-audit.md", "unimplemented-oss-integrations.md", "findings.json",
    "findings-by-severity.md", "findings-by-domain.md", "dead-code-and-unused-integrations.json",
    "noop-and-placeholder-findings.json", "test-integrity-audit.md", "false-completion-cases.md",
    "client-platform-feature-parity.json", "ui-to-api-reachability.json", "external-gates.json",
    "review-results.json", "reproduction-evidence.json", "audit-coverage.json",
    "latest-main-delta-audit.md", "development-campaigns.json", "development-campaigns.md",
    "parallel-development-dag.md", "file-ownership-matrix.json", "production-completion-assessment.md",
    "final-report.md", "camp-k-scope-freeze.md",
]
missing_files = [fn for fn in required_files if not (OUT / fn).exists()]
bad_sha = sum(1 for f in findings if f.get("audited_commit") != FIXED_SHA) + sum(1 for e in entries if e.get("audited_sha") != FIXED_SHA)
check_s("S08_deliverables_and_fixed_sha", len(missing_files) == 0 and bad_sha == 0, f"missing={missing_files}, bad_sha={bad_sha}")

# S09: Campaign single-assignment & acyclic DAG
indeg = {c["campaign_id"]: 0 for c in campaigns}
adj = defaultdict(list)
for c in campaigns:
    for dep in c["depends_on"]:
        adj[dep].append(c["campaign_id"])
        indeg[c["campaign_id"]] += 1
q = [k for k, v in indeg.items() if v == 0]
visited = 0
while q:
    u = q.pop(0)
    visited += 1
    for v in adj[u]:
        indeg[v] -= 1
        if indeg[v] == 0:
            q.append(v)
assigned = [fid for c in campaigns for fid in c["finding_ids"]]
dups = [k for k, v in Counter(assigned).items() if v > 1]
unassigned = set(f_ids) - set(assigned)
check_s("S09_campaign_single_assignment_and_acyclic_dag", visited == len(campaigns) and len(dups) == 0 and len(unassigned) == 0,
        f"dag={visited}/{len(campaigns)}, dups={len(dups)}, unassigned={len(unassigned)}")

# S10: SUPERSEDED has replacement, IN_OPEN_PR has PR#, external gates have reason
bad_sup = [r["req_id"] for r in reqs if r["specification_status"] == "SUPERSEDED" and not r.get("superseded_by")]
bad_pr = [f["finding_id"] for f in findings if f["branch_status"] == "IN_OPEN_PR" and not f.get("existing_prs")]
bad_eg = [g for g in ext_gates["gates"] if not str(g.get("reason", "")).strip()]
check_s("S10_superseded_openpr_extgates_metadata", len(bad_sup) == 0 and len(bad_pr) == 0 and len(bad_eg) == 0,
        f"bad_sup={len(bad_sup)}, bad_pr={len(bad_pr)}, bad_eg={len(bad_eg)}")

# =========================================================================
# SUBSTANTIVE AUDIT ACCURACY GATES (A01..A10)
# =========================================================================

# A01: Every COMPLETE / IMPLEMENTED_WITH_EXTERNAL_GATES entry has concrete symbol + file_path + line_start..line_end + caller + callee + production_composition + test_ids
weak_complete = []
for e in entries:
    if e["final_classification"] in ("COMPLETE", "IMPLEMENTED_WITH_EXTERNAL_GATES"):
        ev_list = e.get("implementation_evidence") or []
        if not ev_list or not e.get("test_ids"):
            weak_complete.append(e["requirement_id"])
            continue
        for ev in ev_list:
            if not (ev.get("file_path") and ev.get("symbol") and ev.get("line_start") and ev.get("line_end") and ev.get("caller") and ev.get("callee") and ev.get("production_composition")):
                weak_complete.append(e["requirement_id"])
                break
check_a("A01_complete_concrete_evidence_required", len(weak_complete) == 0, f"weak_complete={len(weak_complete)}")

# A02: Every implementation_evidence file_path exists on disk and line_start..line_end is within file line count
bad_paths = []
line_cache = {}
for e in entries:
    for ev in (e.get("implementation_evidence") or []):
        fp = REPO / ev["file_path"]
        if not fp.exists():
            bad_paths.append(f"{e['requirement_id']}:{ev['file_path']}(MISSING)")
            continue
        if ev["file_path"] not in line_cache:
            line_cache[ev["file_path"]] = len(fp.read_text(encoding="utf-8", errors="replace").splitlines())
        nlines = line_cache[ev["file_path"]]
        if not (1 <= int(ev["line_start"]) <= int(ev["line_end"]) <= nlines):
            bad_paths.append(f"{e['requirement_id']}:{ev['file_path']}:{ev['line_start']}-{ev['line_end']}(max={nlines})")
check_a("A02_evidence_paths_and_line_ranges_valid", len(bad_paths) == 0, f"invalid={len(bad_paths)} {bad_paths[:5]}")

# A03: Zero UNCONFIRMED or NOT_TESTED marked COMPLETE
bad_unconf = [e["requirement_id"] for e in entries if e["final_classification"] == "COMPLETE" and (
    e["implementation_status"] == "UNCONFIRMED" or e["reachability_status"] == "UNCONFIRMED" or e["verification_status"] in ("NOT_TESTED", "UNCONFIRMED")
)]
check_a("A03_no_unconfirmed_or_nottested_as_complete", len(bad_unconf) == 0, f"violations={len(bad_unconf)}")

# A04: Bidirectional Finding <-> Requirement reference symmetry
trace_map = {e["requirement_id"]: e for e in entries}
f_map = {f["finding_id"]: f for f in findings}
bidir_errors = []
for f in findings:
    for rid in f["requirement_ids"]:
        if f["finding_id"] not in trace_map[rid]["finding_ids"]:
            bidir_errors.append(f"f->t:{f['finding_id']}->{rid}")
for e in entries:
    for fid in e["finding_ids"]:
        if e["requirement_id"] not in f_map[fid]["requirement_ids"]:
            bidir_errors.append(f"t->f:{e['requirement_id']}->{fid}")
check_a("A04_bidirectional_finding_requirement_symmetry", len(bidir_errors) == 0, f"errors={len(bidir_errors)} {bidir_errors[:5]}")

# A05: Umbrella PRD-001..PRD-009 parent-child propagation verified (none falsely COMPLETE when findings linked)
prd_bad = [e["requirement_id"] for e in entries if re.match(r"^PRD-00[1-9]$", e["requirement_id"]) and (e["final_classification"] == "COMPLETE" or not e["finding_ids"])]
check_a("A05_prd_001_to_009_parent_propagation", len(prd_bad) == 0, f"unpropagated_prd={prd_bad}")

# A06: Reviewer real-record existence in review-results.json, zero duplicate reviewer IDs, P0/P1 >= 2 reviewers
rev_index = defaultdict(set)
for r in reviews:
    rev_index[r["finding_id"]].add(r["reviewer_id"])
rev_errors = []
for f in findings:
    fid = f["finding_id"]
    rids = f.get("reviewer_ids") or []
    if len(rids) != len(set(rids)):
        rev_errors.append(f"dup:{fid}")
    if set(rids) != rev_index.get(fid, set()):
        rev_errors.append(f"mismatch:{fid}")
    if f["severity"] in ("P0", "P1") and len(set(rids)) < 2:
        rev_errors.append(f"under2:{fid}")
check_a("A06_reviewer_real_record_sync_and_p0p1_dual", len(rev_errors) == 0, f"errors={len(rev_errors)} {rev_errors[:5]}")

# A07: Reviewer independence (no self-review by author round)
AUTHOR_MAP = {"reviewer-a": {"R9"}, "reviewer-b": {"R10"}, "reviewer-c": {"R6"}}
self_revs = []
for f in findings:
    for rid in f["reviewer_ids"]:
        if f["source_round"] in AUTHOR_MAP.get(rid, set()):
            self_revs.append(f"{f['finding_id']}:{rid}({f['source_round']})")
check_a("A07_reviewer_independence_zero_self_review", len(self_revs) == 0, f"self_reviews={self_revs}")

# A08: External Gate vs Unimplemented separation (no SPEC_ONLY / SKELETON_ONLY / STUB_OR_NOOP marked IMPLEMENTED_WITH_EXTERNAL_GATES)
eg_conflation = [e["requirement_id"] for e in entries if e["final_classification"] == "IMPLEMENTED_WITH_EXTERNAL_GATES" and e["implementation_status"] in ("SPEC_ONLY", "SKELETON_ONLY", "STUB_OR_NOOP", "SIMULATION_ONLY", "UNCONFIRMED")]
check_a("A08_external_gate_not_masking_unimplemented", len(eg_conflation) == 0, f"conflations={len(eg_conflation)}")

# A09: Strict PRODUCT_PATH_TESTED rate excludes INTEGRATION_TESTED
r3_num = cov["product_completion_rates_explicit_denominators"]["3_active_required_strict_product_path_verification_rate"]["numerator"]
r3b_num = cov["product_completion_rates_explicit_denominators"]["3b_active_required_integration_or_product_path_verification_rate"]["numerator"]
int_cnt = sum(1 for e in ar if e["verification_status"] == "INTEGRATION_TESTED")
check_a("A09_strict_product_path_excludes_integration_tested", r3_num + int_cnt == r3b_num, f"strict={r3_num}, integration={int_cnt}, combined={r3b_num}")

# A10: CAMP-K prohibits blanket unlock of the 13 *_PRODUCTION_DISABLED features
camp_k = next(c for c in campaigns if c["campaign_id"] == "CAMP-K")
ck_data = json.loads((OUT / "domains/r17_camp_k_and_prs.json").read_text())
check_a("A10_camp_k_prohibits_blanket_unlock", bool(camp_k.get("blanket_unlock_prohibited")) and bool(ck_data["prod_disabled_13_summary"].get("camp_k_blanket_unlock_prohibited")),
        f"13_features_classified={ck_data['prod_disabled_13_summary']['total_features']}")

s_pass = sum(1 for _, ok, _ in structural if ok)
a_pass = sum(1 for _, ok, _ in substantive if ok)
print(f"\nSTRUCTURAL INTEGRITY GATES: {s_pass}/{len(structural)} PASSED")
print(f"SUBSTANTIVE AUDIT ACCURACY GATES: {a_pass}/{len(substantive)} PASSED")
print(f"TOTAL STRENGTHENED GATES: {s_pass + a_pass}/{len(structural) + len(substantive)} PASSED")
sys.exit(0 if (s_pass == len(structural) and a_pass == len(substantive)) else 1)
