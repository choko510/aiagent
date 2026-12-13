# CAMP-A R16-03: Goal Authority & Constraint Enforcement

Generated: 2026-12-12T13:17:00Z

## Overview

`GoalSpec` is enforced as user-originated execution authority across API submission, PostgreSQL persistence (`agent.task_goal_specs`), DeepAgents runtime execution (`adapter.py`, `agent.py`), compaction (`_summarizer`), and subagent delegation (`subagent.py`).

## Key Controls Implemented

1. **Bilingual (Japanese + English) Deterministic Extraction**:
   - `GoalSpec.extract_from_goal_text()` extracts hard constraints, forbidden actions/tools, acceptance criteria, approval requirements, evidence requirements, and network destination allowlists from both English and Japanese prompts without relying on LLM hallucination.
2. **Canonical SHA-256 & Constraint Preservation**:
   - `GoalSpec.canonical_sha256()` hashes all authoritative fields including `network_destinations`, `workspace_scope`, and `parent_authority_ref`.
   - `GoalSpec.assert_constraints_preserved()` rejects any candidate plan/steer/delegation that drops hard constraints, forbidden tools/actions, required approvals, or widens `allowed_tools`, `max_micro_usd`, `network_destinations`, `workspace_scope`, or `parent_authority_ref`.
3. **Runtime Enforcement & Dynamic Tool Surface**:
   - `DeepAgentsRuntime.run_segment()` intersects `GoalSpec.allowed_tools` with profile/internal tools and dynamically admitted `mcp_*`, `skill_read`, `ingest_file_readonly`, `connector_invoke_readonly`, and capability tools.
   - Explicit empty `frozenset()` denies all tools; `None` permits the profile surface.
4. **Immutable Persistence**:
   - Migration `0072_camp_a_agent_runtime_closure.up.sql` enforces append-only immutability on `agent.task_goal_specs` via `forbid_mutation_unless_privacy_erasure()`, allowing deletion strictly inside authorized privacy erasure transactions.
5. **Compaction Safety (R16-09)**:
   - `_summarizer()` strips any model-emitted `<immutable_runtime_state>` tags and unconditionally prepends the authoritative `<immutable_runtime_state>` block containing objective, hard constraints, allowed/forbidden tools, deadline, budget, parent authority, and incomplete plan steps.
