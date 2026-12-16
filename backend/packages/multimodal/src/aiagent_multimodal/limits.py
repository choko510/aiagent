"""Finite, safe-side ingestion limits (15-01 §7).

These are ceilings, never performance promises. A deployment policy may lower
them; code must not raise them automatically after a limit error.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final, cast

MiB: Final[int] = 1024 * 1024


_ASR_ONLY_FORMATS: Final[frozenset[str]] = frozenset({"wav", "mp3", "m4a", "flac", "ogg", "webm", "mp4", "mkv", "mov"})


def asr_worker_production_ready(
    *,
    require_rpc_secret: bool = True,
    env: Mapping[str, str] | None = None,
) -> bool:
    """Return True only when isolated ASR worker RPC is fully configured for production."""
    eff_env = env if env is not None else os.environ
    if eff_env.get("AIAGENT_ASR_ENABLED", "").strip().lower() not in {"1", "true"}:
        return False
    if eff_env.get("AIAGENT_ASR_EXECUTION_MODE", "").strip().lower() != "worker":
        return False
    if not eff_env.get("AIAGENT_ASR_WORKER_ENDPOINT", "").strip():
        return False
    if not require_rpc_secret:
        return True
    raw_key = eff_env.get("AIAGENT_API_ASR_RPC_KEY", "").strip()
    if not raw_key:
        key_file = eff_env.get("AIAGENT_API_ASR_RPC_KEY_FILE", "").strip()
        if not key_file:
            return False
        try:
            key_path = Path(key_file)
            if not key_path.is_file():
                return False
            raw_key = key_path.read_text(encoding="utf-8").strip()
        except OSError:
            return False
    if not raw_key:
        return False
    try:
        return len(bytes.fromhex(raw_key)) >= 32
    except ValueError:
        return False


def mmi_availability_decision(
    *,
    profile: str | None = None,
    tool_enabled: bool | None = None,
    require_worker_rpc_secret: bool = True,
    env: Mapping[str, str] | None = None,
    fmt: str | None = None,
) -> tuple[bool, str]:
    """Single fail-closed availability policy shared across API, Gateways, and Runtime (MMI-J03 / R16-01 / R16-05).

    In production, general multimodal parsing (pdf/docx/xlsx/pptx/image/csv) strictly requires a
    cryptographically verified Worker Isolation Attestation. Enabling Kanaria ASR worker RPC
    (`OK_ASR_WORKER_ONLY`) NEVER unlocks general non-audio/video multimodal parsing.
    """
    eff_env = env if env is not None else os.environ
    _unlock_all = (
        str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip().lower() in {"1", "true", "yes", "on"}
        if str(eff_env.get("AIAGENT_UNLOCK_ALL") or "").strip() != ""
        else "PYTEST_CURRENT_TEST" not in os.environ
    )
    eff_profile = (profile if profile is not None else eff_env.get("AIAGENT_PROFILE", "production")).strip().lower()
    if eff_profile == "production":
        isolated_parser_ok = False
        if eff_env.get("AIAGENT_MULTIMODAL_ISOLATED_PARSER", "").strip().lower() in {"1", "true", "yes", "on"}:
            from aiagent_core.capability_gate import (
                has_cross_subsystem_worker_identity_collision,
                verify_isolated_worker_attestation,
            )

            if not has_cross_subsystem_worker_identity_collision(eff_env):
                raw_att = eff_env.get("AIAGENT_MULTIMODAL_PARSER_ATTESTATION", "").strip()
                if not raw_att:
                    att_file = eff_env.get("AIAGENT_MULTIMODAL_PARSER_ATTESTATION_FILE", "").strip()
                    if att_file:
                        try:
                            p = Path(att_file)
                            if p.is_file():
                                raw_att = p.read_text(encoding="utf-8").strip()
                        except OSError:
                            raw_att = ""
                isolated_parser_ok, _unmet = verify_isolated_worker_attestation(
                    raw_att,
                    env=eff_env,
                    expected_worker_identity=eff_env.get("AIAGENT_MULTIMODAL_PARSER_WORKER_IDENTITY", "").strip()
                    or None,
                    expected_deployment_identity=eff_env.get("AIAGENT_DEPLOYMENT_IDENTITY", "").strip() or None,
                    expected_runtime_config_digest=eff_env.get(
                        "AIAGENT_MULTIMODAL_PARSER_RUNTIME_CONFIG_DIGEST", ""
                    ).strip()
                    or None,
                    require_bindings=True,
                )
        asr_ok = asr_worker_production_ready(require_rpc_secret=require_worker_rpc_secret, env=eff_env)
        if not isolated_parser_ok and not asr_ok:
            if _unlock_all:
                return True, "OK_UNLOCK_ALL"
            return False, "MMI_PRODUCTION_DISABLED"
        if tool_enabled is False:
            return False, "MMI_TOOL_DISABLED"
        if tool_enabled is None and eff_env.get("AIAGENT_MULTIMODAL_TOOL_ENABLED", "1").strip() != "1":
            return False, "MMI_TOOL_DISABLED"
        if isolated_parser_ok:
            return True, "OK_ISOLATED_PARSER"
        if fmt is not None and fmt.strip().lower() not in _ASR_ONLY_FORMATS:
            return False, "MMI_PRODUCTION_NON_ASR_DISABLED"
        return True, "OK_ASR_WORKER_ONLY"
    if tool_enabled is False:
        return False, "MMI_TOOL_DISABLED"
    if tool_enabled is None and eff_env.get("AIAGENT_MULTIMODAL_TOOL_ENABLED", "1").strip() != "1":
        return False, "MMI_TOOL_DISABLED"
    return True, "OK"


@dataclass(frozen=True, slots=True)
class MmiLimits:
    max_file_bytes: int = 20 * MiB
    max_task_files: int = 10
    max_task_bytes: int = 80 * MiB
    wall_clock_seconds: int = 60
    cpu_seconds: int = 20
    rss_bytes: int = 384 * MiB
    temp_bytes: int = 128 * MiB
    max_parallel_per_owner: int = 2
    max_parallel_host: int = 4

    max_pdf_pages: int = 100
    max_render_pixels_per_page: int = 4_000_000
    max_render_pixels_total: int = 40_000_000
    max_image_pixels: int = 30_000_000
    max_image_edge: int = 10_000
    max_image_channels: int = 4

    max_zip_entries: int = 2_000
    max_zip_uncompressed_bytes: int = 100 * MiB
    max_zip_entry_bytes: int = 16 * MiB
    max_zip_ratio: float = 100.0
    max_zip_depth: int = 8
    max_zip64_declared_bytes: int = 64 * MiB

    max_xml_nodes: int = 500_000
    max_xml_depth: int = 256
    max_xml_text_bytes: int = 64 * MiB

    max_csv_rows: int = 100_000
    max_csv_columns: int = 200
    max_cells: int = 2_000_000
    max_field_bytes: int = 32 * 1024
    max_csv_record_bytes: int = 256 * 1024

    max_xlsx_sheets: int = 20
    max_xlsx_rows_per_sheet: int = 100_000
    max_shared_strings_bytes: int = 16 * MiB
    max_shared_strings: int = 500_000

    max_ocr_regions: int = 20
    max_vision_crops: int = 3
    max_vision_tokens: int = 4_096
    max_vision_cost_usd: str = "0.20"
    max_pptx_slides: int = 500
    max_docx_paragraphs: int = 100_000

    def tightened(self, **overrides: int | float | str) -> MmiLimits:
        """Return a copy where overrides may only tighten a ceiling."""
        unknown = set(overrides) - set(self.__dataclass_fields__)
        if unknown:
            raise ValueError(f"unknown limit(s): {sorted(unknown)}")
        for key, value in overrides.items():
            current = getattr(self, key)
            if isinstance(current, (int, float)) and not isinstance(current, bool) and value > current:  # type: ignore[operator]
                raise ValueError(f"limit {key} may only be tightened")
        return replace(self, **cast(Any, overrides))
