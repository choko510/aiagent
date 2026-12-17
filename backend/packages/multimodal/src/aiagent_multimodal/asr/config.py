from __future__ import annotations

import json
import os
import tempfile
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Any

from aiagent_multimodal.asr.contracts import AsrDecodingMode, AsrPrecision


class AsrResourcePreset(StrEnum):
    LOW_RESOURCE = "low_resource"
    BALANCED = "balanced"
    QUALITY = "quality"


RESTART_REQUIRED_FIELDS: frozenset[str] = frozenset(
    {
        "model_cache_dir",
        "spool_dir",
        "worker_endpoint",
        "worker_rpc_bind",
        "execution_mode",
        "config_state_path",
        "worker_health_host",
        "worker_health_port",
    }
)

RELOAD_CONFIG_FIELDS: frozenset[str] = frozenset(
    {
        "preset",
        "model_id",
        "precision",
        "encoder_threads",
        "decoder_threads",
        "joiner_threads",
        "inter_op_threads",
        "enable_encoder_mem_arena",
        "enable_encoder_mem_pattern",
        "max_concurrency",
    }
)

DYNAMIC_CONFIG_FIELDS: frozenset[str] = frozenset(
    {
        "max_queue_size",
        "idle_unload_seconds",
        "decoding_mode",
        "beam_width",
        "auto_update",
        "offline_mode",
        "allow_external_fallback",
        "vad_threshold",
        "vad_min_speech_ms",
        "vad_min_silence_ms",
        "vad_speech_pad_ms",
        "vad_max_utterance_ms",
        "max_input_bytes",
        "max_audio_duration_seconds",
        "timeout_seconds",
        "max_spool_bytes",
        "max_concurrent_uploads",
        "max_ffmpeg_processes",
        "max_vad_concurrency",
        "max_tenant_concurrent_jobs",
        "max_user_concurrent_jobs",
        "max_tenant_realtime_sessions",
        "max_user_realtime_sessions",
        "max_realtime_session_seconds",
        "realtime_idle_timeout_seconds",
        "max_ticket_store_size",
        "max_tickets_per_user_per_minute",
        "max_result_cache_bytes",
        "job_result_ttl_seconds",
    }
)

PERSISTABLE_OVERRIDE_FIELDS: frozenset[str] = DYNAMIC_CONFIG_FIELDS | RELOAD_CONFIG_FIELDS


def _default_model_cache_dir() -> Path:
    xdg_cache = os.environ.get("XDG_CACHE_HOME")
    if xdg_cache:
        return Path(xdg_cache) / "aiagent_multimodal" / "asr"
    return Path.home() / ".cache" / "aiagent_multimodal" / "asr"


def detect_cgroup_cpu_limit(
    *,
    cgroup_v2_cpu_max: Path = Path("/sys/fs/cgroup/cpu.max"),
    cgroup_v1_quota: Path = Path("/sys/fs/cgroup/cpu/cpu.cfs_quota_us"),
    cgroup_v1_period: Path = Path("/sys/fs/cgroup/cpu/cpu.cfs_period_us"),
) -> float | None:
    """Detect effective CPU quota from Linux cgroup v2 or v1, or return None if unlimited/unavailable."""
    try:
        if cgroup_v2_cpu_max.is_file():
            raw = cgroup_v2_cpu_max.read_text(encoding="utf-8").strip()
            parts = raw.split()
            if len(parts) >= 2 and parts[0] != "max":
                quota = int(parts[0])
                period = int(parts[1])
                if quota > 0 and period > 0:
                    return quota / period
    except (OSError, ValueError):
        pass

    try:
        if cgroup_v1_quota.is_file() and cgroup_v1_period.is_file():
            quota = int(cgroup_v1_quota.read_text(encoding="utf-8").strip())
            period = int(cgroup_v1_period.read_text(encoding="utf-8").strip())
            if quota > 0 and period > 0:
                return quota / period
    except (OSError, ValueError):
        pass

    return None


def detect_available_cpus(
    *,
    cgroup_v2_cpu_max: Path = Path("/sys/fs/cgroup/cpu.max"),
    cgroup_v1_quota: Path = Path("/sys/fs/cgroup/cpu/cpu.cfs_quota_us"),
    cgroup_v1_period: Path = Path("/sys/fs/cgroup/cpu/cpu.cfs_period_us"),
) -> int:
    """Return usable CPU count respecting process CPU affinity and container cgroup v1/v2 limits."""
    host_cpus: int
    try:
        host_cpus = len(os.sched_getaffinity(0))
    except (AttributeError, OSError):
        host_cpus = os.cpu_count() or 1
    host_cpus = max(1, host_cpus)

    cgroup_limit = detect_cgroup_cpu_limit(
        cgroup_v2_cpu_max=cgroup_v2_cpu_max,
        cgroup_v1_quota=cgroup_v1_quota,
        cgroup_v1_period=cgroup_v1_period,
    )
    if cgroup_limit is not None:
        return max(1, min(host_cpus, int(cgroup_limit)))
    return host_cpus


def effective_cpu_count() -> int:
    """Alias for ``detect_available_cpus()`` preserving backward compatibility."""
    return detect_available_cpus()


def _parse_bool(value: str, *, field_name: str) -> bool:
    lowered = value.strip().lower()
    if lowered in {"1", "true", "yes", "on"}:
        return True
    if lowered in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"Invalid boolean value for {field_name}: {value!r}")


def _serialize_override_value(value: Any) -> Any:
    if isinstance(value, StrEnum):
        return value.value
    if isinstance(value, Path):
        return str(value)
    return value


def save_runtime_overrides(path: str | Path, overrides: Mapping[str, Any]) -> None:
    """Atomically persist dynamic/reload ASR config overrides to a JSON file."""
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    filtered = {
        key: _serialize_override_value(val) for key, val in overrides.items() if key in PERSISTABLE_OVERRIDE_FIELDS
    }
    payload = json.dumps(filtered, sort_keys=True, indent=2).encode("utf-8")

    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def load_runtime_overrides(path: str | Path) -> dict[str, Any]:
    """Load persisted dynamic/reload ASR config overrides from a JSON file if present."""
    target = Path(path).expanduser()
    if not target.is_file():
        return {}
    raw = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"Runtime ASR override file must contain a JSON object: {target}")
    return {str(k): v for k, v in raw.items() if str(k) in PERSISTABLE_OVERRIDE_FIELDS}


def _apply_override_to_config(cfg: AsrConfig, key: str, value: Any) -> None:
    if key == "preset":
        preset = AsrResourcePreset(str(value).strip().lower())
        cfg.apply_preset(preset)
        return
    if key == "precision":
        cfg.precision = AsrPrecision(str(value).strip().lower())
        return
    if key == "decoding_mode":
        cfg.decoding_mode = AsrDecodingMode(str(value).strip().lower())
        return
    if key == "model_id":
        cfg.model_id = str(value).strip()
        return

    current = getattr(cfg, key)
    if isinstance(current, bool):
        if isinstance(value, bool):
            setattr(cfg, key, value)
        elif isinstance(value, str):
            setattr(cfg, key, _parse_bool(value, field_name=key))
        else:
            raise ValueError(f"Invalid boolean override for {key}: {value!r}")
    elif isinstance(current, int):
        if isinstance(value, bool):
            raise ValueError(f"Invalid integer override for {key}: {value!r}")
        setattr(cfg, key, int(value))
    elif isinstance(current, float):
        if isinstance(value, bool):
            raise ValueError(f"Invalid float override for {key}: {value!r}")
        setattr(cfg, key, float(value))
    else:
        setattr(cfg, key, value)


@dataclass(slots=True)
class AsrConfig:
    """Operational configuration for local ASR inference and model management.

    Defaults to `LOW_RESOURCE`: empirically verified 1.5x-2.2x faster on 2-vCPU
    containers with `encoder_threads=1`, arenas/patterns disabled, and greedy decoding.
    """

    preset: AsrResourcePreset = AsrResourcePreset.LOW_RESOURCE
    model_id: str = "kanaria-v1.0-int8"
    precision: AsrPrecision = AsrPrecision.INT8
    model_cache_dir: Path = field(default_factory=_default_model_cache_dir)

    execution_mode: str = "in_process"
    worker_endpoint: str | None = None
    worker_rpc_bind: str = "tcp:0.0.0.0:9110"
    worker_health_host: str = "127.0.0.1"
    worker_health_port: int = 9111
    spool_dir: str = "/tmp/aiagent-asr-spool"  # noqa: S108
    max_spool_bytes: int = 512 * 1024 * 1024
    max_concurrent_uploads: int = 4
    max_ffmpeg_processes: int = 2
    max_vad_concurrency: int = 4
    max_tenant_concurrent_jobs: int = 2
    max_user_concurrent_jobs: int = 2
    max_tenant_realtime_sessions: int = 4
    max_user_realtime_sessions: int = 2
    max_realtime_session_seconds: float = 1800.0
    realtime_idle_timeout_seconds: float = 120.0
    max_ticket_store_size: int = 1024
    max_tickets_per_user_per_minute: int = 30
    max_result_cache_bytes: int = 32 * 1024 * 1024
    job_result_ttl_seconds: float = 1800.0
    config_state_path: str | None = None

    encoder_threads: int = 1
    decoder_threads: int = 1
    joiner_threads: int = 1
    inter_op_threads: int = 1
    enable_encoder_mem_arena: bool = False
    enable_encoder_mem_pattern: bool = False

    max_concurrency: int = 1
    max_queue_size: int = 8
    idle_unload_seconds: float = 120.0

    decoding_mode: AsrDecodingMode = AsrDecodingMode.GREEDY
    beam_width: int = 4

    auto_update: bool = False
    offline_mode: bool = False
    allow_external_fallback: bool = False

    vad_threshold: float = 0.5
    vad_min_speech_ms: int = 250
    vad_min_silence_ms: int = 400
    vad_speech_pad_ms: int = 150
    vad_max_utterance_ms: int = 25000

    max_input_bytes: int = 500 * 1024 * 1024
    max_audio_duration_seconds: float = 14400.0
    timeout_seconds: float = 600.0

    def apply_preset(
        self,
        preset: AsrResourcePreset | None = None,
        *,
        cpu_count: int | None = None,
    ) -> AsrConfig:
        target = preset if preset is not None else self.preset
        cpu = max(1, cpu_count if cpu_count is not None else detect_available_cpus())
        self.preset = target

        if target is AsrResourcePreset.LOW_RESOURCE:
            self.encoder_threads = 1
            self.decoder_threads = 1
            self.joiner_threads = 1
            self.inter_op_threads = 1
            self.enable_encoder_mem_arena = False
            self.enable_encoder_mem_pattern = False
            self.max_concurrency = 1
            self.max_queue_size = 8
            self.idle_unload_seconds = 120.0
            self.decoding_mode = AsrDecodingMode.GREEDY
            self.beam_width = 4
        elif target is AsrResourcePreset.BALANCED:
            self.encoder_threads = min(2, cpu)
            self.decoder_threads = 1
            self.joiner_threads = 1
            self.inter_op_threads = 1
            self.enable_encoder_mem_arena = False
            self.enable_encoder_mem_pattern = False
            self.max_concurrency = 1
            self.max_queue_size = 8
            self.idle_unload_seconds = 300.0
            self.decoding_mode = AsrDecodingMode.GREEDY
            self.beam_width = 4
        elif target is AsrResourcePreset.QUALITY:
            self.encoder_threads = cpu
            self.decoder_threads = 1
            self.joiner_threads = 1
            self.inter_op_threads = 1
            self.enable_encoder_mem_arena = True
            self.enable_encoder_mem_pattern = True
            self.max_concurrency = 1
            self.max_queue_size = 8
            self.idle_unload_seconds = 0.0
            self.decoding_mode = AsrDecodingMode.BEAM_SEARCH
            self.beam_width = 4

        max_enc = max(1, cpu // max(1, self.max_concurrency))
        self.encoder_threads = min(self.encoder_threads, max_enc)
        return self

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> AsrConfig:
        source = os.environ if env is None else env
        preset_raw = source.get("AIAGENT_ASR_PRESET", AsrResourcePreset.LOW_RESOURCE.value).strip().lower()
        preset = AsrResourcePreset(preset_raw)
        cfg = cls(preset=preset).apply_preset(preset)

        raw_worker_ep = source.get("AIAGENT_ASR_WORKER_ENDPOINT", "").strip()
        cfg.worker_endpoint = raw_worker_ep or None

        raw_exec_mode = source.get("AIAGENT_ASR_EXECUTION_MODE", "").strip().lower()
        if raw_exec_mode:
            cfg.execution_mode = raw_exec_mode
        elif cfg.worker_endpoint is not None or source.get("AIAGENT_ENV", "").strip().lower() == "production":
            cfg.execution_mode = "worker"
        else:
            cfg.execution_mode = "in_process"

        if "AIAGENT_ASR_WORKER_RPC_BIND" in source and source["AIAGENT_ASR_WORKER_RPC_BIND"].strip():
            cfg.worker_rpc_bind = source["AIAGENT_ASR_WORKER_RPC_BIND"].strip()
        if "AIAGENT_ASR_WORKER_HEALTH_HOST" in source and source["AIAGENT_ASR_WORKER_HEALTH_HOST"].strip():
            cfg.worker_health_host = source["AIAGENT_ASR_WORKER_HEALTH_HOST"].strip()
        raw_health_port = (
            source.get("AIAGENT_ASR_WORKER_HEALTH_PORT", "").strip()
            or source.get("AIAGENT_ASR_HEALTH_PORT", "").strip()
        )
        if raw_health_port:
            cfg.worker_health_port = int(raw_health_port)

        if "AIAGENT_ASR_SPOOL_DIR" in source and source["AIAGENT_ASR_SPOOL_DIR"].strip():
            cfg.spool_dir = source["AIAGENT_ASR_SPOOL_DIR"].strip()
        if "AIAGENT_ASR_MAX_SPOOL_BYTES" in source:
            cfg.max_spool_bytes = int(source["AIAGENT_ASR_MAX_SPOOL_BYTES"])
        if "AIAGENT_ASR_MAX_CONCURRENT_UPLOADS" in source:
            cfg.max_concurrent_uploads = int(source["AIAGENT_ASR_MAX_CONCURRENT_UPLOADS"])
        if "AIAGENT_ASR_MAX_FFMPEG_PROCESSES" in source:
            cfg.max_ffmpeg_processes = int(source["AIAGENT_ASR_MAX_FFMPEG_PROCESSES"])
        if "AIAGENT_ASR_MAX_VAD_CONCURRENCY" in source:
            cfg.max_vad_concurrency = int(source["AIAGENT_ASR_MAX_VAD_CONCURRENCY"])
        if "AIAGENT_ASR_MAX_TENANT_CONCURRENT_JOBS" in source:
            cfg.max_tenant_concurrent_jobs = int(source["AIAGENT_ASR_MAX_TENANT_CONCURRENT_JOBS"])
        if "AIAGENT_ASR_MAX_USER_CONCURRENT_JOBS" in source:
            cfg.max_user_concurrent_jobs = int(source["AIAGENT_ASR_MAX_USER_CONCURRENT_JOBS"])
        if "AIAGENT_ASR_MAX_TENANT_REALTIME_SESSIONS" in source:
            cfg.max_tenant_realtime_sessions = int(source["AIAGENT_ASR_MAX_TENANT_REALTIME_SESSIONS"])
        if "AIAGENT_ASR_MAX_USER_REALTIME_SESSIONS" in source:
            cfg.max_user_realtime_sessions = int(source["AIAGENT_ASR_MAX_USER_REALTIME_SESSIONS"])
        if "AIAGENT_ASR_MAX_REALTIME_SESSION_SECONDS" in source:
            cfg.max_realtime_session_seconds = float(source["AIAGENT_ASR_MAX_REALTIME_SESSION_SECONDS"])
        if "AIAGENT_ASR_REALTIME_IDLE_TIMEOUT_SECONDS" in source:
            cfg.realtime_idle_timeout_seconds = float(source["AIAGENT_ASR_REALTIME_IDLE_TIMEOUT_SECONDS"])
        if "AIAGENT_ASR_MAX_TICKET_STORE_SIZE" in source:
            cfg.max_ticket_store_size = int(source["AIAGENT_ASR_MAX_TICKET_STORE_SIZE"])
        if "AIAGENT_ASR_MAX_TICKETS_PER_USER_PER_MINUTE" in source:
            cfg.max_tickets_per_user_per_minute = int(source["AIAGENT_ASR_MAX_TICKETS_PER_USER_PER_MINUTE"])
        if "AIAGENT_ASR_MAX_RESULT_CACHE_BYTES" in source:
            cfg.max_result_cache_bytes = int(source["AIAGENT_ASR_MAX_RESULT_CACHE_BYTES"])
        if "AIAGENT_ASR_JOB_RESULT_TTL_SECONDS" in source:
            cfg.job_result_ttl_seconds = float(source["AIAGENT_ASR_JOB_RESULT_TTL_SECONDS"])
        raw_state_path = source.get("AIAGENT_ASR_CONFIG_STATE_PATH", "").strip()
        cfg.config_state_path = raw_state_path or None

        if "AIAGENT_ASR_MODEL_ID" in source:
            cfg.model_id = source["AIAGENT_ASR_MODEL_ID"].strip()
        if "AIAGENT_ASR_PRECISION" in source:
            cfg.precision = AsrPrecision(source["AIAGENT_ASR_PRECISION"].strip().lower())
            if "AIAGENT_ASR_MODEL_ID" not in source:
                cfg.model_id = "kanaria-v1.0-fp32" if cfg.precision is AsrPrecision.FP32 else "kanaria-v1.0-int8"
        if "AIAGENT_ASR_MODEL_CACHE_DIR" in source:
            cfg.model_cache_dir = Path(source["AIAGENT_ASR_MODEL_CACHE_DIR"]).expanduser()
        elif "AIAGENT_ASR_MODEL_DIR" in source:
            cfg.model_cache_dir = Path(source["AIAGENT_ASR_MODEL_DIR"]).expanduser()

        if "AIAGENT_ASR_ENCODER_THREADS" in source:
            cfg.encoder_threads = int(source["AIAGENT_ASR_ENCODER_THREADS"])
        if "AIAGENT_ASR_DECODER_THREADS" in source:
            cfg.decoder_threads = int(source["AIAGENT_ASR_DECODER_THREADS"])
        if "AIAGENT_ASR_JOINER_THREADS" in source:
            cfg.joiner_threads = int(source["AIAGENT_ASR_JOINER_THREADS"])
        if "AIAGENT_ASR_INTER_OP_THREADS" in source:
            cfg.inter_op_threads = int(source["AIAGENT_ASR_INTER_OP_THREADS"])
        if "AIAGENT_ASR_ENABLE_ENCODER_MEM_ARENA" in source:
            cfg.enable_encoder_mem_arena = _parse_bool(
                source["AIAGENT_ASR_ENABLE_ENCODER_MEM_ARENA"],
                field_name="AIAGENT_ASR_ENABLE_ENCODER_MEM_ARENA",
            )
        if "AIAGENT_ASR_ENABLE_ENCODER_MEM_PATTERN" in source:
            cfg.enable_encoder_mem_pattern = _parse_bool(
                source["AIAGENT_ASR_ENABLE_ENCODER_MEM_PATTERN"],
                field_name="AIAGENT_ASR_ENABLE_ENCODER_MEM_PATTERN",
            )

        if "AIAGENT_ASR_MAX_CONCURRENCY" in source:
            cfg.max_concurrency = int(source["AIAGENT_ASR_MAX_CONCURRENCY"])
        if "AIAGENT_ASR_MAX_QUEUE_SIZE" in source:
            cfg.max_queue_size = int(source["AIAGENT_ASR_MAX_QUEUE_SIZE"])
        if "AIAGENT_ASR_IDLE_UNLOAD_SECONDS" in source:
            cfg.idle_unload_seconds = float(source["AIAGENT_ASR_IDLE_UNLOAD_SECONDS"])

        if "AIAGENT_ASR_DECODING_MODE" in source:
            cfg.decoding_mode = AsrDecodingMode(source["AIAGENT_ASR_DECODING_MODE"].strip().lower())
        if "AIAGENT_ASR_BEAM_WIDTH" in source:
            cfg.beam_width = int(source["AIAGENT_ASR_BEAM_WIDTH"])

        if "AIAGENT_ASR_AUTO_UPDATE" in source:
            cfg.auto_update = _parse_bool(source["AIAGENT_ASR_AUTO_UPDATE"], field_name="AIAGENT_ASR_AUTO_UPDATE")
        if "AIAGENT_ASR_OFFLINE_MODE" in source:
            cfg.offline_mode = _parse_bool(source["AIAGENT_ASR_OFFLINE_MODE"], field_name="AIAGENT_ASR_OFFLINE_MODE")
        if "AIAGENT_ASR_ALLOW_EXTERNAL_FALLBACK" in source:
            cfg.allow_external_fallback = _parse_bool(
                source["AIAGENT_ASR_ALLOW_EXTERNAL_FALLBACK"],
                field_name="AIAGENT_ASR_ALLOW_EXTERNAL_FALLBACK",
            )

        if "AIAGENT_ASR_VAD_THRESHOLD" in source:
            cfg.vad_threshold = float(source["AIAGENT_ASR_VAD_THRESHOLD"])
        if "AIAGENT_ASR_VAD_MIN_SPEECH_MS" in source:
            cfg.vad_min_speech_ms = int(source["AIAGENT_ASR_VAD_MIN_SPEECH_MS"])
        if "AIAGENT_ASR_VAD_MIN_SILENCE_MS" in source:
            cfg.vad_min_silence_ms = int(source["AIAGENT_ASR_VAD_MIN_SILENCE_MS"])
        if "AIAGENT_ASR_VAD_SPEECH_PAD_MS" in source:
            cfg.vad_speech_pad_ms = int(source["AIAGENT_ASR_VAD_SPEECH_PAD_MS"])
        if "AIAGENT_ASR_VAD_MAX_UTTERANCE_MS" in source:
            cfg.vad_max_utterance_ms = int(source["AIAGENT_ASR_VAD_MAX_UTTERANCE_MS"])

        if "AIAGENT_ASR_MAX_INPUT_BYTES" in source:
            cfg.max_input_bytes = int(source["AIAGENT_ASR_MAX_INPUT_BYTES"])
        if "AIAGENT_ASR_MAX_AUDIO_DURATION_SECONDS" in source:
            cfg.max_audio_duration_seconds = float(source["AIAGENT_ASR_MAX_AUDIO_DURATION_SECONDS"])
        if "AIAGENT_ASR_TIMEOUT_SECONDS" in source:
            cfg.timeout_seconds = float(source["AIAGENT_ASR_TIMEOUT_SECONDS"])

        if cfg.config_state_path is not None:
            persisted = load_runtime_overrides(cfg.config_state_path)
            if "preset" in persisted:
                _apply_override_to_config(cfg, "preset", persisted["preset"])
            for k, v in persisted.items():
                if k == "preset":
                    continue
                _apply_override_to_config(cfg, k, v)

        avail_cpu = max(1, detect_available_cpus())
        max_enc_threads = max(1, avail_cpu // max(1, cfg.max_concurrency))
        cfg.encoder_threads = min(cfg.encoder_threads, max_enc_threads)

        cfg.validate()
        return cfg

    def validate(self) -> None:
        if not self.model_id.strip():
            raise ValueError("model_id must be non-empty")
        if self.execution_mode not in {"in_process", "worker"}:
            raise ValueError(f"execution_mode must be 'in_process' or 'worker', got {self.execution_mode!r}")
        if self.worker_health_port < 0 or self.worker_health_port > 65535:
            raise ValueError("worker_health_port must be between 0 and 65535")
        for attr in (
            "encoder_threads",
            "decoder_threads",
            "joiner_threads",
            "inter_op_threads",
            "max_concurrency",
            "max_queue_size",
            "beam_width",
            "max_concurrent_uploads",
            "max_ffmpeg_processes",
            "max_vad_concurrency",
            "max_tenant_concurrent_jobs",
            "max_user_concurrent_jobs",
            "max_tenant_realtime_sessions",
            "max_user_realtime_sessions",
            "max_ticket_store_size",
            "max_tickets_per_user_per_minute",
        ):
            if getattr(self, attr) < 1:
                raise ValueError(f"{attr} must be >= 1")
        if self.idle_unload_seconds < 0.0:
            raise ValueError("idle_unload_seconds must be >= 0.0")
        if not 0.0 <= self.vad_threshold <= 1.0:
            raise ValueError("vad_threshold must be between 0.0 and 1.0")
        if self.vad_min_speech_ms < 0:
            raise ValueError("vad_min_speech_ms must be >= 0")
        if self.vad_min_silence_ms < 0:
            raise ValueError("vad_min_silence_ms must be >= 0")
        if self.vad_speech_pad_ms < 0:
            raise ValueError("vad_speech_pad_ms must be >= 0")
        if self.vad_max_utterance_ms < 1000:
            raise ValueError("vad_max_utterance_ms must be >= 1000")
        for attr in (
            "max_input_bytes",
            "max_spool_bytes",
            "max_result_cache_bytes",
        ):
            if getattr(self, attr) <= 0:
                raise ValueError(f"{attr} must be > 0")
        for attr in (
            "max_audio_duration_seconds",
            "timeout_seconds",
            "max_realtime_session_seconds",
            "realtime_idle_timeout_seconds",
            "job_result_ttl_seconds",
        ):
            if getattr(self, attr) <= 0.0:
                raise ValueError(f"{attr} must be > 0.0")

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "preset": self.preset.value,
            "model_id": self.model_id,
            "precision": self.precision.value,
            "execution_mode": self.execution_mode,
            "encoder_threads": self.encoder_threads,
            "decoder_threads": self.decoder_threads,
            "joiner_threads": self.joiner_threads,
            "inter_op_threads": self.inter_op_threads,
            "enable_encoder_mem_arena": self.enable_encoder_mem_arena,
            "enable_encoder_mem_pattern": self.enable_encoder_mem_pattern,
            "max_concurrency": self.max_concurrency,
            "max_queue_size": self.max_queue_size,
            "idle_unload_seconds": self.idle_unload_seconds,
            "decoding_mode": self.decoding_mode.value,
            "beam_width": self.beam_width,
            "auto_update": self.auto_update,
            "offline_mode": self.offline_mode,
            "allow_external_fallback": self.allow_external_fallback,
            "vad_threshold": self.vad_threshold,
            "vad_min_speech_ms": self.vad_min_speech_ms,
            "vad_min_silence_ms": self.vad_min_silence_ms,
            "vad_speech_pad_ms": self.vad_speech_pad_ms,
            "vad_max_utterance_ms": self.vad_max_utterance_ms,
            "max_input_bytes": self.max_input_bytes,
            "max_audio_duration_seconds": self.max_audio_duration_seconds,
            "timeout_seconds": self.timeout_seconds,
            "max_spool_bytes": self.max_spool_bytes,
            "max_concurrent_uploads": self.max_concurrent_uploads,
            "max_ffmpeg_processes": self.max_ffmpeg_processes,
            "max_vad_concurrency": self.max_vad_concurrency,
            "max_tenant_concurrent_jobs": self.max_tenant_concurrent_jobs,
            "max_user_concurrent_jobs": self.max_user_concurrent_jobs,
            "max_tenant_realtime_sessions": self.max_tenant_realtime_sessions,
            "max_user_realtime_sessions": self.max_user_realtime_sessions,
            "max_realtime_session_seconds": self.max_realtime_session_seconds,
            "realtime_idle_timeout_seconds": self.realtime_idle_timeout_seconds,
            "max_ticket_store_size": self.max_ticket_store_size,
            "max_tickets_per_user_per_minute": self.max_tickets_per_user_per_minute,
            "max_result_cache_bytes": self.max_result_cache_bytes,
            "job_result_ttl_seconds": self.job_result_ttl_seconds,
        }
