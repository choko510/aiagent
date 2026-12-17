"""Streaming O(1)-RAM audio/video decoder and media validation for native ASR (Waves 4, 5 & R11-04)."""

from __future__ import annotations

import json
import logging
import os
import selectors
import shutil
import signal
import stat
import subprocess
import threading
import time
import wave
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np
from numpy.typing import NDArray

from aiagent_multimodal.asr.contracts import AsrError, AsrErrorCode, CancellationToken

logger = logging.getLogger(__name__)

TARGET_SAMPLE_RATE_HZ: int = 16000
DEFAULT_FFMPEG_MAX_CONCURRENCY: int = 2

_DEFAULT_FFMPEG_SEMAPHORE = threading.Semaphore(DEFAULT_FFMPEG_MAX_CONCURRENCY)


def get_ffmpeg_semaphore() -> threading.Semaphore:
    """Return the module-level bounded semaphore limiting concurrent ffmpeg/ffprobe subprocesses."""
    return _DEFAULT_FFMPEG_SEMAPHORE


SUPPORTED_AUDIO_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".wav",
        ".mp3",
        ".m4a",
        ".aac",
        ".ogg",
        ".opus",
        ".flac",
        ".webm",
    }
)

SUPPORTED_VIDEO_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".mp4",
        ".mkv",
        ".mov",
        ".avi",
        ".webm",
    }
)

SUPPORTED_MEDIA_EXTENSIONS: frozenset[str] = SUPPORTED_AUDIO_EXTENSIONS | SUPPORTED_VIDEO_EXTENSIONS


@dataclass(frozen=True, slots=True)
class AudioStreamInfo:
    """Metadata for a single audio stream inside a media container."""

    index: int
    stream_index: int
    codec_name: str
    sample_rate_hz: int | None
    channels: int | None
    language: str | None = None
    duration_ms: int | None = None


@dataclass(frozen=True, slots=True)
class MediaProbeInfo:
    """Container-level media probe summary."""

    duration_ms: int | None
    audio_streams: tuple[AudioStreamInfo, ...]
    has_video: bool
    format_name: str


def _acquire_semaphore_with_deadline(
    semaphore: threading.Semaphore,
    *,
    deadline: float,
    cancel_token: CancellationToken | None,
    timeout_message: str,
) -> None:
    """Acquire a semaphore while honoring cancellation tokens and monotonic deadlines."""
    while True:
        if cancel_token is not None:
            cancel_token.raise_if_cancelled()
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            raise AsrError(AsrErrorCode.TIMEOUT, timeout_message, retryable=True)
        if semaphore.acquire(timeout=min(0.1, remaining)):
            return


def validate_media_path(
    path: str | Path,
    *,
    allowed_root: Path | None = None,
    max_bytes: int | None = None,
) -> Path:
    """Validate and resolve a media file path safely.

    Prevents path traversal, null bytes, leading-dash argument injection,
    non-regular files (FIFOs, sockets, devices, directories), and oversized inputs.
    """
    raw_str = os.fspath(path)
    if not raw_str or not raw_str.strip():
        raise AsrError(AsrErrorCode.INVALID_AUDIO, "Media path must be non-empty.")

    if "\x00" in raw_str:
        raise AsrError(
            AsrErrorCode.PATH_TRAVERSAL,
            "Media path contains a forbidden null byte.",
        )

    if raw_str.startswith("-"):
        raise AsrError(
            AsrErrorCode.PATH_TRAVERSAL,
            "Media path must not start with '-' (argument injection protection).",
        )

    raw_path = Path(raw_str)
    if ".." in raw_path.parts:
        raise AsrError(
            AsrErrorCode.PATH_TRAVERSAL,
            "Media path must not contain '..' traversal segments.",
        )

    try:
        resolved = raw_path.resolve(strict=True)
    except OSError as exc:
        logger.warning("Media file path resolution failed: %s", exc)
        raise AsrError(
            AsrErrorCode.INVALID_AUDIO,
            "Media file is not accessible.",
        ) from exc

    if allowed_root is not None:
        root_resolved = allowed_root.resolve()
        if not resolved.is_relative_to(root_resolved):
            raise AsrError(
                AsrErrorCode.PATH_TRAVERSAL,
                "Media path escapes the allowed root directory.",
            )

    try:
        st = resolved.stat()
    except OSError as exc:
        logger.warning("Unable to stat media file: %s", exc)
        raise AsrError(
            AsrErrorCode.INVALID_AUDIO,
            "Unable to inspect media file metadata.",
        ) from exc

    if not stat.S_ISREG(st.st_mode):
        raise AsrError(
            AsrErrorCode.INVALID_AUDIO,
            "Media path must refer to a regular file.",
        )

    if max_bytes is not None and st.st_size > max_bytes:
        raise AsrError(
            AsrErrorCode.AUDIO_TOO_LONG,
            f"Media file size ({st.st_size} bytes) exceeds maximum allowed ({max_bytes} bytes).",
            details={"size_bytes": st.st_size, "max_bytes": max_bytes},
        )

    return resolved


def _parse_optional_duration_ms(raw: Any) -> int | None:
    if raw is None:
        return None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return None
    if val < 0.0:
        return None
    return round(val * 1000.0)


def _parse_optional_int(raw: Any) -> int | None:
    if raw is None:
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def probe_media(
    path: Path,
    *,
    timeout_seconds: float = 15.0,
    ffmpeg_semaphore: threading.Semaphore | None = None,
    use_default_semaphore: bool = True,
) -> MediaProbeInfo:
    """Inspect a WAV file via stdlib ``wave`` or compressed audio/video via ``ffprobe``."""
    resolved = validate_media_path(path)
    ext = resolved.suffix.lower()

    if ext == ".wav":
        try:
            with wave.open(str(resolved), "rb") as wf:
                nchannels = wf.getnchannels()
                sampwidth = wf.getsampwidth()
                framerate = wf.getframerate()
                nframes = wf.getnframes()
            wav_duration_ms = round((nframes / float(framerate)) * 1000.0) if framerate > 0 else 0
            stream = AudioStreamInfo(
                index=0,
                stream_index=0,
                codec_name=f"pcm_{sampwidth * 8}bit",
                sample_rate_hz=framerate,
                channels=nchannels,
                language=None,
                duration_ms=wav_duration_ms,
            )
            return MediaProbeInfo(
                duration_ms=wav_duration_ms,
                audio_streams=(stream,),
                has_video=False,
                format_name="wav",
            )
        except wave.Error:
            pass

    ffprobe_bin = shutil.which("ffprobe")
    if ffprobe_bin is None:
        raise AsrError(
            AsrErrorCode.DEPENDENCY_MISSING,
            "ffprobe is required to inspect non-PCM media files but was not found on PATH.",
        )

    cmd = [
        ffprobe_bin,
        "-v",
        "error",
        "-print_format",
        "json",
        "-show_format",
        "-show_streams",
        "-protocol_whitelist",
        "file",
        "-i",
        str(resolved),
    ]

    sem = (
        ffmpeg_semaphore
        if ffmpeg_semaphore is not None
        else (_DEFAULT_FFMPEG_SEMAPHORE if use_default_semaphore else None)
    )
    deadline = time.monotonic() + max(0.0, timeout_seconds)
    if sem is not None:
        _acquire_semaphore_with_deadline(
            sem,
            deadline=deadline,
            cancel_token=None,
            timeout_message=f"ffprobe timed out after {timeout_seconds}s.",
        )
    try:
        remaining = max(0.05, deadline - time.monotonic())
        try:
            completed = subprocess.run(  # noqa: S603
                cmd,
                capture_output=True,
                text=True,
                timeout=remaining,
                shell=False,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise AsrError(
                AsrErrorCode.TIMEOUT,
                f"ffprobe timed out after {timeout_seconds}s.",
                retryable=True,
            ) from exc
        except OSError as exc:
            logger.warning("Failed to execute ffprobe: %s", exc)
            raise AsrError(
                AsrErrorCode.INVALID_AUDIO,
                "Failed to execute ffprobe for media inspection.",
            ) from exc
    finally:
        if sem is not None:
            sem.release()

    if completed.returncode != 0:
        stderr = (completed.stderr or "").strip()
        logger.warning(
            "ffprobe failed to inspect media file (exit=%s): %s",
            completed.returncode,
            stderr,
        )
        raise AsrError(
            AsrErrorCode.INVALID_AUDIO,
            f"ffprobe failed to inspect media file (exit code {completed.returncode}).",
        )

    try:
        payload: dict[str, Any] = json.loads(completed.stdout or "{}")
    except json.JSONDecodeError as exc:
        logger.warning("ffprobe returned invalid JSON: %s", exc)
        raise AsrError(
            AsrErrorCode.INVALID_AUDIO,
            "ffprobe returned invalid media metadata.",
        ) from exc

    fmt_raw = payload.get("format")
    fmt: dict[str, Any] = fmt_raw if isinstance(fmt_raw, dict) else {}
    format_name = str(fmt.get("format_name") or ext.lstrip(".") or "unknown")
    probe_duration_ms: int | None = _parse_optional_duration_ms(fmt.get("duration"))

    streams_val = payload.get("streams")
    streams_raw: list[Any] = streams_val if isinstance(streams_val, list) else []
    audio_streams: list[AudioStreamInfo] = []
    has_video = False
    audio_idx = 0

    for item in streams_raw:
        if not isinstance(item, dict):
            continue
        codec_type = str(item.get("codec_type") or "").lower()
        if codec_type == "video":
            has_video = True
        elif codec_type == "audio":
            tags_raw = item.get("tags")
            tags: dict[str, Any] = tags_raw if isinstance(tags_raw, dict) else {}
            lang_raw = tags.get("language")
            lang = str(lang_raw).strip() if isinstance(lang_raw, str) and lang_raw.strip() else None
            stream_dur = _parse_optional_duration_ms(item.get("duration"))
            audio_streams.append(
                AudioStreamInfo(
                    index=audio_idx,
                    stream_index=int(item.get("index", audio_idx)),
                    codec_name=str(item.get("codec_name") or "unknown"),
                    sample_rate_hz=_parse_optional_int(item.get("sample_rate")),
                    channels=_parse_optional_int(item.get("channels")),
                    language=lang,
                    duration_ms=stream_dur if stream_dur is not None else probe_duration_ms,
                )
            )
            audio_idx += 1

    if probe_duration_ms is None and audio_streams:
        for stream in audio_streams:
            if stream.duration_ms is not None:
                probe_duration_ms = stream.duration_ms
                break

    return MediaProbeInfo(
        duration_ms=probe_duration_ms,
        audio_streams=tuple(audio_streams),
        has_video=has_video,
        format_name=format_name,
    )


def _decode_pcm_bytes_to_f32(raw_bytes: bytes, sampwidth: int, nchannels: int) -> NDArray[np.float32]:
    """Decode raw interleaved PCM bytes (8/16/24/32-bit) into mono float32 in ``[-1, 1]``."""
    if not raw_bytes:
        return np.empty((0,), dtype=np.float32)

    if sampwidth == 1:
        samples = (np.frombuffer(raw_bytes, dtype=np.uint8).astype(np.float32) - 128.0) / 128.0
    elif sampwidth == 2:
        samples = np.frombuffer(raw_bytes, dtype="<i2").astype(np.float32) / 32768.0
    elif sampwidth == 3:
        raw_u8 = np.frombuffer(raw_bytes, dtype=np.uint8)
        n_vals = raw_u8.size // 3
        if n_vals == 0:
            return np.empty((0,), dtype=np.float32)
        triples = raw_u8[: n_vals * 3].reshape(n_vals, 3)
        packed = np.zeros((n_vals, 4), dtype=np.uint8)
        packed[:, 1:4] = triples
        i32 = packed.view("<i4").reshape(-1) >> 8
        samples = i32.astype(np.float32) / 8388608.0
    elif sampwidth == 4:
        samples = np.frombuffer(raw_bytes, dtype="<i4").astype(np.float32) / 2147483648.0
    else:
        raise AsrError(
            AsrErrorCode.UNSUPPORTED_FORMAT,
            f"Unsupported WAV PCM sample width: {sampwidth} bytes.",
        )

    if nchannels > 1:
        usable = (samples.size // nchannels) * nchannels
        if usable == 0:
            return np.empty((0,), dtype=np.float32)
        samples = samples[:usable].reshape(-1, nchannels).mean(axis=1, dtype=np.float32)

    return np.ascontiguousarray(samples, dtype=np.float32)


def resample_linear_f32(
    samples: NDArray[np.float32],
    src_rate: int,
    dst_rate: int = TARGET_SAMPLE_RATE_HZ,
) -> NDArray[np.float32]:
    """Linearly resample a 1-D float32 audio block from ``src_rate`` to ``dst_rate``."""
    if src_rate == dst_rate or samples.size == 0:
        return np.ascontiguousarray(samples, dtype=np.float32)
    out_len = max(1, round(samples.size * (float(dst_rate) / float(src_rate))))
    if samples.size == 1:
        return np.full((out_len,), float(samples[0]), dtype=np.float32)
    x_old = np.linspace(0.0, 1.0, num=samples.size, endpoint=True, dtype=np.float64)
    x_new = np.linspace(0.0, 1.0, num=out_len, endpoint=True, dtype=np.float64)
    return np.ascontiguousarray(np.interp(x_new, x_old, samples.astype(np.float64)).astype(np.float32))


def _stream_wav_pcm_16k_mono(
    resolved: Path,
    *,
    chunk_samples: int,
    audio_track_index: int | None,
    cancel_token: CancellationToken | None,
    deadline: float,
) -> Iterator[NDArray[np.float32]]:
    if audio_track_index is not None and audio_track_index != 0:
        raise AsrError(
            AsrErrorCode.INVALID_AUDIO,
            f"WAV files only contain audio track 0, got track index {audio_track_index}.",
        )

    with wave.open(str(resolved), "rb") as wf:
        nchannels = wf.getnchannels()
        sampwidth = wf.getsampwidth()
        framerate = wf.getframerate()
        if nchannels < 1 or framerate <= 0:
            raise AsrError(AsrErrorCode.INVALID_AUDIO, "WAV file has invalid channel count or sample rate.")

        read_frames = max(chunk_samples, round(framerate * 0.25))
        pending = np.empty((0,), dtype=np.float32)
        yielded_any = False

        while True:
            if cancel_token is not None:
                cancel_token.raise_if_cancelled()
            if time.monotonic() > deadline:
                raise AsrError(AsrErrorCode.TIMEOUT, "Audio decoding timed out.", retryable=True)

            raw = wf.readframes(read_frames)
            if not raw:
                break

            mono = _decode_pcm_bytes_to_f32(raw, sampwidth, nchannels)
            if framerate != TARGET_SAMPLE_RATE_HZ:
                mono = resample_linear_f32(mono, framerate, TARGET_SAMPLE_RATE_HZ)

            pending = np.concatenate((pending, mono), axis=0) if pending.size > 0 else mono

            offset = 0
            total = int(pending.shape[0])
            while total - offset >= chunk_samples:
                if cancel_token is not None:
                    cancel_token.raise_if_cancelled()
                if time.monotonic() > deadline:
                    raise AsrError(AsrErrorCode.TIMEOUT, "Audio decoding timed out.", retryable=True)
                yielded_any = True
                yield np.ascontiguousarray(pending[offset : offset + chunk_samples], dtype=np.float32).copy()
                offset += chunk_samples

            if offset > 0:
                pending = pending[offset:].copy()

        if pending.size > 0:
            yielded_any = True
            yield np.ascontiguousarray(pending, dtype=np.float32).copy()

        if not yielded_any:
            raise AsrError(
                AsrErrorCode.INVALID_AUDIO,
                "No audio samples decoded from WAV file.",
            )


def _kill_process_group(proc: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            proc.kill()
        except OSError:
            pass


def _stream_ffmpeg_pcm_16k_mono(
    resolved: Path,
    *,
    chunk_samples: int,
    audio_track_index: int | None,
    cancel_token: CancellationToken | None,
    deadline: float,
    ffmpeg_semaphore: threading.Semaphore | None = None,
    use_default_semaphore: bool = True,
) -> Iterator[NDArray[np.float32]]:
    ffmpeg_bin = shutil.which("ffmpeg")
    if ffmpeg_bin is None:
        raise AsrError(
            AsrErrorCode.DEPENDENCY_MISSING,
            "ffmpeg is required to decode compressed audio/video files but was not found on PATH.",
        )

    track_idx = 0 if audio_track_index is None else audio_track_index
    if track_idx < 0:
        raise AsrError(AsrErrorCode.INVALID_AUDIO, f"audio_track_index must be >= 0, got {track_idx}.")

    cmd = [
        ffmpeg_bin,
        "-nostdin",
        "-nostats",
        "-hide_banner",
        "-loglevel",
        "error",
        "-threads",
        "1",
        "-protocol_whitelist",
        "file,pipe",
        "-i",
        str(resolved),
        "-map",
        f"0:a:{track_idx}",
        "-vn",
        "-ac",
        "1",
        "-ar",
        str(TARGET_SAMPLE_RATE_HZ),
        "-f",
        "f32le",
        "pipe:1",
    ]

    sem = (
        ffmpeg_semaphore
        if ffmpeg_semaphore is not None
        else (_DEFAULT_FFMPEG_SEMAPHORE if use_default_semaphore else None)
    )
    if sem is not None:
        _acquire_semaphore_with_deadline(
            sem,
            deadline=deadline,
            cancel_token=cancel_token,
            timeout_message="FFmpeg audio decoding timed out.",
        )

    proc: subprocess.Popen[bytes] | None = None
    stderr_thread: threading.Thread | None = None
    selector: selectors.BaseSelector | None = None

    try:
        try:
            proc = subprocess.Popen(  # noqa: S603
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                start_new_session=True,
            )
        except OSError as exc:
            logger.warning("Failed to launch ffmpeg: %s", exc)
            raise AsrError(
                AsrErrorCode.INVALID_AUDIO,
                "Failed to launch ffmpeg for audio decoding.",
            ) from exc

        bytes_per_chunk = chunk_samples * 4
        leftover = bytearray()
        yielded_any = False
        stderr_tail = bytearray()
        stderr_limit = 4096

        def _drain_stderr(stream: Any) -> None:
            try:
                while True:
                    data = stream.read(4096)
                    if not data:
                        break
                    stderr_tail.extend(data)
                    if len(stderr_tail) > stderr_limit:
                        del stderr_tail[: len(stderr_tail) - stderr_limit]
            except Exception:
                pass

        assert proc.stdout is not None
        assert proc.stderr is not None

        stderr_thread = threading.Thread(
            target=_drain_stderr,
            args=(proc.stderr,),
            name="asr-ffmpeg-stderr-drain",
            daemon=True,
        )
        stderr_thread.start()

        selector = selectors.DefaultSelector()
        stdout_fd = proc.stdout.fileno()
        selector.register(stdout_fd, selectors.EVENT_READ)

        while True:
            if cancel_token is not None and cancel_token.is_cancelled:
                _kill_process_group(proc)
                proc.wait(timeout=5.0)
                cancel_token.raise_if_cancelled()

            if time.monotonic() > deadline:
                _kill_process_group(proc)
                proc.wait(timeout=5.0)
                raise AsrError(AsrErrorCode.TIMEOUT, "FFmpeg audio decoding timed out.", retryable=True)

            ready = selector.select(timeout=0.1)
            if not ready:
                continue

            raw = os.read(stdout_fd, bytes_per_chunk)
            if not raw:
                break

            leftover.extend(raw)
            while len(leftover) >= bytes_per_chunk:
                chunk_view = memoryview(leftover)[:bytes_per_chunk]
                arr = np.frombuffer(chunk_view, dtype="<f4").copy()
                chunk_view.release()
                del leftover[:bytes_per_chunk]
                if not bool(np.all(np.isfinite(arr))):
                    raise AsrError(
                        AsrErrorCode.INVALID_AUDIO,
                        "FFmpeg decoded non-finite (NaN/Inf) audio samples.",
                    )
                yielded_any = True
                yield arr

        aligned = (len(leftover) // 4) * 4
        if aligned > 0:
            arr = np.frombuffer(bytes(leftover[:aligned]), dtype="<f4").copy()
            if not bool(np.all(np.isfinite(arr))):
                raise AsrError(
                    AsrErrorCode.INVALID_AUDIO,
                    "FFmpeg decoded non-finite (NaN/Inf) audio samples.",
                )
            yielded_any = True
            yield arr

        returncode = proc.wait(timeout=10.0)
        stderr_thread.join(timeout=2.0)
        if returncode != 0:
            stderr_msg = bytes(stderr_tail).decode("utf-8", errors="replace").strip()
            logger.warning(
                "FFmpeg failed to decode audio track %d (exit=%s): %s",
                track_idx,
                returncode,
                stderr_msg,
            )
            raise AsrError(
                AsrErrorCode.INVALID_AUDIO,
                f"FFmpeg failed to decode audio track {track_idx} (exit code {returncode}).",
            )
        if not yielded_any:
            raise AsrError(
                AsrErrorCode.INVALID_AUDIO,
                f"No audio samples decoded from track {track_idx}.",
            )
    except BaseException:
        if proc is not None and proc.poll() is None:
            _kill_process_group(proc)
            try:
                proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                pass
        raise
    finally:
        if selector is not None:
            selector.close()
        if proc is not None:
            if proc.stdout is not None:
                proc.stdout.close()
            if proc.stderr is not None:
                proc.stderr.close()
            if proc.poll() is None:
                _kill_process_group(proc)
                try:
                    proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    pass
        if sem is not None:
            sem.release()


def stream_pcm_16k_mono(
    path: Path,
    *,
    chunk_samples: int = 512,
    audio_track_index: int | None = None,
    cancel_token: CancellationToken | None = None,
    timeout_seconds: float = 600.0,
    ffmpeg_semaphore: threading.Semaphore | None = None,
    use_default_semaphore: bool = True,
) -> Iterator[NDArray[np.float32]]:
    """Stream 16 kHz mono float32 PCM chunks from audio or video in O(1) RAM."""
    if chunk_samples <= 0:
        raise ValueError("chunk_samples must be > 0")
    if timeout_seconds <= 0.0:
        raise ValueError("timeout_seconds must be > 0.0")

    resolved = validate_media_path(path)
    ext = resolved.suffix.lower()
    if ext not in SUPPORTED_MEDIA_EXTENSIONS:
        raise AsrError(
            AsrErrorCode.UNSUPPORTED_FORMAT,
            f"Unsupported media format '{ext or '<none>'}'.",
            details={"extension": ext},
        )

    deadline = time.monotonic() + timeout_seconds

    if ext == ".wav":
        use_pure_wav = True
        try:
            with wave.open(str(resolved), "rb") as wf:
                wav_rate = wf.getframerate()
            if wav_rate != TARGET_SAMPLE_RATE_HZ and shutil.which("ffmpeg") is not None:
                use_pure_wav = False
        except wave.Error:
            use_pure_wav = False

        if use_pure_wav:
            try:
                yield from _stream_wav_pcm_16k_mono(
                    resolved,
                    chunk_samples=chunk_samples,
                    audio_track_index=audio_track_index,
                    cancel_token=cancel_token,
                    deadline=deadline,
                )
                return
            except wave.Error:
                pass

    yield from _stream_ffmpeg_pcm_16k_mono(
        resolved,
        chunk_samples=chunk_samples,
        audio_track_index=audio_track_index,
        cancel_token=cancel_token,
        deadline=deadline,
        ffmpeg_semaphore=ffmpeg_semaphore,
        use_default_semaphore=use_default_semaphore,
    )


__all__ = [
    "DEFAULT_FFMPEG_MAX_CONCURRENCY",
    "SUPPORTED_AUDIO_EXTENSIONS",
    "SUPPORTED_MEDIA_EXTENSIONS",
    "SUPPORTED_VIDEO_EXTENSIONS",
    "TARGET_SAMPLE_RATE_HZ",
    "AudioStreamInfo",
    "MediaProbeInfo",
    "get_ffmpeg_semaphore",
    "probe_media",
    "resample_linear_f32",
    "stream_pcm_16k_mono",
    "validate_media_path",
]
