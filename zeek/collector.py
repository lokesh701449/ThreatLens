"""Incremental, crash-safe Zeek JSON log collector.

LIMITATION (Phase C Step 1): Normalized records are currently held in memory
and not yet persisted to a durable downstream store (e.g. SQLite/queue).
Checkpoints must only be committed after the caller confirms downstream
acceptance of the batch.
"""

from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import threading
from typing import Callable
import uuid

from zeek.parser import parse_zeek_record
from zeek.schemas import (
    CollectorCheckpoint,
    CollectorDiagnostics,
    FileCheckpointState,
    IngestionMode,
    ParsedZeekRecord,
    ZEEK_LOG_FILENAMES,
    ZeekLogType,
    ZeekPollBatch,
)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _hash_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class ZeekCollectorConfig:
    """Configuration for incremental Zeek log tailing or static capture loading."""

    log_dir: Path
    checkpoint_path: Path | None = None
    capture_ingest_time: bool = True
    max_dedup_entries_per_log: int = 50_000
    log_types: tuple[ZeekLogType, ...] = ("conn", "dns", "ssl", "quic", "x509")
    skip_malformed_lines: bool = False
    clock_fn: Callable[[], datetime] = field(default=_utc_now)


class ZeekLogCollector:
    """Incremental file-tailing Zeek log collector with atomic checkpointing.

    Concurrency contract:
    - Each `ZeekLogCollector` instance serializes `poll()`, `commit_checkpoint()`,
      and `checkpoint` reads with an internal `threading.Lock` and rejects
      out-of-order stale batch commits via monotonic `generation` checks.
    - Single-process ownership per `checkpoint_path` is required (multiple
      independent OS processes must not share the same checkpoint file).

    Primary duplicate prevention relies on committed per-file `(inode, offset,
    last_line_sha256)` boundaries. A bounded per-log dedup window guards against
    re-reads across crash recovery or log rotations while reporting evictions
    explicitly through `CollectorDiagnostics`. Enrichment indexes live in
    `ZeekNormalizer` so bounded dedup eviction never discards cached X.509 certs.
    """

    def __init__(self, config: ZeekCollectorConfig) -> None:
        self.config = config
        if self.config.max_dedup_entries_per_log < 1:
            raise ValueError("max_dedup_entries_per_log must be >= 1.")
        self._lock = threading.Lock()
        self._checkpoint = self._load_checkpoint()

    @property
    def checkpoint(self) -> CollectorCheckpoint:
        """Return a deep copy of the last committed checkpoint state."""
        with self._lock:
            return self._checkpoint.model_copy(deep=True)

    def _load_checkpoint(self) -> CollectorCheckpoint:
        path = self.config.checkpoint_path
        if path is None or not path.exists():
            return CollectorCheckpoint()
        raw = path.read_text(encoding="utf-8")
        return CollectorCheckpoint.model_validate_json(raw)

    def _detect_rotation_or_truncation(
        self, file_path: Path, state: FileCheckpointState | None, stat_res: os.stat_result
    ) -> tuple[int, bool]:
        """Verify file identity and boundary hash before reading from committed_offset."""
        if state is None:
            return 0, False
        if stat_res.st_ino != state.inode or stat_res.st_size < state.committed_offset:
            return 0, True
        if state.committed_offset > 0 and state.last_line_length > 0 and state.last_line_sha256:
            if state.committed_offset < state.last_line_length:
                return 0, True
            with file_path.open("rb") as fh:
                fh.seek(state.committed_offset - state.last_line_length)
                prev_tail = fh.read(state.last_line_length)
            if _hash_bytes(prev_tail) != state.last_line_sha256:
                return 0, True
        return state.committed_offset, False

    def poll(self) -> ZeekPollBatch:
        """Read newly terminated lines from configured Zeek logs without advancing checkpoint.

        Thread-safe per collector instance. Caller MUST call
        `commit_checkpoint(batch, durable_storage_confirmed=True)` only after
        downstream storage has durably accepted `batch.records`.
        """
        with self._lock:
            return self._poll_unlocked()

    def _poll_unlocked(self) -> ZeekPollBatch:
        ingestion_mode: IngestionMode = (
            "collector_ingest" if self.config.capture_ingest_time else "historical_unrecorded"
        )
        staged = self._checkpoint.model_copy(deep=True)
        staged.generation = self._checkpoint.generation + 1
        dedup_maps: dict[ZeekLogType, OrderedDict[str, None]] = {
            lt: OrderedDict.fromkeys(staged.recent_dedup_keys.get(lt, []))
            for lt in self.config.log_types
        }
        records: list[ParsedZeekRecord] = []

        # Read non-conn enrichment logs first inside a batch, or preserve exact order per log type:
        # reading x509 -> dns -> ssl -> quic -> conn ensures sub-logs observed in the same poll
        # cycle are indexed before conn flows in that same poll are normalized.
        ordered_types: list[ZeekLogType] = [
            lt for lt in ("x509", "dns", "ssl", "quic", "conn") if lt in self.config.log_types
        ]

        for log_type in ordered_types:
            file_path = self.config.log_dir / ZEEK_LOG_FILENAMES[log_type]
            if not file_path.exists():
                continue

            stat_res = file_path.stat()
            prev_state = staged.files.get(log_type)
            start_offset, rotated = self._detect_rotation_or_truncation(file_path, prev_state, stat_res)
            if rotated:
                staged.diagnostics.rotations_or_truncations += 1

            with file_path.open("rb") as fh:
                fh.seek(start_offset)
                raw_chunk = fh.read()

            last_nl = raw_chunk.rfind(b"\n")
            if last_nl == -1:
                # Incomplete line or empty tail; hold position safely until newline arrives.
                staged.files[log_type] = FileCheckpointState(
                    inode=stat_res.st_ino,
                    committed_offset=start_offset,
                    last_line_sha256=(None if rotated else (prev_state.last_line_sha256 if prev_state else None)),
                    last_line_length=(0 if rotated else (prev_state.last_line_length if prev_state else 0)),
                )
                continue

            complete_bytes = raw_chunk[: last_nl + 1]
            new_offset = start_offset + len(complete_bytes)
            line_bytes_list = complete_bytes.splitlines(keepends=True)

            dedup_map = dedup_maps.setdefault(log_type, OrderedDict())
            cursor = start_offset
            last_line_hash: str | None = (
                None if rotated else (prev_state.last_line_sha256 if prev_state else None)
            )
            last_line_len: int = 0 if rotated else (prev_state.last_line_length if prev_state else 0)

            for raw_line_bytes in line_bytes_list:
                line_offset = cursor
                cursor += len(raw_line_bytes)
                last_line_hash = _hash_bytes(raw_line_bytes)
                last_line_len = len(raw_line_bytes)

                decoded = raw_line_bytes.decode("utf-8", errors="replace").strip()
                if not decoded:
                    continue

                t_ingest = self.config.clock_fn() if self.config.capture_ingest_time else None
                try:
                    rec = parse_zeek_record(
                        log_type,
                        decoded,
                        t_ingest_utc=t_ingest,
                        ingestion_mode=ingestion_mode,
                        source_file=str(file_path),
                        byte_offset=line_offset,
                        ingest_seq=staged.next_ingest_seq,
                    )
                except (ValueError, json.JSONDecodeError) as exc:
                    if not self.config.skip_malformed_lines:
                        raise ValueError(
                            f"Malformed Zeek line in {file_path} at offset {line_offset}: {exc}"
                        ) from exc
                    staged.diagnostics.malformed_lines_skipped += 1
                    continue

                staged.next_ingest_seq += 1
                if rec.dedup_key in dedup_map:
                    staged.diagnostics.duplicates_suppressed += 1
                    continue

                dedup_map[rec.dedup_key] = None
                if len(dedup_map) > self.config.max_dedup_entries_per_log:
                    dedup_map.popitem(last=False)
                    staged.diagnostics.dedup_cache_evictions += 1

                staged.diagnostics.records_parsed += 1
                if rec.stamp.clock_skew_detected:
                    staged.diagnostics.clock_skew_records += 1
                records.append(rec)

            staged.files[log_type] = FileCheckpointState(
                inode=stat_res.st_ino,
                committed_offset=new_offset,
                last_line_sha256=last_line_hash,
                last_line_length=last_line_len,
            )
            staged.recent_dedup_keys[log_type] = list(dedup_map.keys())

        return ZeekPollBatch(
            records=records,
            diagnostics=staged.diagnostics.model_copy(deep=True),
            pending_checkpoint=staged,
            durable_storage_confirmed=False,
        )

    def commit_checkpoint(
        self,
        batch: ZeekPollBatch,
        *,
        durable_storage_confirmed: bool = False,
    ) -> CollectorCheckpoint:
        """Advance and atomically persist checkpoint ONLY after durable acceptance is confirmed."""
        if not durable_storage_confirmed and not batch.durable_storage_confirmed:
            raise ValueError(
                "Cannot advance collector checkpoint until downstream storage acceptance is confirmed "
                "(pass durable_storage_confirmed=True after persisting the batch)."
            )

        with self._lock:
            expected_generation = self._checkpoint.generation + 1
            if batch.pending_checkpoint.generation != expected_generation:
                raise RuntimeError(
                    "Stale poll batch rejected: collector checkpoint already advanced "
                    f"(expected generation {expected_generation}, got {batch.pending_checkpoint.generation})."
                )
            committed = batch.pending_checkpoint.model_copy(deep=True)
            path = self.config.checkpoint_path
            if path is not None:
                self._write_checkpoint_atomic(path, committed)
            self._checkpoint = committed
            return committed.model_copy(deep=True)

    @staticmethod
    def _write_checkpoint_atomic(path: Path, checkpoint: CollectorCheckpoint) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        unique_suffix = f"{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:8]}"
        tmp_path = path.with_name(f".{path.name}.tmp.{unique_suffix}")
        payload = checkpoint.model_dump_json(indent=2)
        with tmp_path.open("w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        try:
            dir_fd = os.open(path.parent, os.O_RDONLY)
        except OSError:
            return
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
        finally:
            os.close(dir_fd)


def load_historical_capture(log_dir: Path | str) -> ZeekPollBatch:
    """Load a static Zeek capture directory without fabricating t_ingest timestamps."""
    collector = ZeekLogCollector(
        ZeekCollectorConfig(
            log_dir=Path(log_dir),
            checkpoint_path=None,
            capture_ingest_time=False,
        )
    )
    return collector.poll()
