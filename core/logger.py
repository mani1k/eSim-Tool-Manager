"""Structured, thread-safe audit logging.

Every operation produces one JSON object per line in ``logs/manager.log``.  The
same records feed an in-memory ring buffer (for the dashboard) and any number of
subscriber queues (for Server-Sent Events streaming).

Logging must never crash the application: file errors are swallowed after being
reported to stderr, and records are always sanitised before serialisation.
"""

from __future__ import annotations

import json
import os
import queue
import sys
import threading
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional

from core.models import to_jsonable

LOG_FILENAME = "manager.log"
DEFAULT_MAX_BYTES = 5 * 1024 * 1024
DEFAULT_BACKUPS = 3
LEVELS = ("DEBUG", "INFO", "WARN", "WARNING", "ERROR", "SIMULATED", "RECOMMENDATION")


def utc_now() -> str:
    """ISO-8601 UTC timestamp with a trailing ``Z``."""

    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _normalise_level(level: str) -> str:
    level = (level or "INFO").strip().upper()
    return "WARNING" if level == "WARN" else level


class ManagerLogger:
    """JSONL logger with rotation, ring buffer and streaming subscribers."""

    def __init__(
        self,
        log_dir: Optional[Path] = None,
        buffer_size: int = 2000,
        max_bytes: int = DEFAULT_MAX_BYTES,
        backups: int = DEFAULT_BACKUPS,
    ) -> None:
        self.log_dir = Path(log_dir) if log_dir else Path("logs")
        self.log_path = self.log_dir / LOG_FILENAME
        self.max_bytes = max(64 * 1024, int(max_bytes))
        self.backups = max(0, int(backups))
        self._lock = threading.Lock()
        self._buffer: Deque[Dict[str, Any]] = deque(maxlen=max(50, int(buffer_size)))
        self._seq = 0
        self._subscribers: List[queue.Queue] = []
        try:
            self.log_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:  # pragma: no cover - defensive
            print("[logger] cannot create log directory %s: %s" % (self.log_dir, exc), file=sys.stderr)

    # -- public API -------------------------------------------------------- #
    def log(self, level: str, event: str, message: str, **fields: Any) -> Dict[str, Any]:
        """Append one structured record and fan it out to subscribers."""

        with self._lock:
            self._seq += 1
            record: Dict[str, Any] = {
                "id": self._seq,
                "ts": utc_now(),
                "level": _normalise_level(level),
                "event": event,
                "message": message,
            }
            for key, value in fields.items():
                if value is None:
                    continue
                record[key] = to_jsonable(value)

            self._buffer.append(record)
            self._write(record)

            for sub in list(self._subscribers):
                try:
                    sub.put_nowait(record)
                except queue.Full:
                    # A slow dashboard must never block an installation.
                    pass
            return record

    def info(self, event: str, message: str, **fields: Any) -> Dict[str, Any]:
        return self.log("INFO", event, message, **fields)

    def warning(self, event: str, message: str, **fields: Any) -> Dict[str, Any]:
        return self.log("WARNING", event, message, **fields)

    def error(self, event: str, message: str, **fields: Any) -> Dict[str, Any]:
        return self.log("ERROR", event, message, **fields)

    def get_events(self, since_id: Optional[int] = None, limit: Optional[int] = None) -> List[Dict[str, Any]]:
        with self._lock:
            events = list(self._buffer)
        if since_id is not None:
            events = [e for e in events if e["id"] > int(since_id)]
        if limit is not None:
            limit = max(1, int(limit))
            events = events[-limit:]
        return events

    @property
    def last_id(self) -> int:
        with self._lock:
            return self._seq

    def subscribe(self, maxsize: int = 500) -> "queue.Queue[Dict[str, Any]]":
        sub: queue.Queue = queue.Queue(maxsize=maxsize)
        with self._lock:
            self._subscribers.append(sub)
        return sub

    def unsubscribe(self, sub: "queue.Queue[Dict[str, Any]]") -> None:
        with self._lock:
            if sub in self._subscribers:
                self._subscribers.remove(sub)

    def tail(self, count: int = 50) -> List[Dict[str, Any]]:
        return self.get_events(limit=count)

    def download_text(self) -> str:
        """Concatenate rotated files (oldest first) into one downloadable log."""

        chunks: List[str] = []
        for index in range(self.backups, 0, -1):
            path = self._rotated_path(index)
            if path.exists():
                chunks.append(self._read(path))
        if self.log_path.exists():
            chunks.append(self._read(self.log_path))
        if not chunks:
            # Fall back to the in-memory buffer so the download is never empty.
            chunks = [
                json.dumps(event, ensure_ascii=False) + "\n"
                for event in self.get_events(limit=500)
            ]
        text = "".join(chunks)
        if text and not text.endswith("\n"):
            text += "\n"
        return text

    # -- internals --------------------------------------------------------- #
    def _rotated_path(self, index: int) -> Path:
        return self.log_path.with_suffix(self.log_path.suffix + ".%d" % index)

    @staticmethod
    def _read(path: Path) -> str:
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:  # pragma: no cover - defensive
            print("[logger] cannot read %s: %s" % (path, exc), file=sys.stderr)
            return ""

    def _write(self, record: Dict[str, Any]) -> None:
        try:
            line = json.dumps(record, ensure_ascii=False, default=str)
        except (TypeError, ValueError) as exc:  # pragma: no cover - defensive
            print("[logger] unserialisable record (%s): %r" % (exc, record), file=sys.stderr)
            return
        try:
            if self.log_path.exists() and self.log_path.stat().st_size >= self.max_bytes:
                self._rotate()
            with self.log_path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError as exc:  # pragma: no cover - defensive
            print("[logger] cannot write %s: %s" % (self.log_path, exc), file=sys.stderr)

    def _rotate(self) -> None:
        if self.backups == 0:
            try:
                self.log_path.unlink()
            except OSError:
                pass
            return
        for index in range(self.backups - 1, 0, -1):
            source = self._rotated_path(index)
            if source.exists():
                try:
                    os.replace(str(source), str(self._rotated_path(index + 1)))
                except OSError:
                    pass
        try:
            os.replace(str(self.log_path), str(self._rotated_path(1)))
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# Process-wide default logger
# --------------------------------------------------------------------------- #
_LOGGER: Optional[ManagerLogger] = None
_LOGGER_LOCK = threading.Lock()


def configure(log_dir: Optional[Path] = None, buffer_size: int = 2000) -> ManagerLogger:
    """Create (or replace) the process-wide logger."""

    global _LOGGER
    with _LOGGER_LOCK:
        _LOGGER = ManagerLogger(log_dir=log_dir, buffer_size=buffer_size)
        return _LOGGER


def get_logger(log_dir: Optional[Path] = None) -> ManagerLogger:
    """Return the process-wide logger, creating it on first use."""

    global _LOGGER
    with _LOGGER_LOCK:
        if _LOGGER is None:
            _LOGGER = ManagerLogger(log_dir=log_dir)
        return _LOGGER
