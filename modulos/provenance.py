# Copyright (C) 2026 Atanas Atanasov (IceVeritas)
# SPDX-License-Identifier: AGPL-3.0-or-later
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Durable SHA-256 hash chains for suite ingestion."""
from __future__ import annotations

import logging
from datetime import datetime, timezone
import hashlib
import json
import os
import threading
from pathlib import Path
from typing import Any

from modulos.file_lock import file_lock

GENESIS_HASH = "0" * 64
DEFAULT_RESULTS_DIR = Path.home() / "GigaVeritas" / "Results"


class UTCFormatter(logging.Formatter):
    def formatTime(self, record, datefmt=None):
        return datetime.fromtimestamp(record.created, timezone.utc).isoformat(
            timespec="microseconds").replace("+00:00", "Z")


def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def verify_chained_jsonl(path: Path) -> tuple[bool, int, str, str]:
    """Verify new event-hash records and legacy line-hash records in one chain."""
    path = Path(path)
    with file_lock(path.with_name(path.name + ".lock")):
        return _verify_chained_jsonl_unlocked(path)


def _verify_chained_jsonl_unlocked(path: Path) -> tuple[bool, int, str, str]:
    if not path.is_file():
        return False, 0, "El archivo de log no existe.", GENESIS_HASH

    expected_prev = GENESIS_HASH
    count = 0
    try:
        with path.open("r", encoding="utf-8") as stream:
            for raw_line in stream:
                line = raw_line.rstrip("\r\n")
                if not line:
                    continue
                count += 1
                data = json.loads(line)
                if not isinstance(data, dict):
                    return False, count, f"Registro no válido en línea {count}.", expected_prev
                if data.get("seq") is not None and data["seq"] != count:
                    return False, count, f"Secuencia incorrecta en línea {count}.", expected_prev
                if data.get("prev_event_sha256") != expected_prev:
                    return False, count, f"Ruptura de cadena en línea {count}.", expected_prev

                recorded_event_hash = data.get("event_sha256")
                if recorded_event_hash is None:
                    # Legacy records chained the exact serialized JSON line.
                    event_hash = hashlib.sha256(line.encode("utf-8")).hexdigest()
                else:
                    unsigned = dict(data)
                    unsigned.pop("event_sha256", None)
                    event_hash = hashlib.sha256(canonical_json(unsigned).encode("utf-8")).hexdigest()
                    if recorded_event_hash != event_hash:
                        return False, count, f"Hash de evento incorrecto en línea {count}.", expected_prev
                expected_prev = event_hash
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        return False, count, f"No se pudo verificar el log: {type(exc).__name__}.", expected_prev

    return True, count, f"Cadena íntegra verificada ({count} eventos).", expected_prev


class ChainedJsonlLog:
    """Append-only JSONL writer; validates existing content before continuing."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        ok, count, detail, tail = verify_chained_jsonl(self.path)
        if self.path.exists() and not ok:
            raise ValueError(f"No se continuará un log alterado o truncado: {detail}")
        self._seq = count
        self._last_hash = tail

    @property
    def seq(self) -> int:
        return self._seq

    @property
    def last_hash(self) -> str:
        return self._last_hash

    def append(self, record: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            with file_lock(self.path.with_name(self.path.name + ".lock")):
                ok, count, detail, tail = _verify_chained_jsonl_unlocked(self.path)
                if self.path.exists() and not ok:
                    raise ValueError(f"No se continuará un log alterado o truncado: {detail}")
                self._seq = count + 1
                self._last_hash = tail
                entry = dict(record)
                entry.pop("event_sha256", None)
                entry.update({"seq": self._seq, "prev_event_sha256": self._last_hash})
                entry["event_sha256"] = hashlib.sha256(canonical_json(entry).encode("utf-8")).hexdigest()
                serialized = canonical_json(entry)
                with self.path.open("a", encoding="utf-8", newline="\n") as stream:
                    stream.write(serialized + "\n")
                    stream.flush()
                    os.fsync(stream.fileno())
                self._last_hash = entry["event_sha256"]
                return entry
