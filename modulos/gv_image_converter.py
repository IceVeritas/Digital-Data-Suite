# Copyright (C) 2026 Atanas Atanasov (IceVeritas)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Recursive PNG watcher that writes traceable PDF derivatives."""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from queue import Empty, Queue
from threading import Event, Lock, Thread

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from iv_browser import manifest_signing as records
from giga import __version__ as CONVERTER_VERSION
from modulos.provenance import UTCFormatter
from modulos.file_lock import file_lock
from modulos.png_to_pdf import png_to_pdf


logger = logging.getLogger("GVImageConverter")
CAPTURE_ID_RE = re.compile(r"([A-Z0-9][A-Z0-9_-]*-CAP-\d{4})", re.IGNORECASE)
RECORD_ID_RE = re.compile(r"([A-Z0-9][A-Z0-9_-]*-\d{4})", re.IGNORECASE)
TEMP_PDF_RE = re.compile(r"^\..+\.[0-9a-f]{32}\.tmp\.pdf$")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _capture_identity(source: Path, inbox: Path) -> tuple[str | None, str | None]:
    record_id = None
    capture_id = None
    for folder in (source.parent, *source.parents):
        if folder == inbox.parent:
            break
        manifest_path = folder / "manifest.json"
        if manifest_path.is_file():
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                if manifest.get("schema") in ("iceveritas.record_manifest.v1", "iceveritas.record_manifest.v2"):
                    record_id = str(manifest.get("record_id") or folder.name)
                    for capture in manifest.get("captures", []):
                        if capture.get("png_file") == source.name:
                            capture_id = capture.get("capture_id")
                            break
                    break
            except (OSError, UnicodeError, json.JSONDecodeError):
                logger.warning("No se pudo leer el manifiesto de captura: %s", manifest_path)
        if folder == inbox:
            break

    match = CAPTURE_ID_RE.search(source.stem)
    if match:
        capture_id = capture_id or match.group(1).upper()
        record_id = record_id or capture_id.rsplit("-CAP-", 1)[0]
    if not record_id:
        for part in source.relative_to(inbox).parts[:-1]:
            match = RECORD_ID_RE.search(part)
            if match:
                record_id = match.group(1).upper()
                break
    return record_id, capture_id


def _atomic_json(path: Path, payload: dict) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{time.time_ns()}.tmp")
    try:
        with temporary.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(payload, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


class PNGHandler(FileSystemEventHandler):
    def __init__(self, watcher: "PNGWatcher"):
        self.watcher = watcher

    def on_created(self, event):
        if not event.is_directory:
            self.watcher.enqueue(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.watcher.enqueue(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self.watcher.enqueue(event.dest_path)


class PNGWatcher:
    """Watch an inbox recursively and resume every missing PDF at startup."""

    def __init__(
        self,
        inbox: str | Path,
        stable_seconds: float = 1.5,
        timeout_seconds: float = 120,
        scan_existing: bool = True,
        poll_seconds: float = 0.5,
    ):
        self.inbox = Path(inbox).expanduser().resolve()
        self.stable_seconds = max(0.1, stable_seconds)
        self.timeout_seconds = max(self.stable_seconds, timeout_seconds)
        self.scan_existing = scan_existing
        self.poll_seconds = max(0.05, poll_seconds)
        self.observer = Observer()
        self.queue: Queue[Path] = Queue()
        self.pending: set[Path] = set()
        self.lock = Lock()
        self.stop_event = Event()
        self.worker = Thread(target=self._worker, name="GVImageConverterWorker", daemon=True)
        self.running = False

    def enqueue(self, file_path: str | Path) -> None:
        path = Path(file_path).expanduser().resolve()
        if path.suffix.lower() != ".png" or not path.is_relative_to(self.inbox):
            return
        with self.lock:
            if path in self.pending:
                return
            self.pending.add(path)
        self.queue.put(path)

    def _wait_until_stable(self, path: Path) -> bool:
        start = time.monotonic()
        previous = None
        stable_since = None
        while time.monotonic() - start < self.timeout_seconds and not self.stop_event.is_set():
            try:
                stat = path.stat()
                signature = (stat.st_size, stat.st_mtime_ns)
            except OSError:
                time.sleep(self.poll_seconds)
                continue
            if stat.st_size <= 0:
                time.sleep(self.poll_seconds)
                continue
            if signature != previous:
                previous = signature
                stable_since = time.monotonic()
            elif stable_since is not None and time.monotonic() - stable_since >= self.stable_seconds:
                return True
            time.sleep(self.poll_seconds)
        return False

    def _write_status(self, source: Path, status: str, **details) -> None:
        # PNG publication can precede the manifest commit. Wait for the writer
        # before looking up IDs, without locking unrelated standalone PNGs.
        lock = source.parent / ".record_manifest.lock"
        if lock.is_file():
            with file_lock(lock):
                record_id, capture_id = _capture_identity(source, self.inbox)
        else:
            record_id, capture_id = _capture_identity(source, self.inbox)
        source_hash = None
        source_size = None
        if source.is_file():
            try:
                source_hash = sha256_file(source)
                source_size = source.stat().st_size
            except OSError:
                pass
        pdf = source.with_suffix(".pdf")
        pdf_hash = sha256_file(pdf) if pdf.is_file() else None
        if details.get("prepared_pdf_sha256") and (source_hash != details["source_sha256"]
                or (status == "CONVERTED" and details["prepared_pdf_sha256"] != pdf_hash)):
            raise RuntimeError("Conversión distinta de los bytes preparados")
        if status == "CONVERTED" and (source_hash != details["source_sha256"] or not pdf_hash):
            raise RuntimeError("La procedencia cambió antes de registrar la conversión.")
        if status == "CONVERTED":
            details.pop("prepared_pdf_sha256", None)
        payload = {
            "schema": "iceveritas.png_pdf_derivative.v1",
            "converter_version": CONVERTER_VERSION,
            "status": status,
            "record_id": record_id,
            "capture_id": capture_id,
            "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z"),
            "source_png": {
                "relative_path": source.relative_to(self.inbox).as_posix(),
                "sha256": source_hash,
                "size_bytes": source_size,
            },
            "derived_pdf": {
                "relative_path": pdf.relative_to(self.inbox).as_posix(),
                "sha256": pdf_hash,
                "size_bytes": pdf.stat().st_size if pdf.is_file() else None,
            },
            **details,
        }
        _atomic_json(Path(str(source) + ".conversion.json"), payload)

    def _process(self, path: Path) -> None:
        if not path.is_file():
            return
        status_path = Path(str(path) + ".conversion.json")
        lock_path = Path(str(status_path) + ".lock")
        with file_lock(lock_path, timeout=self.timeout_seconds + 60):
            destination = path.with_suffix(".pdf")
            if status_path.exists():
                prior = json.loads(records._read_stable_file(status_path)[0])
                if prior.get("schema") != "iceveritas.png_pdf_derivative.v1":
                    raise ValueError("Registro de conversión ajeno")
                if prior.get("status") == "CONVERTED":
                    if (not destination.is_file()
                            or prior["derived_pdf"]["sha256"] != sha256_file(destination)
                            or prior["source_png"]["sha256"] != sha256_file(path)):
                        raise ValueError("Archivo de conversión ya registrado alterado o ausente")
                    return
                if (prior.get("status") == "PENDING" and destination.exists()
                        and prior.get("prepared_pdf_sha256")):
                    png_hash = sha256_file(path)
                    if (path.is_symlink() or destination.is_symlink()
                            or prior["source_png"]["relative_path"] != path.relative_to(self.inbox).as_posix()
                            or prior["derived_pdf"]["relative_path"] != destination.relative_to(self.inbox).as_posix()
                            or prior["source_png"]["sha256"] != png_hash
                            or prior["prepared_pdf_sha256"] != sha256_file(destination)):
                        raise ValueError("RECOVERY_REQUIRED: conversión preparada alterada")
                    self._write_status(path, "CONVERTED", source_sha256=png_hash,
                                       prepared_pdf_sha256=prior["prepared_pdf_sha256"])
                    return
            if destination.exists():
                if not status_path.exists():
                    self._write_status(path, "EXISTING_UNVERIFIED", error="PDF_ALREADY_EXISTS")
                logger.info("PDF existente, no sobrescrito: %s", destination)
                return
            if not self._wait_until_stable(path):
                self._write_status(path, "PENDING", error="PNG_NOT_STABLE_OR_INACCESSIBLE")
                logger.warning("PNG pendiente por escritura incompleta: %s", path)
                return
            source_before = hashlib.sha256(records._read_stable_file(path)[0]).hexdigest()
            try:
                lock = path.parent / ".record_manifest.lock"
                manifest = path.parent / "manifest.json"
                if lock.exists() or manifest.exists():
                    with file_lock(lock):
                        doc = records._parse_manifest(records._read_stable_file(manifest)[0])
                        expected = [c["png_sha256"].lower() for c in doc["captures"]
                                    if c["png_file"] == path.name]
                        if expected != [source_before]:
                            raise ValueError("El PNG no corresponde a una captura confirmada")
                def prepare_pdf(temporary):
                    self._write_status(path, "PENDING", source_sha256=source_before,
                                       prepared_pdf_sha256=sha256_file(temporary))

                result = png_to_pdf(path, destination, expected_sha256=source_before,
                                    before_publish=prepare_pdf)
                prepared = json.loads(records._read_stable_file(status_path)[0])
                self._write_status(path, "CONVERTED", source_sha256=source_before,
                                   prepared_pdf_sha256=prepared["prepared_pdf_sha256"])
                logger.info("Conversión completada: %s", result)
            except FileExistsError:
                self._write_status(path, "EXISTING_UNVERIFIED", error="PDF_CREATED_BY_CONCURRENT_PROCESS")
                logger.info("Otro proceso publicó el PDF: %s", destination)
            except Exception as exc:
                if not destination.exists():
                    self._write_status(path, "FAILED", error=f"{type(exc).__name__}: {exc}")
                logger.exception("Error convirtiendo %s", path)

    def _worker(self) -> None:
        while True:
            try:
                path = self.queue.get(timeout=0.25)
            except Empty:
                if not self.running:
                    break
                continue
            try:
                self._process(path)
            except Exception:
                logger.exception("Error procesando PNG: %s", path)
            finally:
                with self.lock:
                    self.pending.discard(path)
                self.queue.task_done()

    def start(self) -> None:
        if self.running:
            return
        self.inbox.mkdir(parents=True, exist_ok=True)
        if not self.inbox.is_dir():
            raise NotADirectoryError(self.inbox)
        self.running = True
        self.stop_event.clear()
        self.worker.start()
        self.observer.schedule(PNGHandler(self), str(self.inbox), recursive=True)
        self.observer.start()
        if self.scan_existing:
            for path in self.inbox.rglob("*.png"):
                if path.is_file():
                    self.enqueue(path)

    def stop(self) -> None:
        if not self.running:
            return
        self.stop_event.set()
        self.observer.stop()
        self.observer.join()
        self.queue.join()
        self.running = False
        self.worker.join()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GV Image Converter: vigilancia recursiva y recuperable de PNG.")
    parser.add_argument("inbox", help="Directorio de salida de IV Browser.")
    parser.add_argument("--no-scan", action="store_true", help="No convertir PNG existentes al iniciar.")
    args = parser.parse_args(argv)
    handler = logging.StreamHandler()
    handler.setFormatter(UTCFormatter("%(asctime)s | GV-IMAGE-CONVERTER | %(levelname)s | %(message)s"))
    logging.basicConfig(level=logging.INFO, handlers=[handler])
    watcher = PNGWatcher(args.inbox, scan_existing=not args.no_scan)
    try:
        watcher.start()
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        logger.info("Interrupción recibida.")
    finally:
        watcher.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
