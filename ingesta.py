#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Copyright (C) 2026 Atanas Atanasov (IceVeritas)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""IV Browser. Preservación independiente, sellado de copias y cierre verificable."""
from __future__ import annotations

import argparse
import html
import logging
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import forensic_core as fc
from iv_browser import INGESTA_NAME, __version__
from modulos.provenance import UTCFormatter, ChainedJsonlLog, DEFAULT_RESULTS_DIR
from modulos import ingesta_manifest as inventory
from modulos.file_lock import file_lock
from modulos.ingesta_diagnostics import Issue, WatchDiagnostics

VERSION = f"{INGESTA_NAME} {__version__}"

# ==============================================================================
# IDENTIDAD Y METADATOS FIJOS DEL PROYECTO (VALORES POR DEFECTO INCRUSTADOS)
# ==============================================================================
DEFAULT_IDENTITY: dict[str, str] = {
    "Project": "IceVeritas",
    "Author": "Atanas Atanasov (IceVeritas)",
    "Copyright": "Copyright (c) 2026 Atanas Atanasov — IceVeritas",
    "License": "CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/)",
    "Contact": "",
    "Description": (
        "Material digital adquirido y sellado bajo procedimiento técnico IceVeritas "
        "(referencia metodológica ISO/IEC 27037:2012). Incluye huella SHA-256 del "
        "archivo de origen antes de la incrustación de metadatos."
    ),
}

FLEX_RECORD_ID_RE = re.compile(r"\b([A-Z0-9]+(?:[-_][A-Z0-9]+)*[-_]\d{4})\b", re.IGNORECASE)

INDEX_FIELD_MAP = {
    "autor": "Review-Author",
    "idioma": "Language",
    "url-resena": "Source-URL",
    "utc-timestamp": "HTML-UTC-Timestamp",
}


class IndexCardExtractor(HTMLParser):
    """Extrae atributos y campos data-field de tarjetas <article class='card'> en index.html."""

    TARGET_FIELDS = set(INDEX_FIELD_MAP.keys())

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.cards: dict[str, dict[str, str]] = {}
        self._current_id: str | None = None
        self._current_attrs: dict[str, str] = {}
        self._current_values: dict[str, list[str]] = {}
        self._active: list[dict[str, Any]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {k: (v or "") for k, v in attrs}
        if tag.lower() == "article":
            classes = set(values.get("class", "").split())
            audit_id = values.get("data-audit-id", "").strip().upper()
            if "card" in classes and audit_id:
                self._current_id = audit_id
                self._current_attrs = values
                self._current_values = {}
                self._active = []
            return
        if self._current_id is None:
            return
        for item in self._active:
            item["depth"] += 1
        field_name = values.get("data-field", "").strip()
        if field_name not in self.TARGET_FIELDS:
            return
        if field_name == "url-resena":
            href = values.get("href", "").strip()
            if href:
                self._current_values.setdefault(field_name, []).append(href)
            return
        self._active.append({"name": field_name, "tag": tag.lower(), "depth": 0, "parts": []})

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        self.handle_endtag(tag)

    def handle_data(self, data: str) -> None:
        for item in self._active:
            item["parts"].append(data)

    def handle_endtag(self, tag: str) -> None:
        if self._current_id is None:
            return
        tag = tag.lower()
        for idx in range(len(self._active) - 1, -1, -1):
            item = self._active[idx]
            if item["tag"] == tag and item["depth"] == 0:
                self._active.pop(idx)
                text_val = re.sub(r"\s+", " ", "".join(item["parts"])).strip()
                if text_val:
                    self._current_values.setdefault(item["name"], []).append(text_val)
                break
            if item["depth"] > 0:
                item["depth"] -= 1
        if tag == "article":
            self._commit_card()

    def _commit_card(self) -> None:
        if self._current_id is None:
            return
        extracted: dict[str, str] = {}
        if self._current_attrs.get("data-location"):
            extracted["Location"] = self._current_attrs["data-location"].strip()
        if self._current_attrs.get("data-highway"):
            extracted["Highway"] = self._current_attrs["data-highway"].strip()
        for fname, vals in self._current_values.items():
            unique = list(dict.fromkeys(vals))
            if len(unique) == 1:
                mapped = INDEX_FIELD_MAP.get(fname)
                if mapped:
                    extracted[mapped] = unique[0]
        if self._current_id not in self.cards:
            self.cards[self._current_id] = extracted
        self._current_id = None
        self._current_attrs = {}
        self._current_values = {}
        self._active = []


def load_index_cards(index_html: Path | None, logger: logging.Logger) -> dict[str, dict[str, str]]:
    if index_html is None or not index_html.is_file():
        return {}
    try:
        raw = index_html.read_text(encoding="utf-8-sig", errors="replace")
        parser = IndexCardExtractor()
        parser.feed(raw)
        parser.close()
        logger.info("Índice HTML cargado (%s): %d tarjetas indexadas.", index_html.name, len(parser.cards))
        return parser.cards
    except OSError as exc:
        logger.warning("No se pudo leer el índice HTML (%s)", type(exc).__name__)
        return {}


def detect_record_id(rel_path: Path) -> str | None:
    """Detecta un Record-ID en las carpetas padre o en el nombre del archivo (patrón estándar o flexible)."""
    for part in [*rel_path.parts[:-1], rel_path.stem]:
        m = fc.RECORD_ID_RE.search(part)
        if m:
            return m.group(0).upper()
        m_flex = FLEX_RECORD_ID_RE.search(part)
        if m_flex:
            return m_flex.group(1).replace("_", "-").upper()
    return None


def build_metadata_payload(
    rel_path: Path,
    capture_observed_at: datetime,
    seal_started_at: datetime,
    original_sha256: str,
    identity: dict[str, str],
    index_cards: dict[str, dict[str, str]],
) -> dict[str, str]:
    """Construye el diccionario completo de metadatos que se grabará dentro del archivo."""
    capture_iso = capture_observed_at.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    seal_start_iso = seal_started_at.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    payload: dict[str, str] = {
        **identity,
        "Creation Time": capture_iso,
        "Capture-Observed-UTC": capture_iso,
        "Capture-Time-Source": "WATCHER_FIRST_OBSERVED",
        "Ingest-Timestamp-UTC": seal_start_iso,
        "Seal-Started-UTC": seal_start_iso,
        "Timestamp-Note": (
            "Capture-Observed-UTC is the watcher's first observation, not a direct shutter event. "
            "Seal-Started-UTC marks processing after file stability; Seal-Completed-UTC is in the custody log."
        ),
        "Original-SHA256": original_sha256,
        "Source-Filename": rel_path.name,
    }
    record_id = detect_record_id(rel_path)
    if record_id:
        payload["Record-ID"] = record_id
        if record_id in index_cards:
            payload.update(index_cards[record_id])
    return payload


def setup_logger(output_dir: Path) -> logging.Logger:
    logger = logging.Logger("IVBrowser.Ingesta")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if not logger.handlers:
        formatter = UTCFormatter("%(asctime)s [%(levelname)s] %(message)s")
        fh = logging.FileHandler(output_dir / "ingesta_watcher.log", encoding="utf-8")
        sh = logging.StreamHandler()
        fh.setFormatter(formatter)
        sh.setFormatter(formatter)
        logger.addHandler(fh)
        logger.addHandler(sh)
    return logger


def _pack_png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    length = struct.pack(">I", len(data))
    crc = zlib.crc32(chunk_type)
    crc = zlib.crc32(data, crc) & 0xFFFFFFFF
    return length + chunk_type + data + struct.pack(">I", crc)


def embed_png_metadata(
    src_png: Path,
    dst_png: Path,
    capture_dt: datetime,
    metadata_payload: dict[str, str],
) -> dict[str, Any]:
    """
    Incrusta físicamente el chunk binario tIME y los chunks tEXt antes de IEND.
    Valida la estructura final con forensic_core.inspect_png_binary_chunks().
    """
    raw = src_png.read_bytes()
    if len(raw) < 8 or raw[:8] != fc.PNG_SIGNATURE:
        raise ValueError(f"Firma PNG inválida en origen: {src_png}")

    offset = 8
    preserved_chunks: list[bytes] = []
    iend_seen = False

    while offset < len(raw):
        if offset + 8 > len(raw):
            raise EOFError("Chunk PNG truncado en origen.")
        length = struct.unpack(">I", raw[offset:offset + 4])[0]
        chunk_type = raw[offset + 4:offset + 8]
        chunk_end = offset + 12 + length
        if chunk_end > len(raw):
            raise EOFError(f"Datos de chunk {chunk_type!r} truncados en origen.")

        chunk_data = raw[offset + 8:offset + 8 + length]
        full_chunk = raw[offset:chunk_end]
        offset = chunk_end

        if chunk_type == b"IEND":
            iend_seen = True
            break

        if chunk_type == b"tIME":
            continue
        if chunk_type == b"tEXt":
            sep = chunk_data.find(b"\x00")
            if sep > 0:
                kw = chunk_data[:sep].decode("latin-1", errors="replace")
                if kw in metadata_payload:
                    continue

        preserved_chunks.append(full_chunk)

    if not iend_seen:
        raise ValueError("El PNG de origen no contiene chunk IEND.")

    time_payload = struct.pack(
        ">HBBBBB",
        capture_dt.year,
        capture_dt.month,
        capture_dt.day,
        capture_dt.hour,
        capture_dt.minute,
        capture_dt.second,
    )
    injected_chunks = [_pack_png_chunk(b"tIME", time_payload)]
    for key, val in metadata_payload.items():
        kw_bytes = key.encode("latin-1", errors="replace")[:79]
        val_bytes = val.encode("latin-1", errors="replace")
        injected_chunks.append(_pack_png_chunk(b"tEXt", kw_bytes + b"\x00" + val_bytes))

    iend_chunk = _pack_png_chunk(b"IEND", b"")

    dst_png.parent.mkdir(parents=True, exist_ok=True)
    tmp_dst = dst_png.with_suffix(dst_png.suffix + ".tmp")
    with tmp_dst.open("wb") as out:
        out.write(fc.PNG_SIGNATURE)
        for ch in preserved_chunks:
            out.write(ch)
        for ch in injected_chunks:
            out.write(ch)
        out.write(iend_chunk)
    tmp_dst.replace(dst_png)

    validation = fc.inspect_png_binary_chunks(dst_png)
    if validation.get("structure_status") != "VALIDATED":
        raise RuntimeError(f"Fallo de validación estructural tras sellar PNG: {validation.get('errors')}")
    return validation


def _build_matroska_tags_xml(metadata_payload: dict[str, str]) -> str:
    """Construye el XML oficial de etiquetas globales Matroska para mkvpropedit."""
    tag_map = {
        "Project": "PROJECT",
        "Author": "AUTHOR",
        "Copyright": "COPYRIGHT",
        "License": "LICENSE",
        "Contact": "CONTACT",
        "Description": "DESCRIPTION",
        "Original-SHA256": "ORIGINAL_SHA256",
        "Ingest-Timestamp-UTC": "INGEST_TIMESTAMP_UTC",
        "Record-ID": "RECORD_ID",
        "Source-URL": "SOURCE_URL",
        "Location": "LOCATION",
        "Highway": "HIGHWAY",
    }
    simples: list[str] = []
    for src_key, val in metadata_payload.items():
        mkv_name = tag_map.get(src_key, re.sub(r"[^A-Za-z0-9_]", "_", src_key).upper())
        simples.append(
            f"    <Simple>\n"
            f"      <Name>{html.escape(mkv_name)}</Name>\n"
            f"      <String>{html.escape(val)}</String>\n"
            f"    </Simple>"
        )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<!DOCTYPE Tags SYSTEM \"matroskatags.dtd\">\n"
        "<Tags>\n"
        "  <Tag>\n"
        "    <Targets>\n"
        "      <TargetTypeValue>50</TargetTypeValue>\n"
        "    </Targets>\n"
        + "\n".join(simples)
        + "\n  </Tag>\n</Tags>\n"
    )


def embed_mkv_metadata(
    src_mkv: Path,
    dst_mkv: Path,
    capture_dt: datetime,
    metadata_payload: dict[str, str],
) -> dict[str, Any]:
    """
    Incrusta físicamente las etiquetas globales y la fecha UTC en la cabecera del MKV
    usando mkvpropedit (preferente) o ffmpeg (-c copy) sin recodificar vídeo ni audio.
    """
    dst_mkv.parent.mkdir(parents=True, exist_ok=True)
    tmp_dst = dst_mkv.with_suffix(dst_mkv.suffix + ".tmp")
    iso_utc = capture_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    title_parts = [metadata_payload.get("Project", "IceVeritas")]
    if metadata_payload.get("Record-ID"):
        title_parts.append(metadata_payload["Record-ID"])
    title_parts.append(f"Original-SHA256:{metadata_payload['Original-SHA256']}")
    title_str = " | ".join(title_parts)

    mkvpropedit_bin = shutil.which("mkvpropedit")
    ffmpeg_bin = shutil.which("ffmpeg")

    if mkvpropedit_bin:
        shutil.copy2(src_mkv, tmp_dst)
        xml_content = _build_matroska_tags_xml(metadata_payload)
        with tempfile.NamedTemporaryFile("w", suffix=".xml", encoding="utf-8", delete=False) as tf:
            tf.write(xml_content)
            xml_path = Path(tf.name)
        try:
            cmd = [
                mkvpropedit_bin,
                str(tmp_dst),
                "--edit", "info",
                "--set", f"date={iso_utc}",
                "--set", f"title={title_str}",
                "--tags", f"global:{xml_path}",
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True)
            if proc.returncode != 0:
                tmp_dst.unlink(missing_ok=True)
                raise RuntimeError(f"mkvpropedit falló ({proc.returncode}): {proc.stderr.strip()}")
            tmp_dst.replace(dst_mkv)
            return {"tool": "mkvpropedit", "date_utc": iso_utc, "title": title_str, "embedded_tags": metadata_payload}
        finally:
            xml_path.unlink(missing_ok=True)

    if ffmpeg_bin:
        meta_args: list[str] = [
            "-metadata", f"creation_time={iso_utc}",
            "-metadata", f"title={title_str}",
        ]
        for key, value in metadata_payload.items():
            tag_name = re.sub(r"[^A-Za-z0-9_]", "_", key).upper()
            meta_args.extend(["-metadata", f"{tag_name}={value}"])

        cmd = [
            ffmpeg_bin,
            "-y",
            "-hide_banner",
            "-loglevel", "error",
            "-i", str(src_mkv),
            "-map", "0",
            "-c", "copy",
            "-f", "matroska",
            *meta_args,
            str(tmp_dst),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            tmp_dst.unlink(missing_ok=True)
            raise RuntimeError(f"ffmpeg falló ({proc.returncode}): {proc.stderr.strip()}")
        tmp_dst.replace(dst_mkv)
        return {"tool": "ffmpeg", "creation_time": iso_utc, "title": title_str, "embedded_tags": metadata_payload}

    raise RuntimeError(
        "No se encontró ni 'mkvpropedit' (MKVToolNix) ni 'ffmpeg' en el PATH del sistema para sellar MKV."
    )


class Preservation:
    """One writer per run. Journal the intended bytes before no-clobber publication."""

    def __init__(self, root, identity, cards):
        self.root, self.identity, self.cards = root, identity, cards
        self.observed = {}
        self.log = ChainedJsonlLog(root / inventory.CUSTODY)
        self.reload()

    def reload(self):
        self.done, self.pending = {}, {}
        if (self.root / inventory.CUSTODY).exists():
            self.done, self.pending, _ = inventory.custody(self.root)

    def publish(self, key, item, source):
        target = self.root / key
        target.parent.mkdir(parents=True, exist_ok=True)
        inventory.sync_dir(target.parent)
        prior = self.done.get(key) or self.pending.get(key)

        def seal_stage(sha):
            name = inventory.artifact_id(self.root.name, key)
            if not re.fullmatch("[0-9a-f]{64}", sha):
                raise ValueError("Huella de preparación inválida")
            return self.root / ".work" / f"{name}.{sha}.prepared"

        if prior:
            if any(prior.get(k) != v for k, v in item.items() if v is not None):
                raise Issue("HASH_MISMATCH", "source", key, "SOURCE_CHANGED", record_id=item["record_id"])
            if key in self.done and not target.exists():
                raise Issue("RECOVERY_REQUIRED", "verify", key, "PUBLISHED_FILE_MISSING", record_id=item["record_id"])
            if key in self.done or target.exists():
                if inventory.fingerprint(target) != (prior["sha256"], prior["size_bytes"]):
                    raise Issue("HASH_MISMATCH", "verify", key, "PUBLISHED_FILE_CHANGED", record_id=item["record_id"])
                if key not in self.done:
                    self.commit(key, prior)
                if item["location"] == "sealed":
                    prepared = seal_stage(prior["sha256"])
                    if prepared.is_file() and not prepared.is_symlink() and prepared.samefile(target):
                        prepared.unlink()
                return
        # A sealed PNG embeds times. Reuse its exact prepared bytes even
        # across a crash between journal fsync and no-replace publication.
        if prior and item["location"] == "sealed" and seal_stage(prior["sha256"]).exists():
            staged = seal_stage(prior["sha256"])
            if inventory.fingerprint(staged) != (prior["sha256"], prior["size_bytes"]):
                raise Issue("RECOVERY_REQUIRED", "resume", key, "STAGED_HASH_CHANGED",
                            record_id=item["record_id"])
            os.link(staged, target)
            inventory.sync_dir(target.parent)
            if inventory.fingerprint(target) != (prior["sha256"], prior["size_bytes"]):
                raise Issue("HASH_MISMATCH", "resume", key, "LINK_CHANGED", record_id=item["record_id"])
            self.commit(key, prior)
            staged.unlink()
            return
        if os.path.lexists(target):
            raise Issue("RECOVERY_REQUIRED", "publish", key, "UNKNOWN_DESTINATION", record_id=item["record_id"])
        with tempfile.TemporaryDirectory(dir=self.root / ".work") as tmp:
            stage = Path(tmp) / target.name
            tool = INGESTA_NAME
            if item["location"] == "sealed":
                before = inventory.fingerprint(source)
                if before[0] != item["source_sha256"]:
                    raise ValueError("Original preservado alterado")
                rel = Path(item["relative_path"])
                observed = self.observed[rel.as_posix()]
                payload = build_metadata_payload(rel, observed, datetime.now(timezone.utc),
                                                 before[0], self.identity, self.cards)
                if item["record_id"]:
                    payload["Record-ID"] = item["record_id"]
                if rel.suffix.lower() == ".png":
                    embed_png_metadata(source, stage, observed, payload)
                    inventory.check_png(source, stage, before[0])
                else:
                    tool += " / " + embed_mkv_metadata(source, stage, observed, payload)["tool"]
                if before != inventory.fingerprint(source):
                    raise ValueError("Original modificado durante el sellado")
            else:
                expected = item["sha256"], item["size_bytes"]
                with stage.open("xb") as stream:
                    copied = inventory.fingerprint(source, stream)
                if copied != expected or inventory.fingerprint(source) != expected:
                    raise Issue("WAITING_FOR_STABILITY", "copy", key, "SOURCE_CHANGED", record_id=item["record_id"])
            with stage.open("rb") as stream:
                os.fsync(stream.fileno())
            sha, size = inventory.fingerprint(stage)
            if item["sha256"] and (sha, size) != expected:
                raise ValueError(f"Copia incompleta: {key}")
            event = dict(item, sha256=sha, size_bytes=size, run_id=self.root.name,
                         artifact_id=inventory.artifact_id(self.root.name, key),
                         derived_file=key, derived_sha256=sha, tool_name=tool, tool_version=__version__,
                         timestamp_utc=fc.utc_now(), processing_status="PREPARED")
            if prior and (sha, size) == (prior["sha256"], prior["size_bytes"]):
                event = prior
            else:
                if item["location"] == "sealed":
                    staged = seal_stage(sha)
                    # An orphan before PREPARED has no custody entry. Publish
                    # only a freshly checked stage, never adopt the orphan.
                    if staged.exists():
                        raise Issue("RECOVERY_REQUIRED", "resume", key, "UNJOURNALED_STAGE",
                                    record_id=item["record_id"])
                    os.link(stage, staged)
                    inventory.sync_dir(staged.parent)
                self.log.append(event)
            os.link(stage, target)
            inventory.sync_dir(target.parent)
            if inventory.fingerprint(target) != (sha, size):
                raise ValueError(f"Falló la comprobación de destino: {key}")
            self.commit(key, event)
            if item["location"] == "sealed":
                seal_stage(sha).unlink(missing_ok=True)

    def commit(self, key, event):
        self.done[key] = self.log.append(dict(event, processing_status="VERIFIED", timestamp_utc=fc.utc_now()))
        self.pending.pop(key, None)

    def recheck(self, hashes):
        # The input may be unchanged while an output was lost or replaced.
        for key, event in self.done.items():
            rel = event["relative_path"]
            if hashes.get(rel) is None:
                raise Issue("RECOVERY_REQUIRED", "source", rel, "VERIFIED_SOURCE_MISSING",
                            record_id=event["record_id"])
            if event["location"] != "sealed" and hashes[rel] != (event["sha256"], event["size_bytes"]):
                raise Issue("HASH_MISMATCH", "source", rel, "VERIFIED_SOURCE_CHANGED",
                            record_id=event["record_id"])
            target = self.root / key
            if not target.is_file() or target.is_symlink():
                raise Issue("RECOVERY_REQUIRED", "verify", key, "PUBLISHED_FILE_MISSING",
                            record_id=event["record_id"])
            if inventory.fingerprint(target) != (event["sha256"], event["size_bytes"]):
                raise Issue("HASH_MISMATCH", "verify", key, "PUBLISHED_FILE_CHANGED",
                            record_id=event["record_id"])

    def process(self, files, hashes, closing):
        items, _ = inventory.plan(files, hashes, closing=closing)
        for location in ("originals", "sealed", "derivatives"):
            for key, item in items.items():
                if item["location"] != location:
                    continue
                source = files[item["relative_path"]]
                if location == "sealed":
                    source = self.root / item["source_file"]
                if location == "derivatives" and inventory.fingerprint(
                        self.root / item["source_file"])[0] != item["source_sha256"]:
                    raise ValueError("PNG preservado alterado")
                self.publish(key, item, source)
        if closing and (not items or self.pending or set(items) != set(self.done)):
            raise ValueError("Ejecución vacía o con publicaciones pendientes")


def watch_loop(watch_dir, output_dir, identity, index_html, poll_interval, settle_seconds, once, tsa_url, tsa_archive=None):
    root = output_dir
    if index_html:
        index_html = fc.validate_regular_file(index_html, fc.validate_input_root(index_html.parent))
        if index_html.is_relative_to(root):
            raise ValueError("Índice dentro de la ejecución")

    def scan(closing=True, *, guards=None):
        return inventory.source_files(watch_dir, index_html, closing=closing, guards=guards)

    def finish(state, files=None):
        # The file log is already included in the proof candidate. Never append
        # to it on late errors or on recovery after proof publication.
        try:
            if "closing" in state:
                if not re.fullmatch("[0-9a-f]{32}", state["closing"]):
                    raise ValueError("Cierre inválido")
                candidate = root / ".work" / state["closing"]
                files = scan()
            else:
                candidate = inventory.prepare_close(root, state, tsa_url, tsa_archive)
            return inventory.publish_close(root, candidate, files, scan)
        except Exception as exc:
            problem = exc if isinstance(exc, Issue) else Issue(
                "RECOVERY_REQUIRED", "close", inventory.MANIFEST, type(exc).__name__)
            console = logging.Logger("IVBrowser.Close")
            handler = logging.StreamHandler()
            handler.setFormatter(UTCFormatter("%(asctime)s [%(levelname)s] %(message)s"))
            console.addHandler(handler)
            WatchDiagnostics(console, root.name).failed(problem, closing=True)
            raise

    with file_lock(root / ".ingesta_manifest.lock", timeout=0):
        state = inventory.read_json(root / inventory.MANIFEST)
        if (state["schema"] != inventory.SCHEMA or state["manifest_status"] != "IN_PROGRESS"
                or state["run_id"] != root.name
                or state["configuration"]["source_root_sha256"] != inventory.source_root_key(watch_dir)):
            raise ValueError("Ejecución incompatible o cerrada")
        for folder in ("originals", "sealed", "derivatives", "logs", ".work"):
            (root / folder).mkdir(exist_ok=True)
            inventory.sync_dir(root / folder)
        if "closing" in state:
            return finish(state)
        for path in (root / "logs" / inventory.LOG, root / inventory.CUSTODY):
            if path.is_symlink() or (path.exists() and (not path.is_file() or path.stat().st_nlink != 1)):
                raise ValueError("Registro inseguro")
        logger = setup_logger(root / "logs")
        diagnostics = WatchDiagnostics(logger, root.name)
        try:
            resuming = (root / inventory.CUSTODY).exists()
            logger.info("%s | run_id=%s | %s", VERSION, root.name, "RESUME" if resuming else "START")
            writer = Preservation(root, identity, load_index_cards(index_html, logger))

            def stable_scan(closing=True):
                files = scan(closing)
                for rel in files:
                    writer.observed.setdefault(rel, datetime.now(timezone.utc))
                hashes = inventory.snapshot(files)
                if settle_seconds:
                    time.sleep(settle_seconds)
                    again = scan(closing)
                    current = inventory.snapshot(again)
                    changed = sorted(k for k in files.keys() | again.keys()
                                     if files.get(k) != again.get(k) or hashes.get(k) != current.get(k))
                    if changed:
                        raise Issue("WAITING_FOR_STABILITY", "settle", changed[0], "SNAPSHOT_CHANGED")
                return files, hashes

            previous = None

            def cycle(closing):
                nonlocal previous, resuming
                files, hashes = stable_scan(closing)
                writer.recheck(hashes)
                if closing or previous != hashes:
                    writer.process(files, hashes, closing)
                    if not closing:
                        progress = dict(state, generated_at_utc=fc.utc_now(),
                                        artifact_count=len(writer.done),
                                        artifacts=list(writer.done.values()))
                        inventory.update_state(root, progress)
                        previous = hashes
                if not closing:
                    # Validate deferred pairs without freezing the mutable native index.
                    inventory.plan(files, hashes, closing=True)
                if resuming and not diagnostics.last:
                    diagnostics.emit(Issue("VERIFIED", "resume", inventory.CUSTODY, "JOURNAL_RECHECKED"),
                                     "VERIFIED", "RECOVERED")
                diagnostics.verified()
                resuming = False
                return files

            def attempt(closing):
                try:
                    return cycle(closing)
                except Issue as exc:
                    problem = exc
                except FileNotFoundError as exc:
                    problem = Issue("WAITING_FOR_FILE", "scan", Path(exc.filename or "-").name, "DISAPPEARED")
                except (ValueError, inventory.records.ManifestSigningError, OSError, EOFError, RuntimeError) as exc:
                    # Never label an unclassified error as benign pending input.
                    problem = Issue("RECOVERY_REQUIRED", "process", "-", type(exc).__name__)
                    diagnostics.failed(problem, closing=closing)
                    raise
                diagnostics.failed(problem, closing=closing)
                if closing:
                    if problem.transient:
                        raise Issue(problem.expires, problem.operation, problem.path, problem.reason,
                                    record_id=problem.record_id) from problem
                    raise problem
                writer.reload()

            if not once:
                try:
                    while True:
                        attempt(False)
                        time.sleep(poll_interval)
                except KeyboardInterrupt:
                    logger.info("Cierre solicitado por Ctrl+C")
                    writer.reload()
            files = attempt(True)
            logger.info("Publicaciones comprobadas: %d", len(writer.done))
        finally:
            for handler in list(logger.handlers):
                handler.flush()
                if isinstance(handler, logging.FileHandler):
                    os.fsync(handler.stream.fileno())
                handler.close()
                logger.removeHandler(handler)
        return finish(state, files)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=f"{VERSION}: sellado automático de metadatos en PNG y MKV.")
    parser.add_argument("--resume-run", metavar="RUN_ID",
                        help="Reanudar solo esta ejecución IN_PROGRESS sin crear otra")
    parser.add_argument("--verify-run", type=Path, help="Verificar una ejecución portátil en modo de solo lectura")
    parser.add_argument(
        "--watch_dir",
        type=Path,
        default=Path.home() / "GigaVeritas" / "Input",
        help="Carpeta de entrada donde se guardan las capturas brutas (por defecto: ~/GigaVeritas/Input).",
    )
    parser.add_argument(
        "--output_dir",
        type=Path,
        default=DEFAULT_RESULTS_DIR / "Ingesta",
        help="Raíz de exportación donde se reanuda una ejecución incompleta o se crea una nueva.",
    )
    parser.add_argument(
        "--index_html",
        type=Path,
        default=None,
        help="Ruta opcional al index.html para enriquecer metadatos por Record-ID (si es None, busca index.html en --watch_dir si existe).",
    )
    parser.add_argument("--project", default=DEFAULT_IDENTITY["Project"], help="Nombre del proyecto.")
    parser.add_argument("--author", default=DEFAULT_IDENTITY["Author"], help="Autor incrustado en el archivo.")
    parser.add_argument("--copyright", default=DEFAULT_IDENTITY["Copyright"], help="Copyright incrustado en el archivo.")
    parser.add_argument("--license", default=DEFAULT_IDENTITY["License"], help="Licencia incrustada en el archivo.")
    parser.add_argument("--contact", default=DEFAULT_IDENTITY["Contact"], help="Información de contacto incrustada.")
    parser.add_argument("--description", default=DEFAULT_IDENTITY["Description"], help="Descripción técnica incrustada.")
    parser.add_argument("--poll_interval", type=float, default=1.5, help="Intervalo de escaneo en segundos.")
    parser.add_argument("--settle_seconds", type=float, default=2.0, help="Segundos de estabilidad antes de procesar.")
    parser.add_argument("--once", action="store_true", help="Procesa pendientes una sola vez y termina.")
    parser.add_argument(
        "--tsa-url", default="",
        help="URL TSA RFC 3161 opcional. Desactivada por defecto.",
    )
    parser.add_argument("--tsa-archive", type=Path, help="Directorio externo nuevo para TSQ y TSR originales.")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--policy", type=Path, help="Política estricta offline para --verify-run.")
    modes.add_argument("--integrity-json", action="store_true", help="Informe de integridad sin aceptar confianza.")
    args = parser.parse_args(argv)
    if args.tsa_archive and (args.verify_run or not args.tsa_url):
        parser.error("--tsa-archive requiere cierre con --tsa-url")
    if (args.policy or args.integrity_json) and not args.verify_run:
        parser.error("La política requiere --verify-run")

    if args.verify_run and args.resume_run:
        parser.error("--verify-run y --resume-run son incompatibles")
    if args.verify_run:
        if args.policy or args.integrity_json:
            import json
            from iv_browser.validation import evaluate
            result, code = evaluate(args.verify_run, args.policy, run=True)
            print(json.dumps(result, indent=2, ensure_ascii=False))
            return code
        try:
            result = inventory.verify_run(args.verify_run)
            for rel, record in result["records"].items():
                print(f"{rel} | {record['integrity']} | {record['signature']}")
            print(f"VALID | run_id={result['run_id']} | pruebas={result['proofs']} | raíz={result['root']} | TSA={result['timestamp']}")
            return 0
        except Exception as exc:
            print(f"INVALID | {exc}", file=sys.stderr)
            return 2

    identity = dict(DEFAULT_IDENTITY)
    identity.update({
        "Project": args.project,
        "Author": args.author,
        "Copyright": args.copyright,
        "License": args.license,
        "Contact": args.contact,
        "Description": args.description,
    })

    index_html = args.index_html
    if index_html is None:
        auto_index = args.watch_dir / "index.html"
        if auto_index.is_file():
            index_html = auto_index

    try:
        args.watch_dir = fc.validate_input_root(args.watch_dir)
        base = fc.validate_output_dir(args.watch_dir, args.output_dir)
        if args.watch_dir.is_relative_to(base) or args.settle_seconds < 0 or args.poll_interval <= 0:
            raise ValueError("Se requieren raíces separadas e intervalos válidos")
        if args.tsa_archive:
            archive = args.tsa_archive.resolve()
            if (archive.exists() or not archive.parent.is_dir() or archive.is_relative_to(base)
                    or archive.is_relative_to(args.watch_dir)):
                raise ValueError("El archivo TSA debe ser nuevo y externo a la entrada y la salida")
            args.tsa_archive = archive
        output_dir, _ = inventory.select_or_create_run(base, args.watch_dir, args.resume_run)
        result = watch_loop(
            watch_dir=args.watch_dir,
            output_dir=output_dir,
            identity=identity,
            index_html=index_html,
            poll_interval=args.poll_interval,
            settle_seconds=args.settle_seconds,
            once=args.once,
            tsa_url=args.tsa_url or None, tsa_archive=args.tsa_archive,
        )
        print(f"Ingesta finalizada | run_id={result['run_id']} | timestamp={result['timestamp']} "
              f"| merkle=VERIFIED | pruebas={result['proofs']} | raíz={result['root']}")
        return 0
    except Exception as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
