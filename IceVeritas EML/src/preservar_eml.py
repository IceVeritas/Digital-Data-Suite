#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Copyright (C) 2026 Atanas Atanasov (IceVeritas)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Preservación y trazabilidad verificable de archivos .eml (sin alterar bytes)."""
from __future__ import annotations

import argparse
import io
import csv
import hashlib
import hmac
import json
import os
import re
import stat
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

import forensic_core as fc
import eml_documental as ed

SCHEMA_PRIVATE = "iceveritas.eml_preservation.private.v1"
SCHEMA_PUBLIC_MERKLE = "iceveritas.eml_merkle_public.v1"
GENESIS_HASH = "0" * 64
LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"
IO_CHUNK = 1024 * 1024

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
MSG_ID_RE = re.compile(r"<[^>]+>")
EMAIL_RE = re.compile(r"[^\s]+@[^\s]+")
SENSITIVE_EXT_RE = re.compile(r"\.(eml|pdf|msg|mbox|docx|xlsx|txt|html?)\b", re.IGNORECASE)

PUBLIC_FIELDS = [
    "ref",
    "tipo_sugerido",
    "extension",
    "tamano_bytes",
    "sha256",
    "duplicado_sha256",
    "adjuntos_count",
    "tiene_cabecera_dkim",
    "estado",
]

PRIVATE_FIELDS = [
    "ref",
    "tipo_sugerido",
    "thread_key",
    "ruta_relativa_origen",
    "archivo_preservado",
    "tamano_bytes",
    "sha256",
    "duplicado_sha256",
    "grupos_duplicado",
    "date_raw",
    "date_utc",
    "date_estado",
    "received_count",
    "received_primero_raw",
    "received_ultimo_raw",
    "message_id",
    "in_reply_to",
    "references",
    "from_hdr",
    "to_hdr",
    "cc_hdr",
    "subject",
    "tiene_cabecera_dkim",
    "dkim_dominios",
    "spf_raw",
    "auth_results_raw",
    "saltos_linea",
    "inicio_mbox_from",
    "adjuntos_count",
    "adjuntos_resumen_json",
    "avisos_parseo",
]


# ------------------------------------------------------------------------------
# Utilidades compatibles con provenance.py y merkle_tree.py (Windows y Linux)
# ------------------------------------------------------------------------------
def canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def sync_dir(folder: Path) -> None:
    if os.name == "nt" or not hasattr(os, "O_DIRECTORY"):
        return
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class SimpleChainedLog:
    """Mismo formato criptográfico exacto que modulos.provenance.ChainedJsonlLog."""

    def __init__(self, stream) -> None:
        self.stream = stream
        self._seq, self._prev = 0, GENESIS_HASH

    def append(self, record: dict[str, Any]) -> dict[str, Any]:
        self._seq += 1
        entry = dict(record)
        entry.pop("event_sha256", None)
        entry.update({"seq": self._seq, "prev_event_sha256": self._prev})
        entry["event_sha256"] = hashlib.sha256(
            canonical_json(entry).encode("utf-8")
        ).hexdigest()
        line = canonical_json(entry) + "\n"
        self.stream.write(line)
        self.stream.flush()
        os.fsync(self.stream.fileno())
        self._prev = entry["event_sha256"]
        return entry


def hash_leaf(sha256_hex: str) -> bytes:
    if not HEX64_RE.fullmatch(sha256_hex):
        raise ValueError(f"SHA-256 inválido para hoja Merkle: {sha256_hex!r}")
    return hashlib.sha256(LEAF_PREFIX + bytes.fromhex(sha256_hex)).digest()


def hash_internal(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def build_merkle_tree(leaves: list[dict[str, Any]]) -> tuple[str, list[list[str]], list[dict[str, Any]]]:
    level = [bytes.fromhex(x["leaf_hash"]) for x in leaves]
    levels_hex = [[n.hex() for n in level]]
    indices = list(range(len(leaves)))
    proofs: list[list[dict[str, str]]] = [[] for _ in leaves]

    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[bytes] = []
        for i in range(0, len(level), 2):
            next_level.append(hash_internal(level[i], level[i + 1]))
        for pos, idx in enumerate(indices):
            is_right = (idx % 2 == 1)
            sibling = idx - 1 if is_right else idx + 1
            proofs[pos].append({
                "position": "left" if is_right else "right",
                "hash": level[sibling].hex(),
            })
            indices[pos] = idx // 2
        level = next_level
        levels_hex.append([n.hex() for n in level])

    enriched = [dict(leaf, merkle_proof=p) for leaf, p in zip(leaves, proofs)]
    return level[0].hex(), levels_hex, enriched


def verify_single_proof(sha256_hex: str, proof: list[dict[str, str]], root: str) -> bool:
    cur = hash_leaf(sha256_hex.lower())
    for step in proof:
        sib_hex = step.get("hash", "")
        if not HEX64_RE.fullmatch(sib_hex):
            return False
        sib = bytes.fromhex(sib_hex)
        if step.get("position") == "left":
            cur = hash_internal(sib, cur)
        elif step.get("position") == "right":
            cur = hash_internal(cur, sib)
        else:
            return False
    return hmac.compare_digest(cur.hex(), root.lower())


# ------------------------------------------------------------------------------
# Copia binaria verificada + análisis EML en solo lectura
# ------------------------------------------------------------------------------
def copy_immutable_verified(src: Path, dst: Path, src_root: Path, orig_dir: Path) -> tuple[str, int]:
    """Copia byte a byte sin sobrescribir y verifica estabilidad y SHA-256."""
    dst = fc.eml_path(dst, orig_dir)
    digest = hashlib.sha256()
    total = 0

    with fc.eml_reader(src, src_root) as fin:
        before = os.fstat(fin.fileno())
        with dst.open("xb") as fout:
            for block in iter(lambda: fin.read(IO_CHUNK), b""):
                digest.update(block)
                fout.write(block)
                total += len(block)
            fout.flush()
            os.fsync(fout.fileno())
        after = os.fstat(fin.fileno())

    if (
        before.st_size != after.st_size
        or before.st_mtime_ns != after.st_mtime_ns
        or before.st_ctime_ns != after.st_ctime_ns
        or total != after.st_size
    ):
        raise RuntimeError(f"El archivo de origen cambió durante la copia: {src}")

    src_sha = digest.hexdigest()
    dst_info = fc.hash_and_stat_file(fc.eml_file(dst, orig_dir), allowed_root=orig_dir)
    if dst_info["hash_status"] != "OK" or not hmac.compare_digest(dst_info["sha256"], src_sha):
        raise RuntimeError(f"Fallo de verificación poscopia: {dst}")

    sync_dir(dst.parent)
    os.chmod(dst, stat.S_IREAD if os.name == "nt" else 0o444)
    return src_sha, total


def _safe_hdr(msg: Any, name: str, warnings: list[str]) -> str:
    try:
        val = msg.get(name)
        return str(val).strip() if val is not None else ""
    except Exception as exc:
        warnings.append(f"HEADER_{name.upper()}_ERROR:{type(exc).__name__}")
        return ""


def _safe_hdr_all(msg: Any, name: str, warnings: list[str]) -> list[str]:
    try:
        vals = msg.get_all(name) or []
        return [str(v).strip() for v in vals if str(v).strip()]
    except Exception as exc:
        warnings.append(f"HEADER_ALL_{name.upper()}_ERROR:{type(exc).__name__}")
        return []


def detect_line_endings(raw: bytes) -> str:
    crlf = raw.count(b"\r\n")
    bare_lf = raw.replace(b"\r\n", b"").count(b"\n")
    if crlf and bare_lf:
        return "MIXED"
    if crlf:
        return "CRLF"
    if bare_lf:
        return "LF"
    return "NONE"


def metadata_from_bytes(raw: bytes) -> dict[str, Any]:
    """Interpretar los mismos bytes cuyo SHA-256 se ha verificado."""
    warnings: list[str] = []
    mbox_prefix = raw.startswith(b"From ")
    if mbox_prefix:
        warnings.append("MBOX_FROM_PREFIX_DETECTED")

    msg = BytesParser(policy=policy.default).parsebytes(raw)

    date_raw = _safe_hdr(msg, "Date", warnings)
    date_utc = ""
    date_estado = "NOT_FOUND"
    if date_raw:
        try:
            dt = parsedate_to_datetime(date_raw)
            if dt is None:
                date_estado = "PARSE_ERROR"
            elif dt.tzinfo is None:
                # No inventar UTC si falta zona horaria (criterio forense).
                date_estado = "DATE_HEADER_WITHOUT_TIMEZONE"
            else:
                date_utc = dt.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
                date_estado = "EXTRACTED"
        except (TypeError, ValueError, OverflowError):
            date_estado = "PARSE_ERROR"

    received_all = _safe_hdr_all(msg, "Received", warnings)
    message_id = _safe_hdr(msg, "Message-ID", warnings)
    in_reply_to = _safe_hdr(msg, "In-Reply-To", warnings)
    references = _safe_hdr(msg, "References", warnings)
    subject = _safe_hdr(msg, "Subject", warnings)

    subj_low = subject.lstrip().lower()
    es_respuesta = bool(in_reply_to or references) or subj_low.startswith(
        ("re:", "rv:", "fw:", "fwd:", "aw:", "tr:")
    )
    tipo_sugerido = "POSIBLE_RESPUESTA" if es_respuesta else "POSIBLE_CONSULTA_INICIAL"

    # Identificador determinista y seudonimizado del hilo.
    ref_ids = MSG_ID_RE.findall(references)
    irt_ids = MSG_ID_RE.findall(in_reply_to)
    mid_ids = MSG_ID_RE.findall(message_id)
    root_id = (ref_ids[0] if ref_ids else (irt_ids[0] if irt_ids else (mid_ids[0] if mid_ids else "")))
    thread_key = hashlib.sha256(root_id.encode("utf-8")).hexdigest()[:16] if root_id else ""

    dkim_headers = _safe_hdr_all(msg, "DKIM-Signature", warnings)
    dkim_domains = sorted({
        m.group(1).lower()
        for hdr in dkim_headers
        if (m := re.search(r"\bd=([^;\s]+)", hdr, re.IGNORECASE))
    })

    attachments: list[dict[str, Any]] = []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disp = (part.get_content_disposition() or "").lower()
        fname = part.get_filename()
        if disp == "attachment" or (disp == "inline" and fname):
            payload = part.get_payload(decode=True)
            att_sha = hashlib.sha256(payload).hexdigest() if isinstance(payload, (bytes, bytearray)) else ""
            att_size = len(payload) if isinstance(payload, (bytes, bytearray)) else None
            attachments.append({
                "filename": fname or "",
                "content_type": part.get_content_type(),
                "disposition": disp,
                "size_bytes": att_size,
                "sha256": att_sha,
            })

    return {
        "tipo_sugerido": tipo_sugerido,
        "thread_key": thread_key,
        "date_raw": date_raw,
        "date_utc": date_utc,
        "date_estado": date_estado,
        "received_count": len(received_all),
        "received_primero_raw": received_all[-1] if received_all else "",
        "received_ultimo_raw": received_all[0] if received_all else "",
        "message_id": message_id,
        "in_reply_to": in_reply_to,
        "references": references,
        "from_hdr": _safe_hdr(msg, "From", warnings),
        "to_hdr": _safe_hdr(msg, "To", warnings),
        "cc_hdr": _safe_hdr(msg, "Cc", warnings),
        "subject": subject,
        "tiene_cabecera_dkim": "SI" if dkim_headers else "NO",
        "dkim_dominios": ";".join(dkim_domains),
        "spf_raw": " | ".join(_safe_hdr_all(msg, "Received-SPF", warnings)),
        "auth_results_raw": " | ".join(_safe_hdr_all(msg, "Authentication-Results", warnings)),
        "saltos_linea": detect_line_endings(raw),
        "inicio_mbox_from": "SI" if mbox_prefix else "NO",
        "adjuntos_count": len(attachments),
        "adjuntos": attachments,
        "avisos_parseo": ";".join(warnings),
    }


def check_public_leaks(rows: list[dict[str, str]]) -> list[str]:
    leaks: list[str] = []
    for row in rows:
        for field in ("ref", "tipo_sugerido"):
            val = row.get(field, "")
            if EMAIL_RE.search(val):
                leaks.append(f"Posible email en {field}: {val!r}")
            if "/" in val or "\\" in val:
                leaks.append(f"Posible ruta en {field}: {val!r}")
            if SENSITIVE_EXT_RE.search(val):
                leaks.append(f"Posible nombre de archivo en {field}: {val!r}")
            if val.startswith(("=", "+", "@", "-")):
                leaks.append(f"Prefijo de fórmula en {field}: {val!r}")
    return leaks


def load_ref_map(csv_path: Path | None) -> dict[str, str]:
    """Opcional: CSV con columnas 'ruta_relativa' y 'ref' (p. ej. desde CP02)."""
    if not csv_path:
        return {}
    mapping: dict[str, str] = {}
    with io.StringIO(fc.eml_bytes(csv_path).decode("utf-8-sig"), newline="") as fh:
        header = fh.readline()
        fh.seek(0)
        reader = csv.DictReader(fh, delimiter=";" if ";" in header else ",", strict=True)
        fields = reader.fieldnames or []
        require(len(fields) == len(set(fields))
                and len(set(fields) & {"ruta_relativa", "Ruta_EML"}) == 1
                and len(set(fields) & {"ref", "Referencia"}) == 1,
                "Cabecera del mapa de referencias incorrecta.")
        for row in reader:
            require(None not in row and None not in row.values(), "Fila incompleta en mapa de referencias.")
            rel = (row.get("ruta_relativa") or row.get("Ruta_EML") or "").replace("\\", "/").strip()
            ref = (row.get("ref") or row.get("Referencia") or "").strip()
            check_source(rel)
            check_ref(ref)
            require(rel not in mapping, "Ruta repetida en mapa de referencias.")
            mapping[rel] = ref
    require(bool(mapping), "Mapa de referencias sin registros.")
    return mapping


def write_csv(path: Path, fields: list[str], rows: list[dict[str, Any]]) -> None:
    with fc.eml_path(path).open("x", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fields, lineterminator="\n", extrasaction="ignore")
        writer.writeheader()
        for r in rows:
            writer.writerow({k: r.get(k, "") for k in fields})
        fh.flush()
        os.fsync(fh.fileno())


def cmd_preserve(args: argparse.Namespace) -> int:
    src_root = fc.eml_directory(args.input)
    out_base = fc.validate_output_dir(src_root, fc.eml_path(args.output))
    ref_map = load_ref_map(args.ref_map)
    out_base.mkdir(parents=True, exist_ok=True)
    out_base = fc.eml_directory(out_base)
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "_" + os.urandom(4).hex()
    final_dir = fc.eml_path(out_base / f"eml_run_{run_id}", out_base)
    require(not final_dir.exists(), "Ya existe ese lote.")
    run_dir = out_base / f".incompleto_{run_id}"
    run_dir.mkdir(mode=0o700, exist_ok=False)
    priv_dir = run_dir / "01_privado"
    orig_dir = priv_dir / "originals"
    pub_dir = run_dir / "02_publico"
    for folder in (priv_dir, orig_dir, pub_dir):
        fc.eml_path(folder, run_dir).mkdir(mode=0o700, exist_ok=False)
    log = fc.eml_path(priv_dir / "eml_custody_log.jsonl", run_dir)
    with log.open("x", encoding="utf-8", newline="\n") as stream:
        preserve_contents(src_root, run_dir, run_id, ref_map, SimpleChainedLog(stream))

    # Nunca presentar una ejecución parcial como lote terminado.
    verified, _ = verify_run(run_dir)
    fc.eml_directory(run_dir, out_base)
    require(not fc.eml_path(final_dir, out_base).exists(), "Destino ya ocupado.")
    run_dir.rename(final_dir)
    sync_dir(out_base)
    print(f"[OK] Ejecución: {final_dir}")
    print(f"[OK] EML preservados: {verified['total_eml']} (huellas únicas: {verified['unique_sha256']})")
    print(f"[OK] Incidencias de seguridad: {len(verified['security_events'])}")
    print(f"[OK] Merkle Root: {verified['merkle_root']}")
    print(f"[OK] SHA-256 Merkle: {verified['merkle_bundle_sha256']}")
    return 0


def preserve_contents(src_root: Path, run_dir: Path, run_id: str, ref_map: dict[str, str],
                      custody: SimpleChainedLog) -> None:
    priv_dir = run_dir / "01_privado"
    orig_dir = priv_dir / "originals"
    pub_dir = run_dir / "02_publico"
    custody.append({
        "event": "RUN_START",
        "run_id": run_id,
        "timestamp_utc": fc.utc_now(),
        "input_root": str(src_root),
    })

    eml_files: list[Path] = []
    security_events: list[dict[str, Any]] = []
    for item in fc.iter_files_audited(src_root, src_root, max_depth=32):
        if item["status"] != "OK":
            require(item["status"] not in {"SYMLINK_BLOCKED", "REPARSE_POINT_BLOCKED", "PATH_OUTSIDE_ROOT"},
                    "Se ha bloqueado un enlace o ruta externa de entrada.")
            security_events.append({
                "event_type": item["status"],
                "path": str(item["path"]),
                "reason": item["error"],
                "depth": item["depth"],
            })
            continue
        if item["path"].suffix.lower() == ".eml":
            eml_files.append(item["path"])

    eml_files.sort(key=lambda p: p.relative_to(src_root).as_posix())
    if not eml_files:
        raise RuntimeError(f"No se encontraron archivos .eml en {src_root}")

    require(set(ref_map) <= {f.relative_to(src_root).as_posix() for f in eml_files},
            "Mapa con rutas ajenas a las evidencias.")
    private_rows: list[dict[str, Any]] = []
    documentation = {}
    sha_groups: dict[str, list[str]] = defaultdict(list)
    used_refs: set[str] = set()

    for idx, src_file in enumerate(eml_files, start=1):
        rel_posix = src_file.relative_to(src_root).as_posix()
        ref = ref_map.get(rel_posix, f"EML-{idx:04d}")
        check_source(rel_posix)
        check_ref(ref)
        require(ref.casefold() not in used_refs, "Referencia duplicada.")
        used_refs.add(ref.casefold())

        preserved_rel = f"originals/{ref}.eml"
        dst_file = priv_dir / preserved_rel
        sha, size = copy_immutable_verified(src_file, dst_file, src_root, orig_dir)
        sha_groups[sha].append(ref)

        raw = fc.eml_bytes(dst_file, orig_dir)
        require(hashlib.sha256(raw).hexdigest() == sha, "Cambió la copia antes del análisis.")
        # La proyección de compatibilidad v1 mantiene CSV público y árbol.
        meta = metadata_from_bytes(raw)
        documentation[ref] = ed.extract(raw)
        del raw
        custody.append({
            "event": "EML_PRESERVED",
            "run_id": run_id,
            "ref": ref,
            "source_rel": rel_posix,
            "preserved_file": preserved_rel,
            "sha256": sha,
            "size_bytes": size,
            "timestamp_utc": fc.utc_now(),
        })

        row = {
            "ref": ref,
            "ruta_relativa_origen": rel_posix,
            "archivo_preservado": preserved_rel,
            "tamano_bytes": size,
            "sha256": sha,
            "duplicado_sha256": "NO",
            "grupos_duplicado": "",
            "extension": ".eml",
            "estado": "OK",
            **{k: v for k, v in meta.items() if k != "adjuntos"},
            "adjuntos_resumen_json": canonical_json(meta["adjuntos"]),
            "adjuntos_detalle": meta["adjuntos"],
        }
        private_rows.append(row)

    for row in private_rows:
        group = sha_groups[row["sha256"]]
        if len(group) > 1:
            row["duplicado_sha256"] = "SI"
            row["grupos_duplicado"] = "|".join(sorted(group))

    private_rows.sort(key=lambda r: r["ref"])
    public_rows = [{k: str(r[k]) for k in PUBLIC_FIELDS} for r in private_rows]

    ed.check_bcc_refs(documentation.values(), ref_map.values())
    leaks = check_public_leaks(public_rows)
    if leaks:
        raise ValueError("BLOQUEO_PRIVACIDAD en capa pública: " + " ; ".join(leaks))

    # Escritura capa privada
    ed.link_documents(private_rows, documentation)
    inventory_rows = [dict(row, **ed.private_columns(documentation[row["ref"]])) for row in private_rows]
    write_csv(priv_dir / "eml_inventario_privado.csv", PRIVATE_FIELDS + ed.FIELDS, inventory_rows)
    sha_txt = priv_dir / "eml_manifest_sha256.txt"
    with fc.eml_path(sha_txt, run_dir).open("x", encoding="utf-8", newline="\n") as fh:
        for r in private_rows:
            fh.write(f"{r['sha256']}  {r['archivo_preservado']}\n")
        fh.flush()
        os.fsync(fh.fileno())

    # Escritura capa pública
    pub_csv = pub_dir / "eml_manifiesto_publico.csv"
    write_csv(pub_csv, PUBLIC_FIELDS, public_rows)
    csv_bytes = fc.eml_bytes(pub_csv, pub_dir)
    pub_csv_sha = hashlib.sha256(csv_bytes).hexdigest()

    # Árbol de Merkle público (solo ref + SHA-256; sin rutas ni metadatos privados)
    merkle_root, levels, entries = expected_tree(
        [(r["ref"], r["sha256"]) for r in private_rows], pub_csv_sha)
    merkle_doc = {
        "schema": SCHEMA_PUBLIC_MERKLE,
        "run_id": run_id,
        "generated_utc": fc.utc_now(),
        "hash_algorithm": ALGORITHM,
        "public_manifest_csv_sha256": pub_csv_sha,
        "merkle_root": merkle_root,
        "leaf_count": len(entries),
        "tree_depth": len(levels) - 1,
        "entries": entries,
        "tree_levels": levels,
        "note": PUBLIC_NOTE,
    }
    validate_public(merkle_doc, csv_bytes)
    merkle_path = pub_dir / "eml_merkle_publico.json"
    with fc.eml_path(merkle_path, run_dir).open("x", encoding="utf-8", newline="\n") as fh:
        json.dump(merkle_doc, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())
    merkle_sha = hashlib.sha256(fc.eml_bytes(merkle_path, pub_dir)).hexdigest()

    priv_manifest = {
        "schema": ed.SCHEMA,
        "profiles": ed.PROFILES,
        "documentation": documentation,
        "run_id": run_id,
        "generated_utc": fc.utc_now(),
        "source_root": str(src_root),
        "total_eml": len(private_rows),
        "unique_sha256": len(sha_groups),
        "security_events": security_events,
        "public_manifest_csv_sha256": pub_csv_sha,
        "merkle_bundle_sha256": merkle_sha,
        "merkle_root": merkle_root,
        "records": private_rows,
    }
    priv_manifest_path = priv_dir / "eml_manifest_privado.json"
    with fc.eml_path(priv_manifest_path, run_dir).open("x", encoding="utf-8", newline="\n") as fh:
        json.dump(priv_manifest, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
        fh.flush()
        os.fsync(fh.fileno())

    custody.append({
        "event": "RUN_FINALIZED",
        "run_id": run_id,
        "timestamp_utc": fc.utc_now(),
        "eml_count": len(private_rows),
        "security_events_count": len(security_events),
        "public_manifest_csv_sha256": pub_csv_sha,
        "merkle_bundle_sha256": merkle_sha,
        "merkle_root": merkle_root,
    })
    sync_dir(pub_dir)
    sync_dir(priv_dir)


MANIFEST_REF = "__PUBLIC_MANIFEST_CSV__"
ALGORITHM = "SHA-256 (RFC 6962: 0x00 leaf / 0x01 node)"
PUBLIC_NOTE = (
    "Las cabeceras Date y Authentication-Results son informativas y no prueban "
    "por sí mismas autenticidad criptográfica ni fecha real de envío."
)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def strict_json(data: bytes) -> dict[str, Any]:
    def unique(pairs):
        obj = {}
        for key, value in pairs:
            require(key not in obj, "Clave JSON repetida.")
            obj[key] = value
        return obj

    def reject_constant(_):
        raise ValueError("Número JSON no válido.")

    result = json.loads(data.decode("utf-8"), object_pairs_hook=unique, parse_constant=reject_constant)
    require(type(result) is dict, "Se esperaba un objeto JSON.")
    return result


def same(actual: Any, expected: Any, message: str) -> None:
    # Distinguir, entre otros, true, 1, 1.0 y "1".
    require(canonical_json(actual) == canonical_json(expected), message)


def utc_value(value: str) -> datetime:
    require(isinstance(value, str) and bool(re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}(?:\.[0-9]{1,6})?Z", value)),
        "Marca UTC no válida.")
    return datetime.fromisoformat(value[:-1] + "+00:00")


def check_ref(ref: str) -> None:
    require(isinstance(ref, str) and bool(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", ref))
            and ref.upper() != MANIFEST_REF and not SENSITIVE_EXT_RE.search(ref)
            and not re.fullmatch(r"(?i:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?", ref),
            "Referencia no admisible.")


def check_source(rel: str) -> None:
    require(isinstance(rel, str) and rel.lower().endswith(".eml")
            and not any(c in rel for c in ("\\", ":", "\x00", "\r", "\n"))
            and all(part not in ("", ".", "..") for part in rel.split("/")),
            "Ruta de origen relativa no válida.")


def csv_rows(data: bytes, fields: list[str]) -> list[dict[str, str]]:
    text = data.decode("utf-8-sig")
    require("\x00" not in text, "CSV con carácter nulo.")
    reader = csv.reader(io.StringIO(text, newline=""), strict=True)
    require(next(reader, None) == fields, "Columnas CSV incorrectas o fuera de orden.")
    rows = []
    for line in reader:
        require(len(line) == len(fields), "Fila CSV de longitud incorrecta.")
        rows.append(dict(zip(fields, line)))
    require(bool(rows), "CSV sin registros.")
    return rows


def public_csv(data: bytes) -> list[dict[str, str]]:
    rows = csv_rows(data, PUBLIC_FIELDS)
    seen = set()
    counts = Counter(row["sha256"] for row in rows)
    by_hash = {}
    for row in rows:
        ref, digest = row["ref"], row["sha256"]
        check_ref(ref)
        require(ref.casefold() not in seen, "Referencia CSV duplicada.")
        seen.add(ref.casefold())
        require(bool(HEX64_RE.fullmatch(digest)), "SHA-256 CSV no válido.")
        for field in ("tamano_bytes", "adjuntos_count"):
            require(bool(re.fullmatch(r"0|[1-9][0-9]{0,18}", row[field]))
                    and int(row[field]) <= 2**63 - 1, "Entero CSV no válido.")
        require(row["tipo_sugerido"] in {"POSIBLE_RESPUESTA", "POSIBLE_CONSULTA_INICIAL"}
                and row["extension"] == ".eml" and row["estado"] == "OK"
                and row["tiene_cabecera_dkim"] in {"SI", "NO"}, "Valor CSV no autorizado.")
        content = tuple(row[k] for k in PUBLIC_FIELDS if k != "ref")
        require(int(row["adjuntos_count"]) <= int(row["tamano_bytes"])
                and row["duplicado_sha256"] == ("SI" if counts[digest] > 1 else "NO")
                and by_hash.setdefault(digest, content) == content,
                "Metadatos o duplicados CSV incoherentes.")
    require([r["ref"] for r in rows] == sorted(r["ref"] for r in rows), "Orden CSV incorrecto.")
    return rows


def expected_tree(pairs: list[tuple[str, str]], csv_hash: str):
    leaves = [{"ref": ref, "role": "EML", "sha256": digest} for ref, digest in pairs]
    leaves.append({"ref": MANIFEST_REF, "role": "MANIFEST_CSV", "sha256": csv_hash})
    leaves.sort(key=lambda x: (x["role"], x["ref"]))
    for i, leaf in enumerate(leaves):
        leaf["leaf_index"] = i
        leaf["leaf_hash"] = hash_leaf(leaf["sha256"]).hex()
    return build_merkle_tree(leaves)


def validate_public(doc: dict, data: bytes | None) -> list[dict[str, str]]:
    """Validar el perfil EML v1 completo antes de entregar datos a la plantilla."""
    require(set(doc) == {"schema", "run_id", "generated_utc", "hash_algorithm",
            "public_manifest_csv_sha256", "merkle_root", "leaf_count", "tree_depth",
            "entries", "tree_levels", "note"} and doc["schema"] == SCHEMA_PUBLIC_MERKLE
            and doc["hash_algorithm"] == ALGORITHM and doc["note"] == PUBLIC_NOTE,
            "Esquema público no autorizado.")
    require(bool(re.fullmatch(r"[0-9]{8}T[0-9]{6}Z_[0-9a-f]{8}", doc["run_id"])),
            "Identidad de lote no válida.")
    utc_value(doc["generated_utc"])
    csv_hash = doc["public_manifest_csv_sha256"]
    require(bool(HEX64_RE.fullmatch(csv_hash)), "Hash de manifiesto no válido.")
    entries = doc["entries"]
    require(type(entries) is list and len(entries) >= 2, "Faltan hojas del árbol.")
    pairs = []
    seen = set()
    for entry in entries[:-1]:
        ref = entry["ref"]
        check_ref(ref)
        require(ref.casefold() not in seen, "Referencia Merkle duplicada.")
        seen.add(ref.casefold())
        pairs.append((ref, entry["sha256"]))
    root, levels, rebuilt = expected_tree(pairs, csv_hash)
    same(entries, rebuilt, "No coinciden roles, índices, hojas o pruebas Merkle.")
    same(doc["tree_levels"], levels, "Niveles Merkle incoherentes.")
    same([doc["leaf_count"], doc["tree_depth"], doc["merkle_root"]],
         [len(rebuilt), len(levels) - 1, root], "Cardinalidad, profundidad o raíz incorrectas.")
    if data is None:
        return []
    rows = public_csv(data)
    require(hashlib.sha256(data).hexdigest() == csv_hash, "SHA-256 del CSV discrepante.")
    require([(r["ref"], r["sha256"]) for r in rows] == pairs,
            "El CSV no corresponde exactamente a las hojas EML.")
    return rows


def validate_private(doc: dict, merkle_bytes: bytes | None, csv_bytes: bytes | None) -> list[dict]:
    extended = doc.get("schema") == ed.SCHEMA
    extra = {"profiles", "documentation"} if extended else set()
    require(set(doc) == extra | {"schema", "run_id", "generated_utc", "source_root", "total_eml",
            "unique_sha256", "security_events", "public_manifest_csv_sha256",
            "merkle_bundle_sha256", "merkle_root", "records"} and doc["schema"] in (SCHEMA_PRIVATE, ed.SCHEMA),
            "Esquema privado incorrecto.")
    utc_value(doc["generated_utc"])
    require(type(doc["security_events"]) is list and isinstance(doc["source_root"], str)
            and bool(doc["source_root"]), "Cabecera privada incorrecta.")
    for event in doc["security_events"]:
        require(isinstance(event, dict) and set(event) == {"event_type", "path", "reason", "depth"}
                and type(event["depth"]) is int and event["depth"] >= 0
                and all(isinstance(event[k], str) for k in ("event_type", "path", "reason")),
                "Incidencia de seguridad mal formada.")
    require(bool(re.fullmatch(r"[0-9]{8}T[0-9]{6}Z_[0-9a-f]{8}", doc["run_id"]))
            and all(HEX64_RE.fullmatch(doc[k]) for k in
                    ("merkle_root", "merkle_bundle_sha256", "public_manifest_csv_sha256")),
            "Identificador o huellas del manifiesto privado incorrectos.")
    records = doc["records"]
    require(type(records) is list and bool(records), "Inventario vacío.")
    groups = defaultdict(list)
    refs, paths = set(), set()
    for row in records:
        require(set(row) == set(PRIVATE_FIELDS) | {"extension", "estado", "adjuntos_detalle"},
                "Campos privados incorrectos.")
        ref = row["ref"]
        check_ref(ref)
        rel = row["ruta_relativa_origen"]
        check_source(rel)
        require(ref.casefold() not in refs and rel not in paths, "Referencia o ruta duplicada.")
        refs.add(ref.casefold())
        paths.add(rel)
        require(row["archivo_preservado"] == f"originals/{ref}.eml",
                "La copia no corresponde a su referencia.")
        require(type(row["tamano_bytes"]) is int and row["tamano_bytes"] >= 0
                and type(row["adjuntos_count"]) is int and type(row["adjuntos_detalle"]) is list
                and row["adjuntos_count"] == len(row["adjuntos_detalle"])
                and row["adjuntos_resumen_json"] == canonical_json(row["adjuntos_detalle"])
                and HEX64_RE.fullmatch(row["sha256"]), "Registro privado inconsistente.")
        groups[row["sha256"]].append(ref)
    same([doc["total_eml"], doc["unique_sha256"]], [len(records), len(groups)],
         "Totales privados incorrectos.")
    require([r["ref"] for r in records] == sorted(r["ref"] for r in records),
            "Orden privado incorrecto.")
    for row in records:
        group = groups[row["sha256"]]
        duplicated = len(group) > 1
        require(row["duplicado_sha256"] == ("SI" if duplicated else "NO")
                and row["grupos_duplicado"] == ("|".join(group) if duplicated else ""),
                "Grupo privado de duplicados incoherente.")
    if extended:
        profiles = doc["profiles"]
        require(type(profiles) is dict and set(profiles) == set(ed.PROFILES)
                and profiles["extraction"] == ed.EXTRACTION and profiles["crypto"] == ed.CRYPTO
                and all(isinstance(v, str) and v for v in profiles.values()), "Perfil de extracción desconocido.")
        docs = doc["documentation"]
        require(type(docs) is dict and set(docs) == {r["ref"] for r in records},
                "Cobertura documental incorrecta.")
        for row in records:
            detail = docs[row["ref"]]
            require(type(detail) is dict and set(detail) ==
                    {"headers", "date", "parts", "issues", "status", "mbox", "relations"}
                    and type(detail["headers"]) is list and type(detail["parts"]) is list
                    and type(detail["issues"]) is list and type(detail["mbox"]) is bool
                    and detail["status"] == ("PARCIAL" if detail["issues"] else "COMPLETA")
                    and ed.boolean(row["inicio_mbox_from"])[0] is detail["mbox"],
                    "Metadatos documentales inválidos.")
            ed.validate_document(detail)
        expected = ed.relationships(records, {k: ed.relationship_input(v) for k, v in docs.items()})
        same({k: v["relations"] for k, v in docs.items()}, expected, "Grafo documental incoherente.")
    if merkle_bytes is not None:
        merkle = strict_json(merkle_bytes)
        rows = validate_public(merkle, csv_bytes)
        require(hashlib.sha256(merkle_bytes).hexdigest() == doc["merkle_bundle_sha256"]
                and all(doc[k] == merkle[k] for k in ("run_id", "merkle_root", "public_manifest_csv_sha256")),
                "Discrepancia entre manifiesto y paquete Merkle.")
        same([(e["ref"], e["sha256"]) for e in merkle["entries"][:-1]],
             [(r["ref"], r["sha256"]) for r in records], "Cobertura de hojas incorrecta.")
    elif csv_bytes is not None:
        rows = public_csv(csv_bytes)
    if csv_bytes is not None:
        require(hashlib.sha256(csv_bytes).hexdigest() == doc["public_manifest_csv_sha256"],
                "El CSV no coincide con el manifiesto privado.")
        same(rows, [{k: str(r[k]) for k in PUBLIC_FIELDS} for r in records],
             "Inventario público diferente del privado.")
    return records


def validate_custody(raw: bytes, manifest: dict) -> int:
    """Vincular secuencia y semántica. Los eventos siguen la ruta, no el orden de ref."""
    records = sorted(manifest["records"], key=lambda row: row["ruta_relativa_origen"])
    require(raw.endswith(b"\n"), "Custodia vacía o sin terminador.")
    lines = raw[:-1].split(b"\n")
    require(len(lines) == len(records) + 2 and all(lines), "Número de eventos incorrecto.")
    prev = GENESIS_HASH
    generated = utc_value(manifest["generated_utc"])
    previous_time = None
    for seq, line in enumerate(lines, 1):
        event = strict_json(line)
        recorded = event.pop("event_sha256", None)
        require(recorded == hashlib.sha256(canonical_json(event).encode("utf-8")).hexdigest(),
                f"Huella de evento incorrecta en {seq}.")
        timestamp = utc_value(event["timestamp_utc"])
        require(previous_time is None or timestamp >= previous_time, "Cronología de custodia incoherente.")
        require(timestamp >= generated if seq == len(lines) else timestamp <= generated,
                "Tiempos de custodia incompatibles con la emisión del manifiesto.")
        previous_time = timestamp
        expected = {"run_id": manifest["run_id"], "seq": seq,
                    "prev_event_sha256": prev, "timestamp_utc": event["timestamp_utc"]}
        if seq == 1:
            expected.update(event="RUN_START", input_root=manifest["source_root"])
        elif seq == len(lines):
            expected.update(event="RUN_FINALIZED", eml_count=len(records),
                            security_events_count=len(manifest["security_events"]),
                            public_manifest_csv_sha256=manifest["public_manifest_csv_sha256"],
                            merkle_bundle_sha256=manifest["merkle_bundle_sha256"],
                            merkle_root=manifest["merkle_root"])
        else:
            row = records[seq - 2]
            expected.update(event="EML_PRESERVED", ref=row["ref"],
                            source_rel=row["ruta_relativa_origen"],
                            preserved_file=row["archivo_preservado"],
                            sha256=row["sha256"], size_bytes=row["tamano_bytes"])
        same(event, expected, f"Contenido o posición del evento {seq} incorrectos.")
        prev = recorded
    return len(lines)


def verify_run(run_dir: Path) -> tuple[dict, int]:
    root = fc.eml_directory(run_dir)
    private = fc.eml_directory(root / "01_privado", root)
    public = fc.eml_directory(root / "02_publico", root)
    originals = fc.eml_directory(private / "originals", private)
    doc = strict_json(fc.eml_bytes(private / "eml_manifest_privado.json", private))
    records = validate_private(doc, fc.eml_bytes(public / "eml_merkle_publico.json", public),
                               fc.eml_bytes(public / "eml_manifiesto_publico.csv", public))
    events = validate_custody(fc.eml_bytes(private / "eml_custody_log.jsonl", private), doc)
    docs = doc.get("documentation")
    fields = PRIVATE_FIELDS + (ed.FIELDS if docs is not None else [])
    inventory = csv_rows(fc.eml_bytes(private / "eml_inventario_privado.csv", private), fields)
    expanded = [dict(r, **ed.private_columns(docs[r["ref"]])) for r in records] if docs else records
    same(inventory, [{k: str(r[k]) for k in fields} for r in expanded],
         "El inventario privado no reproduce el manifiesto.")

    expected_txt = "".join(f"{r['sha256']}  {r['archivo_preservado']}\n" for r in records)
    require(fc.eml_bytes(private / "eml_manifest_sha256.txt", private) == expected_txt.encode("utf-8"),
            "Discrepancia en el inventario SHA-256.")
    expected_files = {r["ref"] + ".eml" for r in records}
    require({p.name for p in originals.iterdir()} == expected_files,
            "Evidencias ausentes o archivos no inventariados en originals.")
    # No seguir rutas de los documentos. También detectar EML fuera de originals.
    for item in fc.iter_files_audited(root, root):
        require(item["status"] == "OK", "Entrada no inspeccionable o enlace en el lote.")
        path = item["path"]
        if path.suffix.lower() == ".eml":
            require(path.parent == originals and path.name in expected_files,
                    "EML no inventariado en el lote.")
    derived = {}
    mismatches = []
    for row in records:
        raw = fc.eml_bytes(originals / (row["ref"] + ".eml"), originals)
        require(len(raw) == row["tamano_bytes"] and hashlib.sha256(raw).hexdigest() == row["sha256"],
                "Tamaño o huella de la copia incorrectos.")
        meta = metadata_from_bytes(raw)
        meta["adjuntos_detalle"] = meta.pop("adjuntos")
        if canonical_json({k: row[k] for k in meta}) != canonical_json(meta):
            mismatches.append(row["ref"])
        if docs is not None:
            derived[row["ref"]] = ed.extract(raw)
    if docs is not None:
        ed.link_documents(records, derived)
        mismatches += [ref for ref in derived if canonical_json(derived[ref]) != canonical_json(docs[ref])]
    if mismatches:
        raise ValueError("Metadatos incompatibles con el perfil reproducido en "
                         + ", ".join(sorted(set(mismatches)))
                         + ". Tamaños y SHA-256 de las copias conformes. Revisar parser y perfil de extracción.")
    return doc, events


def cmd_verify(args: argparse.Namespace) -> int:
    doc, count = verify_run(args.run_dir)
    print(f"[VALID] Integridad de copias y documentos: {doc['total_eml']} EML")
    print(f"[VALID] Completitud del lote declarado: {count} eventos, {doc['total_eml'] + 1} hojas")
    print(f"[VALID] Merkle Root: {doc['merkle_root']}")
    print(f"[INFO] Esquema privado: {doc['schema']}")
    if "documentation" in doc:
        partial = sum(d["status"] == "PARCIAL" for d in doc["documentation"].values())
        print(f"[INFO] Extracciones con incidencias: {partial}. No se han validado firmas.")
    print("[INFO] Autenticidad, autoría, fecha de envío y cobertura del origen no acreditadas.")
    if doc["security_events"]:
        print(f"[AVISO] Incidencias de adquisición declaradas: {len(doc['security_events'])}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Preservación y trazabilidad de archivos .eml")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pres = sub.add_parser("preserve", help="Copia, parsea, encadena y construye Merkle público")
    p_pres.add_argument("--input", type=Path, required=True, help="Carpeta raíz con .eml")
    p_pres.add_argument("--output", type=Path, required=True, help="Carpeta externa de salida")
    p_pres.add_argument("--ref-map", type=Path, default=None, help="CSV opcional (ruta_relativa -> ref)")

    p_ver = sub.add_parser("verify", help="Contrasta integridad y completitud interna en solo lectura")
    p_ver.add_argument("--run-dir", type=Path, required=True, help="Directorio eml_run_<id>")

    args = parser.parse_args()
    try:
        return cmd_preserve(args) if args.cmd == "preserve" else cmd_verify(args)
    except Exception as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())