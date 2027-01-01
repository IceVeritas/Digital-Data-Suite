#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================================
GigaVeritas Digital Evidence Framework — Módulo Merkle Tree (V1.0.1)
================================================================================
Proyecto      : GigaVeritas-Digital-Data-Suite (IceVeritas)
Módulo        : merkle_tree.py (Merkle Tree Builder & Verifier V1.0.1)
Autor         : Atanas Atanasov (IceVeritas / IceDux.com)
Repositorio   : https://github.com/IceVeritas/Digital-Data-Suite
Autor         : Atanas Atanasov (IceVeritas / icedux.com)
Repositorio   : https://github.com/IceVeritas/GigaVeritas-Digital-Data-Suite
Referencia    : ISO/IEC 27037:2012 · RFC 6962 (Domain-Separated Merkle Trees)
Compatibilidad: Python 3.7+ (Biblioteca estándar; multiplataforma Windows / Linux)

Descripción:
    Construye un árbol de Merkle binario y determinista sobre el inventario de
    huellas SHA-256 de un manifiesto consolidado (iceveritas.manifest/2.0).
    Calcula la raíz criptográfica única de 32 bytes (64 caracteres hex) para
    su posterior anclaje público (OpenTimestamps / blockchain) y genera rutas
    de inclusión individuales (Merkle Proofs) por evidencia y expediente,
    permitiendo verificar registros aislados sin revelar el lote completo.

Limitaciones metodológicas:
    Este módulo agrupa compromisos criptográficos SHA-256 ya calculados.
    La raíz de Merkle demuestra integridad estructural del conjunto cerrado
    en el momento de su generación, pero no acredita por sí sola autoría,
    autenticidad ni fecha original de captura de los archivos subyacentes.
================================================================================
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from modulos.provenance import DEFAULT_RESULTS_DIR
from modulos import ingesta_manifest as portable

# ==============================================================================
# CONSTANTES Y METADATOS DEL MÓDULO
# ==============================================================================
PROJECT_NAME = "GigaVeritas-Digital-Data-Suite"
BRAND_NAME = "IceVeritas"
AUTHOR_NAME = "Atanas Atanasov"
PROGRAM_VERSION = "Merkle Tree V1.0.1"
SCHEMA_VERSION = "iceveritas.merkle_tree.v1"

RECORD_SCHEMAS = ("iceveritas.record_manifest.v1", "iceveritas.record_manifest.v2")

LEAF_PREFIX = b"\x00"   # Separador de dominio RFC 6962 para nodos hoja
NODE_PREFIX = b"\x01"   # Separador de dominio RFC 6962 para nodos internos
HEX64_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)


# ==============================================================================
# UTILIDADES CRIPTOGRÁFICAS (BIBLIOTECA ESTÁNDAR)
# ==============================================================================
def utc_now() -> str:
    """Devuelve marca temporal UTC ISO-8601 con sufijo Z."""
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def sha256_bytes(data: bytes) -> bytes:
    """Calcula el resumen SHA-256 en bytes crudos (32 bytes)."""
    return hashlib.sha256(data).digest()


def sha256_file(filepath: Path) -> str:
    """Calcula el resumen SHA-256 hexadecimal de un archivo local por bloques."""
    hasher = hashlib.sha256()
    with filepath.open("rb") as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def hash_leaf(raw_sha256_hex: str) -> bytes:
    """Calcula el hash de nodo hoja con prefijo 0x00: SHA256(0x00 || digest)."""
    if not HEX64_RE.match(raw_sha256_hex):
        raise ValueError(f"Hash SHA-256 inválido para hoja Merkle: '{raw_sha256_hex}'")
    digest_bytes = bytes.fromhex(raw_sha256_hex)
    return sha256_bytes(LEAF_PREFIX + digest_bytes)


def hash_internal(left: bytes, right: bytes) -> bytes:
    """Calcula el hash de nodo interno con prefijo 0x01: SHA256(0x01 || left || right)."""
    return sha256_bytes(NODE_PREFIX + left + right)


def _pick_valid_sha256(obj: dict[str, Any]) -> str | None:
    """Extrae un hash SHA-256 válido desde un diccionario de evidencia o sub-bloques."""
    direct_keys = ("sha256", "solo_sha256", "timestamp_sha256", "hash", "digest")
    for k in direct_keys:
        val = obj.get(k)
        if isinstance(val, str) and HEX64_RE.match(val.strip()):
            return val.strip().lower()

    # Revisar sub-diccionarios anidados típicos de manifest/2.0
    for sub_key in ("solo_lectura", "time_stamp", "hash_info"):
        sub = obj.get(sub_key)
        if isinstance(sub, dict):
            for k in direct_keys:
                val = sub.get(k)
                if isinstance(val, str) and HEX64_RE.match(val.strip()):
                    return val.strip().lower()
    return None


def _collect_record_items(rec: dict[str, Any]) -> list[dict[str, Any]]:
    """Obtiene la lista normalizada de archivos de un registro en manifest/2.0."""
    collected: list[dict[str, Any]] = []

    # 1. Revisar rec["evidences"] (puede ser list o dict en manifest/2.0)
    ev = rec.get("evidences")
    if isinstance(ev, list):
        collected.extend(x for x in ev if isinstance(x, dict))
    elif isinstance(ev, dict):
        for key, val in ev.items():
            if isinstance(val, list):
                collected.extend(x for x in val if isinstance(x, dict))
            elif isinstance(val, dict):
                entry = dict(val)
                entry.setdefault("filename", str(key))
                collected.append(entry)

    # 2. Si no se extrajeron items con hash directo, acudir a source_records
    has_hashes = any(_pick_valid_sha256(x) is not None for x in collected)
    if not has_hashes:
        collected = []
        src = rec.get("source_records")
        if isinstance(src, dict):
            sl = src.get("solo_lectura")
            if isinstance(sl, dict) and isinstance(sl.get("evidences"), list):
                collected.extend(x for x in sl["evidences"] if isinstance(x, dict))
            if not collected:
                ts = src.get("time_stamp")
                if isinstance(ts, dict) and isinstance(ts.get("artifacts"), list):
                    collected.extend(x for x in ts["artifacts"] if isinstance(x, dict))

    return collected


# ==============================================================================
# EXTRACCIÓN DETERMINISTA DE HOJAS DESDE MANIFEST JSON
# ==============================================================================
def _extract_leaves_from_manifest(
    manifest_data: dict[str, Any],
    manifest_path: Path,
    include_manifest_hash: bool = True,
) -> list[dict[str, Any]]:
    """Extrae y ordena de forma determinista las hojas SHA-256 desde manifest_*.json."""
    leaves: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str]] = set()

    schema = manifest_data.get("schema")
    if schema == portable.SCHEMA:
        if not include_manifest_hash or manifest_data.get("manifest_status") != "FINALIZED":
            raise ValueError("El árbol portátil exige el manifiesto final de cierre")
        for item in manifest_data["artifacts"]:
            key = portable.local_path(item["location"], item["relative_path"])
            leaves.append(dict(record_id=item["record_id"] or "__SESSION__",
                               capture_id=item["capture_id"], artifact_type=item["artifact_role"],
                               artifact_id=item["artifact_id"], location=item["location"],
                               relative_path=item["relative_path"], artifact_path=key,
                               artifact_sha256=item["sha256"]))
        leaves.append(dict(record_id="__MANIFEST_DOCUMENT__", capture_id=None,
                           artifact_type="MANIFEST", location="run",
                           relative_path=portable.MANIFEST, artifact_path=portable.MANIFEST,
                           artifact_sha256=portable.fingerprint(manifest_path)[0]))
        if len({item["artifact_path"] for item in leaves}) != len(leaves):
            raise ValueError("Ruta duplicada en el árbol")
        leaves.sort(key=lambda entry: entry["artifact_path"])
        for idx, entry in enumerate(leaves):
            entry.update(leaf_index=idx, leaf_hash=hash_leaf(entry["artifact_sha256"]).hex())
        return leaves
    if str(schema).startswith("iceveritas.record_manifest.") and schema not in RECORD_SCHEMAS:
        raise ValueError("UNSUPPORTED_MANIFEST_SCHEMA")
    if schema in RECORD_SCHEMAS:
        kinds = ("png", "mhtml")
        if schema == "iceveritas.record_manifest.v2":
            from iv_browser.manifest_signing import _parse_manifest
            _parse_manifest(json.dumps(manifest_data).encode("utf-8"))
            kinds += ("metadata", "txt")
        record_id = str(manifest_data.get("record_id") or "UNKNOWN_ID")
        captures = manifest_data.get("captures")

        if not isinstance(captures, list):
            raise ValueError("El manifiesto IV Browser no contiene una lista válida en 'captures'.")

        for capture in captures:
            if not isinstance(capture, dict):
                continue

            capture_id = str(capture.get("capture_id") or "UNKNOWN_CAPTURE")

            for kind in kinds:
                artifact_type = kind.upper()
                file_key, hash_key = f"{kind}_file", f"{kind}_sha256"
                clean_hash = capture.get(hash_key)
                filename = capture.get(file_key)

                if not isinstance(clean_hash, str) or not HEX64_RE.fullmatch(clean_hash.strip()):
                    continue

                clean_hash = clean_hash.strip().lower()
                filename = str(filename or "")
                rel_path = f"{record_id}/{filename}" if filename else capture_id

                dedup_key = (record_id, f"{capture_id}:{artifact_type}:{rel_path}", clean_hash)
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)

                leaves.append({
                    "record_id": record_id,
                    "capture_id": capture_id,
                    "artifact_type": artifact_type,
                    "filename": filename,
                    "relative_path": rel_path,
                    "artifact_path": filename,
                    "artifact_sha256": clean_hash,
                    "leaf_hash": hash_leaf(clean_hash).hex(),
                })

        # El manifiesto se incorpora como hoja de cierre documental.
        if include_manifest_hash:
            manifest_digest = sha256_file(manifest_path).lower()
            leaves.append({
                "record_id": record_id,
                "capture_id": "__MANIFEST__",
                "artifact_type": "MANIFEST",
                "filename": manifest_path.name,
                "relative_path": manifest_path.name,
                "artifact_path": None,
                "artifact_sha256": manifest_digest,
                "leaf_hash": hash_leaf(manifest_digest).hex(),
            })

        if not leaves:
            raise ValueError("No se encontraron huellas SHA-256 válidas en el manifiesto IV Browser.")

        leaves.sort(key=lambda x: (
            x["record_id"],
            x.get("capture_id", ""),
            x.get("artifact_type", ""),
            x["relative_path"],
            x["artifact_sha256"],
        ))

        for idx, entry in enumerate(leaves):
            entry["leaf_index"] = idx

        return leaves

    records = manifest_data.get("records")
    if not isinstance(records, list):
        raise ValueError("El JSON de manifiesto no contiene una lista válida en 'records'.")

    for rec in records:
        if not isinstance(rec, dict):
            continue
        record_id = str(rec.get("record_id") or rec.get("id") or "UNKNOWN_ID")
        items = _collect_record_items(rec)

        for item in items:
            clean_hash = _pick_valid_sha256(item)
            if not clean_hash:
                continue

            filename = str(item.get("filename") or item.get("name") or "")
            rel_path = str(item.get("relative_path") or f"{record_id}/{filename}")
            dedup_key = (record_id, rel_path, clean_hash)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            leaves.append({
                "record_id": record_id,
                "filename": filename,
                "artifact_type": "EVIDENCE",
                "relative_path": rel_path,
                "artifact_path": rel_path,
                "artifact_sha256": clean_hash,
                "leaf_hash": hash_leaf(clean_hash).hex(),
            })

    # Incluir el hash del HTML fuente si está declarado en el manifiesto
    source_html_hash = manifest_data.get("source_html_sha256")
    if isinstance(source_html_hash, str) and HEX64_RE.match(source_html_hash.strip()):
        clean_html_hash = source_html_hash.strip().lower()
        inputs_info = manifest_data.get("inputs") if isinstance(manifest_data.get("inputs"), dict) else {}
        source_html_path = inputs_info.get("source_html")
        html_name = Path(source_html_path).name if isinstance(source_html_path, str) else str(inputs_info.get("index_filename") or "index.html")
        leaves.append({
            "record_id": "__SOURCE_HTML__",
            "artifact_type": "SOURCE_HTML",
            "filename": html_name,
            "relative_path": html_name,
            "artifact_path": html_name,
            "artifact_sha256": clean_html_hash,
            "leaf_hash": hash_leaf(clean_html_hash).hex(),
        })

    # Incluir el hash del propio archivo manifest_*.json como hoja de cierre documental
    if include_manifest_hash:
        manifest_digest = sha256_file(manifest_path).lower()
        leaves.append({
            "record_id": "__MANIFEST_DOCUMENT__",
            "artifact_type": "MANIFEST",
            "filename": manifest_path.name,
            "relative_path": manifest_path.name,
            "artifact_path": None,
            "artifact_sha256": manifest_digest,
            "leaf_hash": hash_leaf(manifest_digest).hex(),
        })

    if not leaves:
        raise ValueError("No se encontraron huellas SHA-256 válidas en el manifiesto proporcionado.")

    # Ordenación lexicográfica determinista por (record_id, relative_path, artifact_sha256)
    leaves.sort(key=lambda x: (x["record_id"], x["relative_path"], x["artifact_sha256"]))
    for idx, entry in enumerate(leaves):
        entry["leaf_index"] = idx

    return leaves


# ==============================================================================
# CONSTRUCCIÓN DEL ÁRBOL DE MERKLE Y RUTAS DE INCLUSIÓN
# ==============================================================================
def build_merkle_tree(leaves: list[dict[str, Any]]) -> tuple[str, list[list[str]], list[dict[str, Any]]]:
    """Construye los niveles del árbol y genera las rutas de auditoría para cada hoja."""
    current_level: list[bytes] = [bytes.fromhex(item["leaf_hash"]) for item in leaves]
    levels_hex: list[list[str]] = [[node.hex() for node in current_level]]

    tracked_indices = list(range(len(leaves)))
    proofs: list[list[dict[str, str]]] = [[] for _ in leaves]

    while len(current_level) > 1:
        if len(current_level) % 2 == 1:
            current_level.append(current_level[-1])

        next_level: list[bytes] = []
        for i in range(0, len(current_level), 2):
            left_node = current_level[i]
            right_node = current_level[i + 1]
            parent_node = hash_internal(left_node, right_node)
            next_level.append(parent_node)

        for leaf_pos, idx_in_level in enumerate(tracked_indices):
            is_right_child = (idx_in_level % 2 == 1)
            sibling_idx = idx_in_level - 1 if is_right_child else idx_in_level + 1
            sibling_hash = current_level[sibling_idx].hex()
            sibling_position = "left" if is_right_child else "right"

            proofs[leaf_pos].append({
                "position": sibling_position,
                "hash": sibling_hash,
            })
            tracked_indices[leaf_pos] = idx_in_level // 2

        current_level = next_level
        levels_hex.append([node.hex() for node in current_level])

    merkle_root = current_level[0].hex()

    enriched_entries: list[dict[str, Any]] = []
    for leaf, proof_steps in zip(leaves, proofs):
        entry = dict(leaf)
        entry["merkle_proof"] = proof_steps
        enriched_entries.append(entry)

    return merkle_root, levels_hex, enriched_entries


def verify_single_proof(
    artifact_sha256: str,
    merkle_proof: list[dict[str, str]],
    expected_root: str,
) -> bool:
    """Verifica matemáticamente una prueba de inclusión individual contra la raíz."""
    current = hash_leaf(artifact_sha256.strip().lower())
    for step in merkle_proof:
        pos = step.get("position")
        sibling_hex = step.get("hash", "")
        if not HEX64_RE.match(sibling_hex):
            return False
        sibling = bytes.fromhex(sibling_hex)
        if pos == "left":
            current = hash_internal(sibling, current)
        elif pos == "right":
            current = hash_internal(current, sibling)
        else:
            return False
    return current.hex() == expected_root.strip().lower()


# ==============================================================================
# GENERACIÓN Y VERIFICACIÓN DE RECIBOS JSON
# ==============================================================================
def generate_merkle_bundle(
    manifest_path: Path,
    output_dir: Path,
    include_manifest_hash: bool = True,
) -> Path:
    """Genera el archivo JSON con la raíz de Merkle y todas las pruebas de inclusión."""
    if not manifest_path.exists() or not manifest_path.is_file():
        raise FileNotFoundError(f"No se encontró el archivo manifiesto: {manifest_path}")

    manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
    leaves = _extract_leaves_from_manifest(
        manifest_data,
        manifest_path,
        include_manifest_hash=include_manifest_hash,
    )
    merkle_root, levels_hex, entries_with_proofs = build_merkle_tree(leaves)

    records_index: dict[str, list[int]] = {}
    for item in entries_with_proofs:
        rec_id = item["record_id"]
        records_index.setdefault(rec_id, []).append(item["leaf_index"])

    run_stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    run_id = str(uuid.uuid4())
    audit_id = manifest_data.get("audit_id") or manifest_data.get("run_id") or run_id[:8]

    if not re.fullmatch(r"[a-zA-Z0-9_.-]+", str(audit_id)):
        raise ValueError("Identificador de ejecución inseguro")
    bundle = {
        "schema": SCHEMA_VERSION,
        "project": PROJECT_NAME,
        "brand": BRAND_NAME,
        "author": AUTHOR_NAME,
        "program_version": PROGRAM_VERSION,
        "hash_algorithm": "SHA-256 (RFC 6962 domain-separated: 0x00 leaf / 0x01 node)",
        "generated_utc": utc_now(),
        "run_id": run_id,
        "source_manifest": {
            "filename": manifest_path.name,
            "schema": manifest_data.get("schema"),
            "audit_id": audit_id,
            "manifest_sha256": sha256_file(manifest_path),
            "source_html_sha256": manifest_data.get("source_html_sha256"),
        },
        "merkle_root": merkle_root,
        "leaf_count": len(entries_with_proofs),
        "tree_depth": len(levels_hex) - 1,
        "records_index": records_index,
        "entries": entries_with_proofs,
        "tree_levels": levels_hex,
        "scope_note": (
            "La raíz de Merkle compromete criptográficamente el conjunto cerrado de huellas "
            "SHA-256 del manifiesto origen. Apta para anclaje en OpenTimestamps (.ots) o blockchain."
        ),
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    out_file = output_dir / f"merkle_tree_{audit_id}_{run_stamp}.json"
    with out_file.open("x", encoding="utf-8", newline="\n") as stream:
        json.dump(bundle, stream, ensure_ascii=False, indent=2)
        stream.write("\n")

    return out_file


def _source_artifact_path(manifest_data: dict[str, Any], manifest_path: Path, item: dict[str, Any]) -> Path:
    raw_path = item.get("artifact_path")
    if not raw_path:
        raw_path = item.get("filename") if manifest_data.get("schema") in RECORD_SCHEMAS else item.get("relative_path")
    if not isinstance(raw_path, str) or not raw_path or "\\" in raw_path:
        raise ValueError("La entrada Merkle no declara una ruta de archivo verificable.")
    relative = PurePosixPath(raw_path)
    if relative.is_absolute() or any(part in {"", ".", ".."} for part in raw_path.split("/")):
        raise ValueError("La ruta del archivo Merkle escapa del expediente.")
    root = manifest_path.parent
    if manifest_data.get("schema") not in RECORD_SCHEMAS:
        source_html = (manifest_data.get("inputs") or {}).get("source_html")
        if isinstance(source_html, str):
            root = Path(source_html).parent
        elif root.name == "json":
            root = root.parent
    return root / relative


def _check_legacy_ingesta(data, manifest, leaves, originals_root):
    # Older trees did not encode location in the leaves. Check the entire
    # manifest inventory (including identical pairs) against explicit roots.
    available = set()
    for artifact in data["artifacts"]:
        rel = artifact["relative_path"]
        portable.records._canonical_artifact_reference(rel)
        location = artifact["location"]
        if location == "original_input":
            if originals_root is None:
                raise ValueError("La ingesta histórica requiere --originals-root")
            base = originals_root
        elif location == "run_output":
            base = manifest.parent
        else:
            raise ValueError("Ubicación histórica desconocida")
        digest = portable.fingerprint(base / rel)[0]
        if digest != artifact["sha256"]:
            raise ValueError(f"Hash histórico incorrecto: {location}/{rel}")
        available.add((rel, digest))
    if available != {(i["relative_path"], i["artifact_sha256"]) for i in leaves}:
        raise ValueError("El inventario histórico no corresponde a las hojas")


def verify_merkle_bundle(
    bundle_path: Path,
    record_id_filter: str | None = None,
    source_manifest_path: Path | None = None,
    *, originals_root: Path | None = None, _staging_root: Path | None = None,
) -> tuple[bool, int, int]:
    """Audita un archivo merkle_tree_*.json verificando todas o parte de sus pruebas."""
    if not bundle_path.exists() or not bundle_path.is_file():
        raise FileNotFoundError(f"No se encontró el recibo Merkle: {bundle_path}")

    bundle = portable.read_json(bundle_path)
    expected_root = bundle.get("merkle_root", "")
    entries = bundle.get("entries", [])

    if not HEX64_RE.match(expected_root) or not isinstance(entries, list) or not entries:
        raise ValueError("Estructura inválida o raíz de Merkle ausente en el recibo.")

    checked = 0
    passed = 0
    for item in entries:
        if record_id_filter and item.get("record_id") != record_id_filter:
            continue
        checked += 1
        ok = verify_single_proof(
            artifact_sha256=item.get("artifact_sha256", ""),
            merkle_proof=item.get("merkle_proof", []),
            expected_root=expected_root,
        )
        if ok:
            passed += 1

    if source_manifest_path is not None:
        source_manifest_path = Path(source_manifest_path)
        source_meta = bundle.get("source_manifest") or {}
        if sha256_file(source_manifest_path).lower() != str(source_meta.get("manifest_sha256", "")).lower():
            raise ValueError("El manifiesto fuente cambió desde la generación del bundle Merkle.")
        source_data = portable.read_json(source_manifest_path)
        if source_data.get("schema") == portable.SCHEMA:
            leaves = _extract_leaves_from_manifest(source_data, source_manifest_path)
            root, levels, expected = build_merkle_tree(leaves)
            index = {}
            for entry in expected:
                index.setdefault(entry["record_id"], []).append(entry["leaf_index"])
            if (root != expected_root or entries != expected or levels != bundle.get("tree_levels")
                    or len(entries) != bundle.get("leaf_count") or not checked or index != bundle.get("records_index")
                    or bundle.get("tree_depth") != len(levels) - 1 or source_meta.get("schema") != portable.SCHEMA
                    or source_meta.get("audit_id") != source_data["run_id"]
                    or source_meta.get("filename") != portable.MANIFEST):
                raise ValueError("Árbol, rutas o cobertura Merkle incoherentes")
            portable.verify_inventory(_staging_root or source_manifest_path.parent, source_data)
            return checked == passed, passed, checked
        source_leaves = _extract_leaves_from_manifest(source_data, source_manifest_path, include_manifest_hash=False)
        bundle_leaves = [entry for entry in entries if entry.get("artifact_type") != "MANIFEST"]

        def leaf_identity(item: dict[str, Any]) -> tuple[str, str, str, str, str, str]:
            return (
                str(item.get("record_id", "")), str(item.get("capture_id", "")),
                str(item.get("artifact_type", "EVIDENCE")), str(item.get("relative_path", "")),
                str(item.get("artifact_sha256", "")).lower(),
                str(item.get("artifact_path") or (
                    item.get("filename") if source_data.get("schema") in RECORD_SCHEMAS else item.get("relative_path")
                ) or ""),
            )

        if sorted(map(leaf_identity, source_leaves)) != sorted(map(leaf_identity, bundle_leaves)):
            raise ValueError("Las hojas de archivos del bundle no corresponden al manifiesto fuente.")
        if source_data.get("application") == "GigaVeritas Ingesta":
            _check_legacy_ingesta(source_data, source_manifest_path, source_leaves, originals_root)
        else:
            for item in source_leaves:
                source_path = _source_artifact_path(source_data, source_manifest_path, item)
                if portable.fingerprint(source_path)[0] != item["artifact_sha256"].lower():
                    raise ValueError(f"SHA-256 incorrecto: {item.get('relative_path')}")

    if checked == 0:
        raise ValueError(f"No se encontraron entradas para el filtro record_id='{record_id_filter}'.")

    return (checked == passed), passed, checked


# ==============================================================================
# PUNTO DE ENTRADA CLI
# ==============================================================================
def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=f"{PROJECT_NAME} ({BRAND_NAME}) — {PROGRAM_VERSION}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    build_p = subparsers.add_parser("build", help="Genera raíz de Merkle y pruebas desde manifest_*.json")
    build_p.add_argument("--manifest", type=Path, required=True, help="Ruta al archivo manifest_*.json")
    build_p.add_argument(
        "--output", type=Path, default=DEFAULT_RESULTS_DIR / "Merkle",
        help="Directorio de salida para el JSON Merkle (por defecto: ~/GigaVeritas/Results/Merkle).",
    )
    build_p.add_argument(
        "--exclude-manifest-hash",
        action="store_true",
        help="No incluir el hash del propio archivo manifest_*.json como hoja",
    )

    ver_p = subparsers.add_parser("verify", help="Verifica inclusion Merkle y, opcionalmente, los archivos fuente")
    ver_p.add_argument("--bundle", type=Path, required=True, help="Ruta al archivo merkle_tree_*.json")
    ver_p.add_argument("--originals-root", type=Path, help="Raíz explícita de originales para Ingesta histórica")
    ver_p.add_argument("--record-id", default=None, help="Filtrar verificación por un record_id concreto")
    ver_p.add_argument(
        "--source-manifest", type=Path, default=None,
        help="Manifiesto fuente para volver a verificar los archivos que comprometió el árbol.",
    )

    args = parser.parse_args(argv)

    try:
        if args.command == "build":
            out_path = generate_merkle_bundle(
                manifest_path=args.manifest,
                output_dir=args.output,
                include_manifest_hash=not args.exclude_manifest_hash,
            )
            data = json.loads(out_path.read_text(encoding="utf-8"))
            print(f"[DONE] Árbol de Merkle generado: {out_path}")
            print(f"[ROOT] Merkle Root (SHA-256)   : {data['merkle_root']}")
            print(f"[INFO] Hojas comprometidas     : {data['leaf_count']} (profundidad={data['tree_depth']})")
            return 0

        if args.command == "verify":
            all_ok, passed, checked = verify_merkle_bundle(
                args.bundle, record_id_filter=args.record_id, source_manifest_path=args.source_manifest, originals_root=args.originals_root
            )
            status = ("VALID" if args.source_manifest else "PROOFS_VALID_SOURCE_NOT_RECHECKED") if all_ok else "FAILED"
            print(f"[{status}] Pruebas verificadas: {passed}/{checked}")
            return 0 if all_ok else 2

        return 1
    except Exception as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
