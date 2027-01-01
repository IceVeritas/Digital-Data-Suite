#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""IceVeritas Merkle Tree V1.0.2 (EML-03A).
Autor original: Atanas Atanasov (IceVeritas / icedux.com).
Perfil histórico v1. Los prefijos de dominio no implican conformidad integral
con RFC 6962. Se duplica el último nodo de cada nivel impar de tamaño > 1.
La inclusión individual no certifica el conjunto, su origen ni su antigüedad.
"""

from __future__ import annotations

import argparse
import os
import tempfile

import forensic_core as fc
import hashlib
import json
import re
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# ==============================================================================
# CONSTANTES Y METADATOS DEL MÓDULO
# ==============================================================================
PROJECT_NAME = "GigaVeritas-Digital-Evidence-Framework"
BRAND_NAME = "IceVeritas"
AUTHOR_NAME = "Atanas Atanasov"
PROGRAM_VERSION = "Merkle Tree V1.0.2"
LEGACY = "Merkle Tree V1.0.1"
ALGORITHM = "SHA-256 (RFC 6962 domain-separated: 0x00 leaf / 0x01 node)"
MANIFEST_SCHEMA = "iceveritas.manifest/2.0"
DOC = "__MANIFEST_DOCUMENT__"
HTML = "__SOURCE_HTML__"
SCHEMA_VERSION = "iceveritas.merkle_tree.v1"

LEAF_PREFIX = b"\x00"   # Separador de dominio RFC 6962 para nodos hoja
NODE_PREFIX = b"\x01"   # Separador de dominio RFC 6962 para nodos internos
HEX64_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)


# ==============================================================================
# UTILIDADES CRIPTOGRÁFICAS (BIBLIOTECA ESTÁNDAR)
# ==============================================================================
def utc_now() -> str:
    """Devuelve marca temporal UTC ISO-8601 con sufijo Z."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_bytes(data: bytes) -> bytes:
    """Calcula el resumen SHA-256 en bytes crudos (32 bytes)."""
    return hashlib.sha256(data).digest()


def sha256_file(filepath: Path) -> str:
    """Calcula el resumen SHA-256 hexadecimal de un archivo local por bloques."""
    hasher = hashlib.sha256()
    with fc.eml_reader(filepath) as stream:
        while True:
            chunk = stream.read(1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def hash_leaf(raw_sha256_hex: str) -> bytes:
    """Calcula el hash de nodo hoja con prefijo 0x00: SHA256(0x00 || digest)."""
    if not HEX64_RE.fullmatch(raw_sha256_hex):
        raise ValueError(f"Hash SHA-256 inválido para hoja Merkle: '{raw_sha256_hex}'")
    digest_bytes = bytes.fromhex(raw_sha256_hex)
    return sha256_bytes(LEAF_PREFIX + digest_bytes)


def hash_internal(left: bytes, right: bytes) -> bytes:
    """Calcula el hash de nodo interno con prefijo 0x01: SHA256(0x01 || left || right)."""
    return sha256_bytes(NODE_PREFIX + left + right)


def _pick_valid_sha256(obj: dict[str, Any]) -> str | None:
    """Extrae un hash SHA-256 válido desde un diccionario de evidencia o sub-bloques."""
    direct_keys = ("sha256", "solo_sha256", "timestamp_sha256", "hash", "digest")
    values = set()
    for block in (obj, obj.get("solo_lectura"), obj.get("time_stamp"), obj.get("hash_info")):
        if isinstance(block, dict):
            for key in direct_keys:
                if block.get(key) is not None:
                    values.add(digest(block[key]))
    check(len(values) <= 1, "Huellas contradictorias para una evidencia")
    return next(iter(values), None)


def _collect_record_items(rec: dict[str, Any]) -> list[dict[str, Any]]:
    """Obtiene la lista normalizada de archivos de un registro en manifest/2.0."""
    def items(group):
        check(isinstance(group, list) and all(type(x) is dict for x in group),
              "Colección de evidencias mal formada")
        return group

    collected: list[dict[str, Any]] = []

    # 1. Revisar rec["evidences"] (puede ser list o dict en manifest/2.0)
    ev = rec.get("evidences")
    check(ev is None or isinstance(ev, (list, dict)), "Evidencias inválidas")
    if isinstance(ev, list):
        collected.extend(items(ev))
    elif isinstance(ev, dict):
        for key, val in ev.items():
            if isinstance(val, list):
                collected.extend(items(val))
            elif isinstance(val, dict):
                entry = dict(val)
                entry.setdefault("filename", str(key))
                collected.append(entry)
            else:
                raise Invalid("Referencia sin evidencia")

    # 2. Si no se extrajeron items con hash directo, acudir a source_records
    has_hashes = any(_pick_valid_sha256(x) is not None for x in collected)
    if not has_hashes:
        collected = []
        src = rec.get("source_records")
        if isinstance(src, dict):
            sl = src.get("solo_lectura")
            if isinstance(sl, dict) and isinstance(sl.get("evidences"), list):
                collected.extend(items(sl["evidences"]))
            if not collected:
                ts = src.get("time_stamp")
                if isinstance(ts, dict) and isinstance(ts.get("artifacts"), list):
                    collected.extend(items(ts["artifacts"]))

    check(collected, "Registro sin evidencias verificables")
    return collected


# ==============================================================================
# EXTRACCIÓN DETERMINISTA DE HOJAS DESDE MANIFEST JSON
# ==============================================================================
def _extract_leaves_from_manifest(
    manifest_data: dict[str, Any],
    manifest_path: Path,
    include_manifest_hash: bool = True,
    manifest_digest: str | None = None,
) -> list[dict[str, Any]]:
    """Extrae y ordena de forma determinista las hojas SHA-256 desde manifest_*.json."""
    leaves: list[dict[str, Any]] = []
    check(manifest_data.get("schema") == MANIFEST_SCHEMA, "Perfil de manifiesto no admitido")
    seen_keys, ids = set(), set()
    records = manifest_data.get("records")
    check(type(records) is list, "Falta la lista de registros")
    for rec in records:
        check(type(rec) is dict, "Registro inválido")
        record_id = label(rec.get("record_id") or rec.get("id"))
        check(record_id not in ids and record_id not in (DOC, HTML, "UNKNOWN_ID"),
              "Registro duplicado o reservado")
        ids.add(record_id)
        items = _collect_record_items(rec)

        for item in items:
            clean_hash = _pick_valid_sha256(item)
            check(clean_hash, "Falta una huella de evidencia")
            filename = item.get("filename") or item.get("name") or ""
            check(type(filename) is str and (filename or item.get("relative_path")),
                  "Falta la referencia de la evidencia")
            rel_path = label(item.get("relative_path") or f"{record_id}/{filename}")
            key = (record_id, rel_path)
            check(key not in seen_keys, "Referencia de evidencia duplicada")
            seen_keys.add(key)

            leaves.append({
                "record_id": record_id,
                "filename": filename,
                "relative_path": rel_path,
                "artifact_sha256": clean_hash,
                "leaf_hash": hash_leaf(clean_hash).hex(),
            })

    # Incluir el hash del HTML fuente si está declarado en el manifiesto
    source_html_hash = manifest_data.get("source_html_sha256")
    if source_html_hash is not None:
        clean_html_hash = digest(source_html_hash)
        inputs_info = manifest_data.get("inputs", {})
        check(type(inputs_info) is dict, "Entradas documentales incorrectas")
        html_name = label(inputs_info.get("index_filename") or "index.html")
        leaves.append({
            "record_id": "__SOURCE_HTML__",
            "filename": html_name,
            "relative_path": html_name,
            "artifact_sha256": clean_html_hash,
            "leaf_hash": hash_leaf(clean_html_hash).hex(),
        })

    # Incluir el hash del propio archivo manifest_*.json como hoja de cierre documental
    if include_manifest_hash:
        if manifest_digest is None:
            snapshot, manifest_digest = load(manifest_path)
            equal(snapshot, manifest_data, "El manifiesto ha cambiado")
        leaves.append({
            "record_id": "__MANIFEST_DOCUMENT__",
            "filename": manifest_path.name,
            "relative_path": manifest_path.name,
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
    check(leaves, "No se admiten árboles vacíos")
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
    if (type(artifact_sha256) is not str or not HEX64_RE.fullmatch(artifact_sha256)
            or type(expected_root) is not str or not HEX64_RE.fullmatch(expected_root)
            or type(merkle_proof) is not list):
        return False
    current = hash_leaf(artifact_sha256.lower())
    for step in merkle_proof:
        if type(step) is not dict or set(step) != {"position", "hash"} or type(step["hash"]) is not str:
            return False
        pos = step.get("position")
        sibling_hex = step.get("hash", "")
        if not HEX64_RE.fullmatch(sibling_hex):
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
    manifest_path = fc.eml_file(manifest_path)
    output_dir = fc.eml_path(output_dir)
    manifest_data, manifest_digest = load(manifest_path)
    leaves = _extract_leaves_from_manifest(manifest_data, manifest_path, include_manifest_hash, manifest_digest)
    merkle_root, levels_hex, entries_with_proofs = build_merkle_tree(leaves)

    records_index: dict[str, list[int]] = {}
    for item in entries_with_proofs:
        rec_id = item["record_id"]
        records_index.setdefault(rec_id, []).append(item["leaf_index"])

    # Una sola lectura del reloj. La cabecera v1 conserva la precisión de segundos.
    run_stamp = fc.run_stamp()
    generated_utc = datetime.strptime(run_stamp, "%Y%m%dT%H%M%S%fZ").strftime("%Y-%m-%dT%H:%M:%SZ")
    run_id = str(uuid.uuid4())
    audit_id = manifest_data.get("audit_id") or manifest_data.get("run_id") or run_id[:8]

    check(type(audit_id) is str and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,95}", audit_id)
          and ".." not in audit_id, "Referencia de salida insegura")
    bundle = {
        "schema": SCHEMA_VERSION,
        "project": PROJECT_NAME,
        "brand": BRAND_NAME,
        "author": AUTHOR_NAME,
        "program_version": PROGRAM_VERSION,
        "hash_algorithm": ALGORITHM,
        "generated_utc": generated_utc,
        "run_id": run_id,
        "source_manifest": {
            "filename": manifest_path.name,
            "schema": manifest_data.get("schema"),
            "audit_id": audit_id,
            "manifest_sha256": manifest_digest,
            "source_html_sha256": manifest_data.get("source_html_sha256"),
        },
        "merkle_root": merkle_root,
        "leaf_count": len(entries_with_proofs),
        "tree_depth": len(levels_hex) - 1,
        "records_index": records_index,
        "entries": entries_with_proofs,
        "tree_levels": levels_hex,
        "scope_note": ("Perfil v1 de huellas ordenadas. Último nodo duplicado en niveles impares. "
                       "La raíz por sí sola no determina la cardinalidad ni la identidad documental."),
    }
    structure(bundle)
    output_dir.mkdir(parents=True, exist_ok=True)
    folder = fc.eml_directory(output_dir)
    dest = fc.eml_path(folder / f"merkle_tree_{audit_id}_{run_stamp}_{run_id}.json", folder)
    check(dest != manifest_path and not dest.exists(), "Destino ocupado o coincidente con la entrada")
    payload = (json.dumps(bundle, ensure_ascii=False, indent=2) + "\n").encode()
    parent = folder.stat()
    with tempfile.NamedTemporaryFile(dir=folder, delete=False) as stream:
        temp = Path(stream.name)
        identity = os.fstat(stream.fileno())
        try:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            check(os.path.samestat(parent, fc.eml_directory(folder).stat())
                  and os.path.samestat(identity, fc.eml_file(temp, folder).stat()),
                  "El destino cambió durante la escritura")
            fc.eml_path(dest, folder)
            # La exclusión efectiva se decide aquí, incluso si dos productores
            # superaron a la vez la comprobación previa del destino.
            try:
                if os.name == "nt":
                    os.rename(temp, dest)  # En Windows falla si ya existe.
                else:
                    os.link(temp, dest)  # Creación exclusiva en el mismo sistema de archivos.
            except FileExistsError as exc:
                raise Invalid("Destino ocupado durante la publicación del recibo") from exc
        finally:
            stream.close()
            try:
                if (os.path.samestat(parent, fc.eml_directory(folder).stat())
                        and os.path.samestat(identity, temp.lstat())):
                    temp.unlink()
            except FileNotFoundError:
                pass
    return dest


class Invalid(ValueError):
    """Contradicción comprobada o formato inválido."""


class Unavailable(ValueError):
    """El perfil no aporta datos suficientes para esta comprobación."""


def check(ok, message):
    if not ok:
        raise Invalid(message)


def digest(value):
    check(type(value) is str and HEX64_RE.fullmatch(value), "SHA-256 inválido")
    return value.lower()


def label(value):
    check(type(value) is str and value.strip() and not re.search(r"[\x00-\x1f\x7f]", value),
          "Identificador o referencia no válidos")
    return value


def load(path):
    def unique(pairs):
        obj = {}
        for k, v in pairs:
            check(k not in obj, "Clave JSON duplicada")
            obj[k] = v
        return obj

    def reject(_):
        raise Invalid("Constante JSON no válida")

    data = fc.eml_bytes(path)
    obj = json.loads(data.decode("utf-8-sig"), object_pairs_hook=unique, parse_constant=reject)
    check(type(obj) is dict, "Se esperaba un objeto JSON")
    return obj, hashlib.sha256(data).hexdigest()


def fields(obj, keys):
    check(type(obj) is dict and set(obj) == set(keys.split()), "Campos ausentes o adicionales")


def index_for(entries):
    index = {}
    for i, e in enumerate(entries):
        index.setdefault(e["record_id"], []).append(i)
    return index


def equal(actual, expected, message):
    # La igualdad normal de Python considera iguales True, 1 y 1.0.
    check(json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True), message)


def structure(b):
    fields(b, "schema project brand author program_version hash_algorithm generated_utc run_id "
              "source_manifest merkle_root leaf_count tree_depth records_index entries tree_levels scope_note")
    check(b["schema"] == SCHEMA_VERSION and b["program_version"] in (PROGRAM_VERSION, LEGACY),
          "Perfil o versión no admitidos")
    check((b["project"], b["brand"], b["author"]) == (PROJECT_NAME, BRAND_NAME, AUTHOR_NAME)
          and b["hash_algorithm"] == ALGORITHM, "Cabecera contradictoria")
    label(b["scope_note"])
    stamp = datetime.strptime(label(b["generated_utc"]), "%Y-%m-%dT%H:%M:%SZ")
    check(stamp.strftime("%Y-%m-%dT%H:%M:%SZ") == b["generated_utc"], "Fecha UTC inválida")
    uid = uuid.UUID(label(b["run_id"]))
    check(str(uid) == b["run_id"] and uid.version == 4, "run_id inválido")
    src = b["source_manifest"]
    fields(src, "filename schema audit_id manifest_sha256 source_html_sha256")
    label(src["filename"])
    label(src["audit_id"])
    check(src["schema"] == MANIFEST_SCHEMA or
          (src["schema"] is None and b["program_version"] == LEGACY), "Esquema de origen desconocido")
    manifest_hash = digest(src["manifest_sha256"])
    html_hash = src["source_html_sha256"]
    if html_hash is not None:
        html_hash = digest(html_hash)
    entries = b["entries"]
    check(type(entries) is list and entries, "Se requiere un árbol no vacío")
    equal(b["leaf_count"], len(entries), "Cardinalidad incorrecta")
    seen, order, leaves, extras = set(), [], [], set()
    for i, entry in enumerate(entries):
        fields(entry, "record_id filename relative_path artifact_sha256 leaf_hash leaf_index merkle_proof")
        rid = label(entry["record_id"])
        path = label(entry["relative_path"])
        name = entry["filename"]
        check(type(name) is str, "Nombre de archivo inválido")
        if name:
            label(name)
        key = (rid, path)
        check(key not in seen, "Referencia repetida")
        seen.add(key)
        h = digest(entry["artifact_sha256"])
        order.append((rid, path, h))
        equal(entry["leaf_index"], i, "Índice incorrecto")
        leaf = hashlib.sha256(b"\x00" + bytes.fromhex(h)).digest()
        check(entry["leaf_hash"] == leaf.hex(), "Hash de hoja incorrecto")
        leaves.append(leaf)
        if rid in (DOC, HTML):
            check(rid not in extras and path == name, "Hoja documental inválida")
            extras.add(rid)
            if rid == DOC:
                check(name == src["filename"] and h == manifest_hash, "Hoja del manifiesto contradictoria")
            else:
                check(h == html_hash, "Hoja HTML contradictoria")
    check((HTML in extras) == (html_hash is not None), "Cobertura HTML incorrecta")
    check(order == sorted(order), "Orden de hojas incorrecto")
    equal(b["records_index"], index_for(entries), "Índice de registros incorrecto")

    # Reconstrucción independiente del productor. No conservar el relleno en tree_levels.
    levels = [leaves]
    while len(levels[-1]) > 1:
        row = levels[-1]
        levels.append([hashlib.sha256(b"\x01" + left + right).digest()
                       for left, right in zip(row[::2], row[1::2] + row[-1:])])
    equal(b["tree_depth"], len(levels)-1, "Profundidad incorrecta")
    equal(b["tree_levels"], [[v.hex() for v in level] for level in levels], "Niveles incorrectos")
    root = levels[-1][0].hex()
    check(b["merkle_root"] == root, "Raíz interna incorrecta")
    for pos, entry in enumerate(entries):
        proof = []
        for layer in levels[:-1]:
            sibling = min(pos ^ 1, len(layer)-1)
            proof.append({"position": "left" if pos % 2 else "right", "hash": layer[sibling].hex()})
            pos //= 2
        equal(entry["merkle_proof"], proof, "Prueba incompatible con la posición de hoja")
    return root, DOC in extras


def correspondence(b, path, included):
    manifest, actual = load(path)
    src = b["source_manifest"]
    check(actual == src["manifest_sha256"], "El manifiesto no coincide byte a byte")
    if manifest.get("schema") is None and src["schema"] is None:
        raise Unavailable("El manifiesto antiguo no declara el perfil de extracción")
    check(manifest.get("schema") == src["schema"] and path.name == src["filename"],
          "Nombre o esquema del manifiesto discrepante")
    audit = manifest.get("audit_id") or manifest.get("run_id") or b["run_id"][:8]
    check(audit == src["audit_id"] and manifest.get("source_html_sha256") == src["source_html_sha256"],
          "Metadatos del manifiesto contradictorios")
    leaves = _extract_leaves_from_manifest(manifest, path, included, actual)
    equal([{k: v for k, v in e.items() if k != "merkle_proof"} for e in b["entries"]],
          leaves, "Cobertura, multiplicidad o identidad distinta del manifiesto")


def verify_merkle_bundle(bundle_path: Path, record_id_filter: str | None = None, *,
                         manifest_path: Path | None = None, expected_root: str | None = None,
                         report=None) -> tuple[bool, int, int]:
    """Siempre validar el árbol entero. El filtro solo delimita el recuento individual."""
    emit = report or (lambda _: None)
    b, _ = load(bundle_path)
    root, included = structure(b)
    emit("[OK] Coherencia estructural completa. Hoja del manifiesto " +
         ("incluida" if included else "excluida"))
    if expected_root is not None:
        check(root == digest(expected_root), "La raíz externa no coincide")
        emit("[OK] Raíz externa contrastada")
    else:
        emit("[SIN COMPROBAR] Raíz externa no aportada")
    if manifest_path is not None:
        correspondence(b, manifest_path, included)
        emit("[OK] Correspondencia documental con el manifiesto")
    else:
        emit("[SIN COMPROBAR] Manifiesto no aportado")
    selected = [e for e in b["entries"] if record_id_filter is None or e["record_id"] == record_id_filter]
    check(selected, "Registro solicitado ausente")
    count = len(selected)
    passed = sum(verify_single_proof(e["artifact_sha256"], e["merkle_proof"], root) for e in selected)
    check(passed == count, "Falló una inclusión individual")
    emit(f"[OK] Inclusión individual {passed}/{count} respecto de {root}")
    emit("[ALCANCE] Sin cotejo físico de evidencias, autenticación, autoría ni acreditación temporal")
    return True, passed, count



def main() -> int:
    parser = argparse.ArgumentParser(
        description=f"{PROJECT_NAME} ({BRAND_NAME}) — {PROGRAM_VERSION}"
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    build_p = subparsers.add_parser("build", help="Genera raíz de Merkle y pruebas desde manifest_*.json")
    build_p.add_argument("--manifest", type=Path, required=True, help="Ruta al archivo manifest_*.json")
    build_p.add_argument("--output", type=Path, required=True, help="Directorio de salida para el JSON Merkle")
    build_p.add_argument(
        "--exclude-manifest-hash",
        action="store_true",
        help="No incluir el hash del propio archivo manifest_*.json como hoja",
    )

    ver_p = subparsers.add_parser("verify", help="Verifica las pruebas de inclusión de un merkle_tree_*.json")
    ver_p.add_argument("--bundle", type=Path, required=True, help="Ruta al archivo merkle_tree_*.json")
    ver_p.add_argument("--record-id", default=None, help="Filtrar el recuento individual, siempre verificar la estructura completa")

    ver_p.add_argument("--expected-root", help="Raíz SHA-256 externa de confianza")
    ver_p.add_argument("--manifest", type=Path, help="Manifiesto original para cotejo documental")
    args = parser.parse_args()

    try:
        if args.command == "build":
            out_path = generate_merkle_bundle(
                manifest_path=args.manifest,
                output_dir=args.output,
                include_manifest_hash=not args.exclude_manifest_hash,
            )
            data, _ = load(out_path)
            print(f"[DONE] Árbol de Merkle generado: {out_path}")
            print(f"[ROOT] Merkle Root (SHA-256)   : {data['merkle_root']}")
            print(f"[INFO] Hojas comprometidas     : {data['leaf_count']} (profundidad={data['tree_depth']})")
            return 0

        if args.command == "verify":
            verify_merkle_bundle(args.bundle, args.record_id, manifest_path=args.manifest,
                                 expected_root=args.expected_root, report=print)
            return 0
        return 1
    except Unavailable as exc:
        print(f"[NO REALIZABLE] {exc}", file=sys.stderr)
        return 3
    except (ValueError, KeyError, TypeError) as exc:
        print(f"[RECHAZADO] {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())