# Copyright (C) 2026 Atanas Atanasov (IceVeritas)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Incremental, restart-safe inventory for the Ingesta watcher."""
from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path

from PIL import Image

from iv_browser import INGESTA_NAME, manifest_signing as records

import forensic_core as fc

from modulos.file_lock import file_lock
from modulos.ingesta_diagnostics import Issue
from modulos.provenance import _verify_chained_jsonl_unlocked

SCHEMA = "iceveritas.almaz.ingesta.v1"
CAPTURE_FIELDS = {
    "iceveritas.record_manifest.v1": ("png_file", "mhtml_file", "metadata_file"),
    "iceveritas.record_manifest.v2": ("png_file", "mhtml_file", "metadata_file", "txt_file"),
}
CAPTURE_ID_RE = re.compile(r"([A-Z0-9][A-Z0-9_-]*-CAP-\d{4})", re.IGNORECASE)
RECORD_ID_RE = re.compile(r"([A-Z0-9][A-Z0-9_-]*-\d{4})", re.IGNORECASE)
MANIFEST = "ingesta_manifest.json"
CUSTODY = "ingesta_custody_log.jsonl"
LOG = "ingesta_watcher.log"
RECEIPT = "ingesta_manifest.timestamp.json"
MEDIA = {".png", ".mkv"}


def fingerprint(path: Path, destination=None):
    """Stream without following links and detect replacement during the read."""
    fd, before = records._open_absolute_file(path)
    digest = hashlib.sha256()
    with os.fdopen(fd, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
            if destination is not None:
                destination.write(chunk)
        if not records._still_same_file(path, before) or stream.tell() != before.st_size:
            raise Issue("WAITING_FOR_STABILITY", "hash", path.name, "CHANGED_DURING_READ")
    return digest.hexdigest(), before.st_size


def read_json(path):
    return json.loads(records._read_stable_file(path)[0], object_pairs_hook=records._reject_duplicate_keys,
                      parse_constant=records._reject_nonfinite)


def source_root_key(path: Path) -> str:
    return hashlib.sha256(str(path.resolve()).encode("utf-8")).hexdigest()


def _record_capture_ids(path: Path, root: Path) -> tuple[str | None, str | None]:
    record_id = None
    capture_id = None
    for parent in (path.parent, *path.parents):
        if parent == root.parent:
            break
        manifest_path = parent / "manifest.json"
        if manifest_path.is_file():
            try:
                data = read_json(manifest_path)
                if data.get("schema") in CAPTURE_FIELDS:
                    record_id = str(data.get("record_id") or parent.name)
                    for capture in data.get("captures", []):
                        if path.name in {capture.get(key) for key in CAPTURE_FIELDS[data["schema"]]}:
                            capture_id = capture.get("capture_id")
                            break
                    break
            except (OSError, UnicodeError, json.JSONDecodeError):
                pass
        if parent == root:
            break
    match = CAPTURE_ID_RE.search(path.stem)
    if match:
        capture_id = capture_id or match.group(1).upper()
        record_id = record_id or capture_id.rsplit("-CAP-", 1)[0]
    if not record_id:
        try:
            parts = path.relative_to(root).parts[:-1]
        except ValueError:
            parts = path.parts[:-1]
        for part in parts:
            match = RECORD_ID_RE.search(part)
            if match:
                record_id = match.group(1).upper()
                break
    return record_id, capture_id


def select_or_create_run(base_dir: Path, watch_root: Path, resume_run: str | None = None) -> tuple[Path, str]:
    """An explicit resume must never fall back to another run or create one."""
    if resume_run is not None:
        if not re.fullmatch(r"[0-9]{8}T[0-9]{6}Z_[a-f0-9]{8}", resume_run):
            raise ValueError("Identificador de reanudación inválido")
        root = base_dir / resume_run
        doc = read_json(root / MANIFEST)
        if (doc.get("schema") != SCHEMA or doc.get("manifest_status") != "IN_PROGRESS"
                or doc.get("run_id") != resume_run or doc.get("audit_id") != resume_run
                or doc.get("configuration", {}).get("source_root_sha256") != source_root_key(watch_root)):
            raise ValueError("RECOVERY_REQUIRED: ejecución cerrada, incompatible o de otra entrada")
        return root, resume_run
    base_dir.mkdir(parents=True, exist_ok=True)
    key = source_root_key(watch_root)
    with file_lock(base_dir / f".ingesta-runs-{key[:16]}.lock"):
        candidates = []
        for manifest_path in base_dir.glob("*/ingesta_manifest.json"):
            try:
                data = read_json(manifest_path)
            except (OSError, UnicodeError, json.JSONDecodeError):
                continue
            if (data.get("schema") != SCHEMA or data.get("audit_id") != manifest_path.parent.name
                    or manifest_path.parent.is_symlink()):
                continue
            config = data.get("configuration") or {}
            if data.get("manifest_status") == "IN_PROGRESS" and config.get("source_root_sha256") == key:
                candidates.append((data.get("generated_at_utc", ""), manifest_path.parent, data.get("audit_id")))
        if len(candidates) > 1:
            raise ValueError("RECOVERY_REQUIRED: varias ejecuciones pendientes. Especifique --resume-run")
        if candidates:
            _created, output_root, audit_id = max(candidates, key=lambda item: item[0])
            if audit_id:
                return output_root, str(audit_id)
        audit_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "_" + os.urandom(4).hex()
        output_root = base_dir / audit_id
        output_root.mkdir(parents=True, exist_ok=False)
        now = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
        initial = {
            "schema": SCHEMA,
            "application": INGESTA_NAME,
            "run_id": audit_id,
            "audit_id": audit_id,
            "generated_at_utc": now,
            "manifest_status": "IN_PROGRESS",
            "configuration": {"source_root_sha256": key},
            "summary": {},
            "artifact_count": 0,
            "artifacts": [],
            "relationships": [],
            "records": [],
        }
        manifest_path = output_root / "ingesta_manifest.json"
        with file_lock(output_root / ".ingesta_manifest.lock"):
            temporary = output_root / f".ingesta_manifest.{os.getpid()}.tmp"
            with temporary.open("x", encoding="utf-8", newline="\n") as stream:
                json.dump(initial, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, manifest_path)
        return output_root, audit_id


def local_path(location, relative):
    records._canonical_artifact_reference(relative)
    if location == "run" and relative == CUSTODY:
        return relative
    if location not in {"originals", "sealed", "derivatives", "logs"}:
        raise ValueError("Ubicación de inventario desconocida")
    return f"{location}/{relative}"


def files_below(folder):
    """Raise on inaccessible entries, special files and symlinks, including directories."""
    if folder.is_symlink() or not folder.is_dir():
        raise ValueError(f"Directorio inseguro: {folder.name}")
    for child in sorted(folder.iterdir()):
        if child.is_symlink():
            raise ValueError(f"Enlace no admitido: {child.name}")
        if child.is_dir():
            yield from files_below(child)
        elif child.is_file():
            yield child
        else:
            raise ValueError(f"Archivo especial: {child.name}")


def internal(path):
    name = path.name
    # Reserve CPython cache entries only in their standard directory. Files
    # named *.pyc, *.tmp or *.lock elsewhere may be acquired evidence.
    if path.parent.name == "__pycache__" and re.fullmatch(
            r".+\.cpython-\d+(?:\.opt-\d+)?\.pyc", name):
        return True
    if name == ".record_manifest.lock" and path.stat().st_size == 0:
        if (path.parent / "manifest.json").is_file():
            return True
        if RECORD_ID_RE.fullmatch(path.parent.name):
            raise Issue("WAITING_FOR_MANIFEST", "scan", path.parent.name + "/manifest.json", "RESERVED")
    if name.lower().endswith(".png.conversion.json.lock") and path.stat().st_size == 0:
        return path.with_name(name[:-len(".conversion.json.lock")]).is_file()
    if (path.parent / ".record_manifest.lock").is_file() and re.fullmatch(
            r"\.(?:(?:browser|almaz|manifest)-[a-z0-9_]{8}|manifest\.json\.p7s\.\d+\.[0-9a-f]{32})\.tmp", name):
        return True
    pdf_temp = re.fullmatch(r"\.(.+)\.[0-9a-f]{32}\.tmp\.pdf", name)
    status_temp = re.fullmatch(r"\.(.+\.png\.conversion\.json)\.\d+\.\d+\.tmp", name, re.I)
    if pdf_temp:
        return any(path.with_name(pdf_temp[1] + ext + ".conversion.json.lock").is_file()
                   for ext in (".png", ".PNG"))
    if status_temp:
        return path.with_name(status_temp[1] + ".lock").is_file()
    return False


def source_files(root, index=None, *, closing=False, guards=None):
    files = {}
    for path in files_below(root):
        if internal(path):
            if path.name.startswith(".manifest.json.p7s."):
                raise Issue("WAITING_FOR_SIGNATURE", "scan", path.relative_to(root), "SIGNATURE_IN_FLIGHT")
            if path.name.endswith(".lock"):
                # A read-only probe distinguishes an active writer from an idle lock file.
                fd, _ = records._open_absolute_file(path)
                try:
                    fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    if guards is not None:
                        guards.callback(os.close, fd)
                        fd = None
                except BlockingIOError as exc:
                    category = "WAITING_FOR_CONVERSION" if path.name.endswith(".conversion.json.lock") else "WAITING_FOR_STABILITY"
                    raise Issue(category, "scan", path.relative_to(root), "WRITER_ACTIVE") from exc
                finally:
                    if fd is not None:
                        os.close(fd)
            continue
        rel = path.relative_to(root).as_posix()
        records._canonical_artifact_reference(rel)
        files[rel] = path
    if index and not index.is_relative_to(root):
        if index.name in files:
            raise ValueError("Conflicto de nombres con el índice externo")
        files[index.name] = index
    return files


def snapshot(files):
    result = {}
    for rel, path in files.items():
        try:
            result[rel] = fingerprint(path)
        except FileNotFoundError as exc:
            raise Issue("WAITING_FOR_FILE", "hash", rel, "DISAPPEARED") from exc
        except Issue as exc:
            raise Issue(exc.status, "hash", rel, exc.reason) from exc
    return result


def plan(files, hashes, *, closing=True):
    """Reconstruct roles from native manifests and conversion records, even after transfer."""
    identities = {}
    required = set()
    conversions = {}
    native = {}
    for rel, path in files.items():
        if path.name != "manifest.json":
            continue
        try:
            raw = records._read_stable_file(path)[0]
            doc = records._parse_manifest(raw)
        except records.ManifestSigningError as exc:
            if "CHANGED" in str(exc) or "REPLACED" in str(exc):
                raise Issue("WAITING_FOR_STABILITY", "manifest", rel, "CHANGED_DURING_READ") from exc
            partial = "MANIFEST_JSON_INVALID" in str(exc)
            raise Issue("WAITING_FOR_MANIFEST" if partial else "INVALID_MANIFEST",
                        "manifest", rel, "JSON_INCOMPLETE" if partial else "SCHEMA",
                        expires="INVALID_MANIFEST") from exc
        rid = doc["record_id"]
        report = records.verify_manifest_signature(path)
        if (report.get("manifest_snapshot_status") != "STABLE"
                or report.get("manifest_sha256") != hashes[rel][0]
                or hashlib.sha256(raw).hexdigest() != hashes[rel][0]):
            raise Issue("WAITING_FOR_STABILITY", "manifest", rel, "INDEX_CHANGED", record_id=rid)
        if not doc["captures"]:
            raise Issue("INVALID_MANIFEST", "manifest", rel, "EMPTY", record_id=rid)
        v2 = doc["schema"] == records.V2
        problems = [c for c in report["artifact_checks"] if c["status"] not in {"MATCH", "NOT_HASHED_BY_SCHEMA"}]
        if problems:
            bad = next((c for c in problems if c["status"] == "MISMATCH"), problems[0])
            reason = bad["status"]
            status = {"MISSING": "WAITING_FOR_FILE", "MISMATCH": "HASH_MISMATCH",
                      "CHANGED_DURING_READ": "WAITING_FOR_STABILITY",
                      "CHANGED_DURING_VERIFICATION": "WAITING_FOR_STABILITY"}.get(reason, "INVALID_MANIFEST")
            raise Issue(status, "artifact", Path(rel).parent / bad["file"], reason, record_id=rid)
        if v2 and report["artifact_integrity_status"] != "INTEGRITY_COMPLETE":
            raise Issue("INVALID_MANIFEST", "manifest", rel, "INCOMPLETE", record_id=rid)
        sig = rel + ".p7s"
        if report["signature_status"] != ("SIGNATURE_VALID" if sig in files else "SIGNATURE_MISSING"):
            changed = "SIGNATURE_CHANGED_DURING_VERIFICATION" in report["errors"]
            mismatch = report["manifest_integrity"] == "MANIFEST_INTEGRITY_MISMATCH"
            raise Issue("HASH_MISMATCH" if mismatch else "WAITING_FOR_SIGNATURE", "signature", sig,
                        "SIGNATURE_CHANGED" if changed else "SIGNATURE_INVALID_OR_INCOMPLETE",
                        expires="INVALID_SIGNATURE", record_id=rid)
        native[rel] = {"record_id": rid, "schema": doc["schema"],
                       "integrity": report["artifact_integrity_status"],
                       "signature": report["signature_status"]}
        identities[rel] = identities[rel + ".p7s"] = (rid, None)
        for check in report["artifact_checks"]:
            key = (Path(rel).parent / check["file"]).as_posix()
            if key not in files or key in identities:
                raise Issue("INVALID_MANIFEST" if key in identities else "WAITING_FOR_FILE",
                            "manifest", key, "DUPLICATE_OR_MISSING", record_id=rid)
            if check.get("sha256") and hashes[key][0] != check["sha256"]:
                raise Issue("WAITING_FOR_STABILITY", "artifact", key, "SNAPSHOT_CHANGED", record_id=rid)
            identities[key] = (rid, check["capture_id"])
            if v2 and check["artifact"] == "png":
                required.add(key + ".conversion.json")

    if closing:
        if not required.issubset(files):
            raise Issue("WAITING_FOR_CONVERSION", "conversion", min(required - files.keys()), "REPORT_MISSING")
        for rel, path in files.items():
            if not rel.lower().endswith(".png.conversion.json"):
                continue
            try:
                doc = read_json(path)
            except (ValueError, records.ManifestSigningError) as exc:
                raise Issue("WAITING_FOR_CONVERSION", "conversion", rel, "JSON_INCOMPLETE",
                            expires="INVALID_MANIFEST") from exc
            if (not isinstance(doc, dict) or doc.get("schema") != "iceveritas.png_pdf_derivative.v1"):
                raise Issue("INVALID_MANIFEST", "conversion", rel, "SCHEMA")
            if doc.get("status") == "PENDING":
                raise Issue("WAITING_FOR_CONVERSION", "conversion", rel, "PENDING")
            if doc.get("status") != "CONVERTED":
                raise Issue("RECOVERY_REQUIRED", "conversion", rel, "FAILED_OR_UNVERIFIED")
            png = rel[:-len(".conversion.json")]
            pdf = Path(png).with_suffix(".pdf").as_posix()
            ids = (doc.get("record_id"), doc.get("capture_id"))
            if (not doc.get("converter_version") or not isinstance(doc.get("generated_at_utc"), str)
                    or not doc["generated_at_utc"].endswith("Z")
                    or ids != identities.get(png, ids) or pdf in conversions or pdf in identities):
                raise Issue("INVALID_MANIFEST", "conversion", rel, "PROVENANCE")
            for key, name in (("source_png", png), ("derived_pdf", pdf)):
                info = doc.get(key)
                if not isinstance(info, dict) or info.get("relative_path") != name:
                    raise Issue("INVALID_MANIFEST", "conversion", rel, "REFERENCE")
                if name not in files:
                    raise Issue("WAITING_FOR_CONVERSION" if name == pdf else "WAITING_FOR_FILE",
                                "conversion", name, "MISSING")
                if hashes[name] != (info.get("sha256"), info.get("size_bytes")):
                    raise Issue("HASH_MISMATCH", "conversion", name, "DIGEST_OR_SIZE")
            fd, _ = records._open_absolute_file(files[pdf])
            with os.fdopen(fd, "rb") as stream:
                if stream.read(5) != b"%PDF-":
                    raise Issue("RECOVERY_REQUIRED", "conversion", pdf, "PDF_HEADER")
            identities[pdf] = identities[rel] = identities[png] = ids
            conversions[pdf] = conversions[rel] = (png, doc["converter_version"], doc["generated_at_utc"])

    items = {}
    for rel, path in files.items():
        if not closing and (path.name in {"manifest.json", "manifest.json.p7s"}
                            or rel.lower().endswith((".pdf", ".conversion.json"))):
            continue
        rid, cid = identities.get(rel, (None, None))
        if path.name == "manifest.json.p7s" and rel[:-4] not in native:
            raise Issue("WAITING_FOR_MANIFEST", "signature", rel[:-4], "ORPHAN_SIGNATURE")
        if (CAPTURE_ID_RE.search(path.stem) and rel not in identities
                and (path.suffix.lower() in {".png", ".mhtml"} or rel.endswith(".meta.json"))):
            raise Issue("WAITING_FOR_MANIFEST", "artifact", rel, "UNCOMMITTED_CAPTURE")
        origin = rel
        role = {"manifest.json": "MANIFEST", "manifest.json.p7s": "SIGNATURE"}.get(path.name, "ORIGINAL")
        operation = "COPY"
        location = "originals"
        extra = {}
        if rel in conversions:
            origin, version, created = conversions[rel]
            operation = "PNG_TO_PDF" if rel.lower().endswith(".pdf") else "CONVERSION_RECORD"
            location, role = "derivatives", "DERIVATIVE"
            extra = dict(converter_name="GV Image Converter", converter_version=version, converted_utc=created)
        key = local_path(location, rel)
        items[key] = dict(location=location, relative_path=rel, artifact_role=role,
                          record_id=rid, capture_id=cid, source_file="originals/" + origin,
                          source_sha256=hashes[origin][0], transformation_type=operation,
                          sha256=hashes[rel][0], size_bytes=hashes[rel][1], **extra)
        if path.suffix.lower() in MEDIA:
            items["sealed/" + rel] = dict(items[key], location="sealed", artifact_role="SEALED",
                                          transformation_type="EMBED_METADATA", sha256=None, size_bytes=None)
    return items, native


def check_png(source, sealed, expected):
    with Image.open(source) as a, Image.open(sealed) as b:
        b.load()  # Read tEXt chunks after IDAT.
        if (a.size != b.size or b.info.get("Original-SHA256") != expected
                or a.convert("RGBA").tobytes() != b.convert("RGBA").tobytes()):
            raise ValueError(f"PNG sellado incoherente: {sealed.name}")


def custody(root):
    path = root / CUSTODY
    ok, count, detail, tail = _verify_chained_jsonl_unlocked(path)
    if not ok or not count:
        raise ValueError(detail)
    pending, done = {}, {}
    journal = records._read_stable_file(path)[0]
    if not journal.endswith(b"\n"):
        raise Issue("RECOVERY_REQUIRED", "resume", CUSTODY, "INCOMPLETE_JOURNAL")
    for line in journal.splitlines():
        event = json.loads(line)
        key = local_path(event["location"], event["relative_path"])
        if key in done or event["derived_file"] != key or event["derived_sha256"] != event["sha256"]:
            raise ValueError(f"Evento incoherente: {key}")
        status = event["processing_status"]
        if status == "PREPARED":
            pending[key] = event
        elif status == "VERIFIED" and key in pending:
            prior = pending.pop(key)
            changed = {"timestamp_utc", "processing_status", "seq", "event_sha256", "prev_event_sha256"}
            if any(event[k] != prior[k] for k in event.keys() - changed):
                raise ValueError(f"Publicación incoherente: {key}")
            done[key] = event
        else:
            raise ValueError("Secuencia de publicación inválida")
    return done, pending, {"events": count, "chain_head_sha256": tail}


def artifact_id(run_id, key):
    return hashlib.sha256((run_id + "/" + key).encode()).hexdigest()


def inventory(root, run_id):
    """Use only the portable run. Rebuild coverage independently of the supplied inventory."""
    allowed = {MANIFEST, CUSTODY, "originals", "sealed", "derivatives", "logs", "proofs", ".work",
               ".ingesta_manifest.lock", CUSTODY + ".lock"}
    if any(p.is_symlink() or (p.name not in allowed and not (
            p.name == "__pycache__" and p.is_dir() and all(internal(f) for f in files_below(p))))
           for p in root.iterdir()):
        raise ValueError("Elemento inesperado en la raíz de la ejecución")
    for lock in (root / ".ingesta_manifest.lock", root / (CUSTODY + ".lock")):
        if lock.exists() and (not lock.is_file() or lock.stat().st_size):
            raise ValueError("Bloqueo de sistema inesperado")
    done, pending, chain = custody(root)
    files = {}
    actual = set()
    for location in ("originals", "derivatives", "sealed", "logs"):
        for path in files_below(root / location):
            rel = path.relative_to(root / location).as_posix()
            actual.add(local_path(location, rel))
            if location in {"originals", "derivatives"}:
                if rel in files:
                    raise ValueError(f"Origen duplicado: {rel}")
                files[rel] = path
    expected, native = plan(files, snapshot(files))
    if (pending or not expected or set(done) != set(expected)
            or actual != set(expected) | {"logs/" + LOG}):
        raise ValueError("Cobertura incompleta, sobrante o pendiente en el expediente")
    entries = []
    for key, item in sorted(expected.items()):
        sha, size = fingerprint(root / key)
        if item["location"] == "sealed":
            if sha == item["source_sha256"]:
                raise ValueError("El sellado no produjo un archivo independiente")
            if key.lower().endswith(".png"):
                check_png(root / item["source_file"], root / key, item["source_sha256"])
        item.update(sha256=sha, size_bytes=size, run_id=run_id, artifact_id=artifact_id(run_id, key))
        if any(done[key].get(k) != v for k, v in item.items()):
            raise ValueError(f"Custodia o hash incoherente: {key}")
        entries.append({k: v for k, v in done[key].items()
                        if k not in {"seq", "prev_event_sha256", "event_sha256"}})
    for location, name, role in (("run", CUSTODY, "CUSTODY_LOG"), ("logs", LOG, "LOG")):
        key = local_path(location, name)
        sha, size = fingerprint(root / key)
        entries.append(dict(location=location, relative_path=name, artifact_role=role,
                            record_id=None, capture_id=None, sha256=sha, size_bytes=size,
                            artifact_id=artifact_id(run_id, key), run_id=run_id))
    return dict(artifacts=entries, artifact_count=len(entries), records=native, custody=chain)


def verify_inventory(root, doc):
    if (doc.get("schema") != SCHEMA or doc.get("manifest_status") != "FINALIZED"
            or doc["audit_id"] != doc["run_id"]):
        raise ValueError("Expediente no finalizado")
    rebuilt = inventory(root, doc["run_id"])
    if any(doc.get(k) != v for k, v in rebuilt.items()):
        raise ValueError("Inventario distinto del expediente físico")


def write_json(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, indent=2, sort_keys=True, ensure_ascii=False)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())


def sync_dir(folder):
    fd = records._open_absolute_directory(folder)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def update_state(root, state):
    temp = root / ".work" / (os.urandom(16).hex() + ".json")
    write_json(temp, state)
    os.replace(temp, root / MANIFEST)
    sync_dir(root)


def verify_run(root, *, candidate=None):
    """Read-only check. Never acquire a file lock or consult the acquisition source."""
    from merkle_tree import verify_merkle_bundle
    manifest = (candidate or root) / MANIFEST
    doc = read_json(manifest)
    if doc.get("schema") != SCHEMA or doc.get("manifest_status") != "FINALIZED":
        raise ValueError("Expediente no finalizado o anterior al formato portátil")
    proofs = root / "proofs"
    if candidate and not proofs.exists():
        proofs = candidate / "proofs"
    receipt = read_json(proofs / RECEIPT)
    merkle = receipt["merkle"]
    name = merkle["bundle_path"]
    if not re.fullmatch(r"proofs/merkle_tree_[a-zA-Z0-9_-]+\.json", name):
        raise ValueError("Ruta de prueba insegura")
    bundle = proofs / Path(name).name
    data = read_json(bundle)
    if (receipt["manifest_sha256"] != fingerprint(manifest)[0]
            or receipt["manifest_path"] != MANIFEST or receipt["artifact_role"] != "PROOF"
            or merkle["bundle_sha256"] != fingerprint(bundle)[0]
            or data["merkle_root"] != merkle["root_sha256"] or merkle["status"] != "VERIFIED"
            or receipt["status"] != doc["timestamp_status"]):
        raise ValueError("Recibo incoherente")
    expected = {RECEIPT, bundle.name}
    if receipt["status"] == "TIMESTAMPED":
        from asn1crypto import cms
        token = proofs / "ingesta_manifest.tsr"
        expected.add(token.name)
        content = cms.ContentInfo.load(records._read_stable_file(token)[0])
        imprint = content["content"]["encap_content_info"]["content"].parsed["message_imprint"]
        if (receipt["token_path"] != "proofs/" + token.name or fingerprint(token)[0] != receipt["token_sha256"]
                or imprint["hashed_message"].native.hex() != receipt["manifest_sha256"]
                or imprint["hash_algorithm"]["algorithm"].native != "sha256"):
            raise ValueError("Token RFC 3161 incoherente")
    elif receipt["status"] != "NOT_CONFIGURED" or receipt["token_sha256"] is not None:
        raise ValueError("Estado TSA inválido")
    if {p.relative_to(proofs).as_posix() for p in files_below(proofs)} != expected:
        raise ValueError("Conjunto de pruebas distinto del esperado")
    ok, passed, count = verify_merkle_bundle(bundle, source_manifest_path=manifest, _staging_root=root)
    if not ok or any(merkle[k] != count for k in ("leaf_count", "proofs_checked", "proofs_verified")):
        raise ValueError("Pruebas Merkle incompletas")
    return {"run_id": doc["run_id"], "proofs": passed, "root": data["merkle_root"],
            "timestamp": receipt["status"], "custody": doc["custody"], "records": doc["records"]}


def prepare_close(root, state, tsa_url, tsa_archive=None):
    from merkle_tree import generate_merkle_bundle, verify_merkle_bundle
    from run_manifest import timestamp_receipt

    candidate = root / ".work" / os.urandom(16).hex()
    proofs = candidate / "proofs"
    proofs.mkdir(parents=True)
    manifest = candidate / MANIFEST
    final = dict(state, generated_at_utc=fc.utc_now(), manifest_status="FINALIZED",
                 timestamp_status="TIMESTAMPED" if tsa_url else "NOT_CONFIGURED",
                 **inventory(root, state["run_id"]))
    final.pop("configuration", None)
    final.pop("summary", None)
    final.pop("relationships", None)
    write_json(manifest, final)
    bundle = generate_merkle_bundle(manifest, proofs)
    ok, passed, count = verify_merkle_bundle(bundle, source_manifest_path=manifest, _staging_root=root)
    if not ok:
        raise ValueError("No se pudo validar el árbol")
    info = dict(status="VERIFIED", root_sha256=read_json(bundle)["merkle_root"], leaf_count=count,
                bundle_path="proofs/" + bundle.name, bundle_sha256=fingerprint(bundle)[0],
                proofs_checked=count, proofs_verified=passed, artifact_role="PROOF")
    receipt = timestamp_receipt(candidate, MANIFEST, fingerprint(manifest)[0], info,
                                "proofs/ingesta_manifest.tsr", tsa_url, tsa_archive)
    if receipt["status"] != final["timestamp_status"]:
        raise ValueError("TSA pendiente. Se conserva la ejecución sin finalizar")
    receipt.update(artifact_role="PROOF", tsa_url=None)
    write_json(proofs / RECEIPT, receipt)
    with bundle.open("rb") as stream:
        os.fsync(stream.fileno())
    sync_dir(proofs)
    sync_dir(candidate)
    if os.path.lexists(root / "proofs"):
        raise FileExistsError("Ya existe el directorio de pruebas")
    update_state(root, dict(state, closing=candidate.name))
    return candidate


def publish_close(root, candidate, files, rescan):
    result = verify_run(root, candidate=candidate)
    stored = {}
    for location in ("originals", "derivatives"):
        folder = root / location
        for path in files_below(folder):
            stored[path.relative_to(folder).as_posix()] = fingerprint(path)

    def check_sources():
        current = snapshot(files)
        if current != stored:
            name = next(k for k in sorted(stored.keys() | current.keys()) if stored.get(k) != current.get(k))
            raise Issue("HASH_MISMATCH", "close", name, "SOURCE_CHANGED")
        if files != rescan():
            raise Issue("RECOVERY_REQUIRED", "close", "-", "FILE_SET_CHANGED")

    check_sources()
    if (candidate / "proofs").exists():
        if os.path.lexists(root / "proofs"):
            raise FileExistsError("Pruebas en conflicto")
        os.rename(candidate / "proofs", root / "proofs")
        sync_dir(root)
    # Hold the acquisition and conversion locks across the final decision.
    # A writer may have completed while the proofs directory was published.
    with ExitStack() as guards:
        if files != rescan(guards=guards):
            raise Issue("RECOVERY_REQUIRED", "close", "-", "FILE_SET_CHANGED")
        if result != verify_run(root, candidate=candidate):
            raise Issue("RECOVERY_REQUIRED", "close", MANIFEST, "CANDIDATE_CHANGED")
        check_sources()
        os.replace(candidate / MANIFEST, root / MANIFEST)
        sync_dir(root)
    return result
