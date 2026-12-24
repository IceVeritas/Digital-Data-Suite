#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Copyright (C) 2026 Atanas Atanasov (IceVeritas)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Create a hash inventory, Merkle bundle and RFC 3161 receipt for one run."""
from __future__ import annotations

import hashlib
import asyncio
import json
import os
import platform
import sys
import tempfile
from collections import defaultdict
from datetime import datetime, timezone
from importlib import metadata
from pathlib import Path
from typing import Any

from modulos.provenance import verify_chained_jsonl
from modulos.file_lock import file_lock


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _tool_versions() -> dict[str, str | None]:
    versions: dict[str, str | None] = {}
    for package in ("pyHanko", "pypdf", "cryptography", "aiohttp", "reportlab"):
        try:
            versions[package] = metadata.version(package)
        except metadata.PackageNotFoundError:
            versions[package] = None
    return versions


def _inventory_tree(root: Path, excluded_names: set[str]) -> list[dict[str, Any]]:
    inventory: list[dict[str, Any]] = []
    for current, dirs, filenames in os.walk(root, followlinks=False):
        current_path = Path(current)
        dirs[:] = sorted(d for d in dirs if not (current_path / d).is_symlink())
        for filename in sorted(filenames):
            path = current_path / filename
            if path.is_symlink() or not path.is_file() or path.name in excluded_names:
                continue
            inventory.append({
                "filename": path.name,
                "relative_path": path.relative_to(root).as_posix(),
                "sha256": sha256_file(path),
                "size_bytes": path.stat().st_size,
                "location": "run_output",
            })
    return inventory


def _write_run_manifest_unlocked(
    output_dir: Path,
    audit_id: str,
    *,
    application: str,
    config: dict[str, Any],
    summary: dict[str, Any],
    record_file_map: dict[str, str] | None = None,
    input_files: list[Path] | None = None,
    external_files: list[dict[str, Any]] | None = None,
    log_paths: list[Path] | None = None,
    tsa_url: str | None = None,
    manifest_name: str = "run_manifest.json",
) -> dict[str, Any]:
    """Inventory outputs, build Merkle inclusion proofs, then timestamp the manifest hash."""
    output_dir.mkdir(parents=True, exist_ok=True)
    sidecar_name = Path(manifest_name).with_suffix(".timestamp.json").name
    token_name = Path(manifest_name).with_suffix(".tsr").name
    excluded = {manifest_name, sidecar_name, token_name}
    inventory = _inventory_tree(output_dir, excluded)
    record_file_map = record_file_map or {}

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in inventory:
        record_id = record_file_map.get(item["relative_path"], "__SESSION__")
        grouped[record_id].append({
            "filename": item["filename"],
            "relative_path": item["relative_path"],
            "sha256": item["sha256"],
            "size_bytes": item["size_bytes"],
        })

    for source in input_files or []:
        if source.is_file():
            item = {
                "filename": source.name,
                "relative_path": source.name,
                "sha256": sha256_file(source),
                "size_bytes": source.stat().st_size,
                "location": "external_input",
            }
            inventory.append(item)
            grouped["__INPUT__"].append({key: item[key] for key in ("filename", "relative_path", "sha256", "size_bytes")})

    for external in external_files or []:
        source = Path(str(external.get("path", "")))
        expected_hash = external.get("expected_sha256")
        available = source.is_file() and not source.is_symlink()
        actual_hash = sha256_file(source) if available else None
        item = {
            "filename": source.name,
            "relative_path": str(external.get("relative_path") or source.name),
            "sha256": actual_hash or expected_hash,
            "observed_sha256": actual_hash,
            "size_bytes": source.stat().st_size if available else None,
            "location": str(external.get("role") or "external_output"),
            "source_available": available,
        }
        if expected_hash:
            item["expected_sha256"] = expected_hash
            item["sha256_matches_expected"] = available and str(expected_hash).lower() == str(actual_hash).lower()
        inventory.append(item)
        grouped[str(external.get("record_id") or "__EXTERNAL__")].append(
            {key: item[key] for key in ("filename", "relative_path", "sha256", "size_bytes")}
        )

    log_verification = {}
    for path in log_paths or []:
        ok, count, detail, tail = verify_chained_jsonl(path)
        log_verification[path.name] = {
            "path": path.name,
            "chain_integrity_ok": ok,
            "events": count,
            "detail": detail,
            "chain_head_sha256": tail,
        }

    records = [
        {"record_id": record_id, "evidences": sorted(items, key=lambda x: x["relative_path"])}
        for record_id, items in sorted(grouped.items())
    ]
    manifest = {
        "schema": "iceveritas.web_audit.run_manifest.v1",
        "application": application,
        "audit_id": audit_id,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "runtime": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "tool_versions": _tool_versions(),
        },
        "configuration": config,
        "summary": summary,
        "logs": log_verification,
        "artifact_count": len(inventory),
        "artifacts": inventory,
        "records": records,
        "manifest_scope": "SHA-256 inventory of run outputs and declared external inputs/outputs; manifest and proof sidecars are excluded to avoid recursive hashes.",
    }

    prior_manifest_path = output_dir / manifest_name
    if prior_manifest_path.is_file():
        try:
            prior_manifest = json.loads(prior_manifest_path.read_text(encoding="utf-8"))
            if prior_manifest.get("schema") == "iceveritas.web_audit.run_manifest.v1":
                unresolved = any(
                    int(summary.get(key, 0) or 0) > 0
                    for key in ("pending_ingesta", "pending_conversions", "ingesta_errors", "conversion_errors")
                )
                manifest["manifest_status"] = "IN_PROGRESS" if unresolved else "FINALIZED"
                manifest["relationships"] = prior_manifest.get("relationships", [])
                # Keep derivative identity on the final run inventory as well as
                # in the nested incremental state. The converter and ingesta use
                # the same relative output path, so this mapping is deterministic.
                prior_derived = {
                    artifact.get("relative_path"): artifact
                    for artifact in prior_manifest.get("artifacts", [])
                    if artifact.get("location") == "run_output"
                    and artifact.get("role") == "derived_document"
                }
                for item in inventory:
                    derivative = prior_derived.get(item.get("relative_path"))
                    if derivative:
                        for key in ("role", "record_id", "capture_id", "derived_from"):
                            if derivative.get(key) is not None:
                                item[key] = derivative[key]
                manifest["ingesta_state"] = {
                    "summary": prior_manifest.get("summary", {}),
                    "artifacts": prior_manifest.get("artifacts", []),
                    "records": prior_manifest.get("records", []),
                }
                prior_config = prior_manifest.get("configuration", {})
                manifest["configuration"].setdefault("source_root_sha256", prior_config.get("source_root_sha256"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            manifest["incremental_state_recovery"] = "PRIOR_MANIFEST_UNREADABLE"

    manifest_path = output_dir / manifest_name
    fd, temp_name = tempfile.mkstemp(prefix=f".{manifest_name}.", suffix=".tmp", dir=output_dir)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(manifest, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_name, manifest_path)
    finally:
        try:
            Path(temp_name).unlink()
        except FileNotFoundError:
            pass

    manifest_sha256 = sha256_file(manifest_path)
    merkle_info: dict[str, Any] = {"status": "FAILED", "error_type": None}
    try:
        from merkle_tree import generate_merkle_bundle, verify_merkle_bundle

        bundle_path = generate_merkle_bundle(manifest_path, output_dir / "proofs", include_manifest_hash=True)
        ok, passed, checked = verify_merkle_bundle(bundle_path)
        bundle_data = json.loads(bundle_path.read_text(encoding="utf-8"))
        if not ok:
            raise ValueError("La verificación local del bundle Merkle no pasó.")
        merkle_info = {
            "status": "VERIFIED",
            "root_sha256": bundle_data["merkle_root"],
            "leaf_count": bundle_data["leaf_count"],
            "bundle_path": bundle_path.relative_to(output_dir).as_posix(),
            "bundle_sha256": sha256_file(bundle_path),
            "proofs_verified": passed,
            "proofs_checked": checked,
        }
    except Exception as exc:
        merkle_info["error_type"] = type(exc).__name__

    timestamp_info = timestamp_receipt(output_dir, manifest_name, manifest_sha256, merkle_info, token_name, tsa_url)

    sidecar_path = output_dir / sidecar_name
    sidecar_tmp = sidecar_path.with_name(f".{sidecar_path.name}.{os.getpid()}.{os.urandom(6).hex()}.tmp")
    try:
        with sidecar_tmp.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(timestamp_info, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(sidecar_tmp, sidecar_path)
    finally:
        sidecar_tmp.unlink(missing_ok=True)
    return {
        "manifest_path": str(manifest_path),
        "manifest_sha256": manifest_sha256,
        "artifact_count": len(inventory),
        "merkle_status": merkle_info["status"],
        "merkle_root_sha256": merkle_info.get("root_sha256"),
        "timestamp_status": timestamp_info["status"],
        "timestamp_sidecar": str(sidecar_path),
        "timestamp_token": str(output_dir / token_name) if timestamp_info["status"] == "TIMESTAMPED" else None,
        "external_hashes_ok": all(item.get("sha256_matches_expected", True) for item in inventory),
    }


def write_run_manifest(
    output_dir: Path,
    audit_id: str,
    *,
    application: str,
    config: dict[str, Any],
    summary: dict[str, Any],
    record_file_map: dict[str, str] | None = None,
    input_files: list[Path] | None = None,
    external_files: list[dict[str, Any]] | None = None,
    log_paths: list[Path] | None = None,
    tsa_url: str | None = None,
    manifest_name: str = "run_manifest.json",
) -> dict[str, Any]:
    """Write a final manifest under the same cross-process lock as snapshots."""
    output_dir.mkdir(parents=True, exist_ok=True)
    with file_lock(output_dir / ".ingesta_manifest.lock"):
        return _write_run_manifest_unlocked(
            output_dir,
            audit_id,
            application=application,
            config=config,
            summary=summary,
            record_file_map=record_file_map,
            input_files=input_files,
            external_files=external_files,
            log_paths=log_paths,
            tsa_url=tsa_url,
            manifest_name=manifest_name,
        )


def timestamp_receipt(output_dir, manifest_name, manifest_sha256, merkle_info, token_name, tsa_url, tsa_archive=None):
    """Reuse the existing RFC 3161 request and imprint check for portable runs."""
    timestamp_info: dict[str, Any] = {
        "schema": "iceveritas.rfc3161_receipt.v1",
        "status": "NOT_CONFIGURED" if not tsa_url else "FAILED",
        "tsa_url": tsa_url,
        "manifest_path": manifest_name,
        "manifest_sha256": manifest_sha256,
        "hash_algorithm": "SHA-256",
        "merkle": merkle_info,
        "token_path": token_name,
        "token_sha256": None,
        "generation_time_utc": None,
        "error_type": None,
    }
    if tsa_url:
        try:
            from pyhanko.sign.timestamps import HTTPTimeStamper

            from iv_browser.temporal_archive import recording_client
            client = (recording_client(tsa_url, tsa_archive) if tsa_archive is not None
                      else HTTPTimeStamper(url=tsa_url, timeout=15))
            token = asyncio.run(client.async_timestamp(bytes.fromhex(manifest_sha256), "sha256"))
            tst_info = token["content"]["encap_content_info"]["content"].parsed
            token_imprint = tst_info["message_imprint"]["hashed_message"].native.hex()
            if token_imprint.lower() != manifest_sha256.lower():
                raise ValueError("El TSA devolvió un token para una huella distinta.")
            token_bytes = token.dump()
            token_path = output_dir / token_name
            with token_path.open("xb") as stream:
                stream.write(token_bytes)
                stream.flush()
                os.fsync(stream.fileno())
            gen_time = tst_info["gen_time"].native
            timestamp_info.update({
                "status": "TIMESTAMPED",
                "token_sha256": hashlib.sha256(token_bytes).hexdigest(),
                "generation_time_utc": gen_time.isoformat().replace("+00:00", "Z"),
            })
        except Exception as exc:
            timestamp_info["error_type"] = type(exc).__name__

    return timestamp_info
