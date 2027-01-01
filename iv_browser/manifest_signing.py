# Copyright (C) 2026 Atanas Atanasov (IceVeritas)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Detached CMS signing for IV Browser record manifests.

This module signs the exact bytes stored in ``manifest.json``. It does not
rewrite the manifest or any capture artifact and does not depend on Chromium.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import errno
import hashlib
import json
import os
import re
import stat
import sys
import unicodedata
import uuid
from datetime import datetime, timezone
from pathlib import Path
from pathlib import PurePosixPath
from typing import Any, Iterable

from asn1crypto import cms, x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding, pkcs12, pkcs7
from cryptography.x509.oid import ExtendedKeyUsageOID, ExtensionOID


V1 = "iceveritas.record_manifest.v1"
V2 = "iceveritas.record_manifest.v2"
MANIFEST_SCHEMA = V2
ARTIFACTS = {V1: ("png", "mhtml", "metadata"), V2: ("png", "mhtml", "metadata", "txt")}
DEFAULT_SIGNATURE_SUFFIX = ".p7s"
SHA256_SIZE = 32
MIN_RSA_BITS = 2048
_ALLOWED_EKU_OIDS = {
    ExtendedKeyUsageOID.CODE_SIGNING.dotted_string,
    "2.5.29.37.0",  # anyExtendedKeyUsage
}
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


class ManifestSigningError(RuntimeError):
    """Base class for explicit signing and verification errors."""


class CertificateError(ManifestSigningError):
    """The signing certificate cannot be used under this module's policy."""


class SignatureExistsError(ManifestSigningError):
    """A signature file exists and must not be overwritten."""


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _certificate_validity(cert: x509.Certificate, at: datetime | None = None) -> str:
    moment = _utc(at or datetime.now(timezone.utc))
    before = _utc(cert.not_valid_before_utc)
    after = _utc(cert.not_valid_after_utc)
    if moment < before:
        return "CERTIFICATE_NOT_YET_VALID"
    if moment > after:
        return "CERTIFICATE_EXPIRED"
    return "CERTIFICATE_VALID"


def _certificate_usage(cert: x509.Certificate) -> tuple[str, dict[str, Any]]:
    try:
        usage = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
        key_usage = {
            "digital_signature": usage.digital_signature,
            "content_commitment": usage.content_commitment,
            "key_encipherment": usage.key_encipherment,
            "key_cert_sign": usage.key_cert_sign,
        }
        key_allowed = usage.digital_signature or usage.content_commitment
    except x509.ExtensionNotFound:
        key_usage = {"restriction": "KEY_USAGE_EXTENSION_ABSENT"}
        key_allowed = True

    try:
        eku = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        eku_oids = [oid.dotted_string for oid in eku]
        eku_allowed = bool(set(eku_oids) & _ALLOWED_EKU_OIDS)
    except x509.ExtensionNotFound:
        eku_oids = []
        eku_allowed = True

    details = {
        "key_usage": key_usage,
        "extended_key_usage_oids": eku_oids,
    }
    return ("SIGNING_USAGE_ALLOWED" if key_allowed and eku_allowed else "SIGNING_USAGE_UNSUITABLE", details)


def inspect_certificate(cert: x509.Certificate) -> dict[str, Any]:
    """Return public certificate identity and policy facts; never private data."""
    usage_status, usage_details = _certificate_usage(cert)
    public_key = cert.public_key()
    public_key_type = type(public_key).__name__
    key_size = getattr(public_key, "key_size", None)
    if isinstance(public_key, rsa.RSAPublicKey) and key_size is not None and key_size < MIN_RSA_BITS:
        algorithm_status = "UNSUPPORTED_RSA_KEY_SIZE"
    elif not isinstance(public_key, rsa.RSAPublicKey):
        algorithm_status = "UNSUPPORTED_PUBLIC_KEY_ALGORITHM"
    else:
        algorithm_status = "ALGORITHM_ALLOWED_RSA_SHA256"
    try:
        policy_oids = [
            policy.policy_identifier.dotted_string
            for policy in cert.extensions.get_extension_for_oid(ExtensionOID.CERTIFICATE_POLICIES).value
        ]
    except x509.ExtensionNotFound:
        policy_oids = []
    return {
        "certificate_sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial_number": format(cert.serial_number, "X"),
        "public_key_type": public_key_type,
        "public_key_bits": key_size,
        "certificate_validity": _certificate_validity(cert),
        "not_valid_before_utc": _utc(cert.not_valid_before_utc).isoformat(),
        "not_valid_after_utc": _utc(cert.not_valid_after_utc).isoformat(),
        "certificate_usage": usage_status,
        "algorithm_status": algorithm_status,
        "certificate_policy_oids": policy_oids,
        **usage_details,
    }


def _password_bytes(password: str | bytes | None) -> bytes | None:
    if password is None:
        return None
    return password.encode("utf-8") if isinstance(password, str) else password


def _public_key_der(key: Any) -> bytes:
    return key.public_bytes(Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def check_key_certificate_match(private_key: Any, cert: x509.Certificate) -> bool:
    """Check that a private key's public component matches the certificate."""
    return _public_key_der(private_key.public_key()) == _public_key_der(cert.public_key())


def _load_signer(p12_path: str | Path, password: str | bytes | None) -> tuple[Any, x509.Certificate, list[x509.Certificate]]:
    path = Path(p12_path)
    if not path.is_file():
        raise CertificateError("P12_NOT_FOUND")
    try:
        private_key, cert, chain = pkcs12.load_key_and_certificates(path.read_bytes(), _password_bytes(password))
    except Exception as exc:
        raise CertificateError(f"P12_INVALID_OR_PASSWORD_REJECTED ({type(exc).__name__})") from None
    if private_key is None or cert is None:
        raise CertificateError("P12_MUST_CONTAIN_PRIVATE_KEY_AND_LEAF_CERTIFICATE")
    if not check_key_certificate_match(private_key, cert):
        raise CertificateError("PRIVATE_KEY_CERTIFICATE_MISMATCH")
    if not isinstance(private_key, rsa.RSAPrivateKey) or private_key.key_size < MIN_RSA_BITS:
        raise CertificateError("UNSUPPORTED_PRIVATE_KEY_ALGORITHM_OR_SIZE")
    validity = _certificate_validity(cert)
    if validity != "CERTIFICATE_VALID":
        raise CertificateError(validity)
    usage_status, _ = _certificate_usage(cert)
    if usage_status != "SIGNING_USAGE_ALLOWED":
        raise CertificateError(usage_status)
    algorithm_status = inspect_certificate(cert)["algorithm_status"]
    if algorithm_status != "ALGORITHM_ALLOWED_RSA_SHA256":
        raise CertificateError(algorithm_status)
    return private_key, cert, list(chain or [])


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> None:
    raise ValueError(f"non-finite JSON number: {value}")


def _parse_manifest(raw: bytes) -> dict[str, Any]:
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_nonfinite,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise ManifestSigningError(f"MANIFEST_JSON_INVALID ({type(exc).__name__})") from None
    if not isinstance(value, dict) or value.get("schema") not in (V1, V2):
        raise ManifestSigningError("UNSUPPORTED_MANIFEST_SCHEMA")
    if (
        not isinstance(value.get("record_id"), str)
        or not value["record_id"].strip()
        or not isinstance(value.get("created_utc"), str)
        or not isinstance(value.get("captures"), list)
    ):
        raise ManifestSigningError("MANIFEST_REQUIRED_FIELDS_INVALID")
    _validate_manifest_structure(value)
    return value


def _validate_manifest_structure(manifest: dict[str, Any]) -> None:
    """Validate each version without rewriting historical bytes."""
    schema = manifest["schema"]
    if schema == V2 and not manifest["captures"]:
        raise ManifestSigningError("V2_CAPTURE_LIST_EMPTY")
    seen_capture_ids: set[str] = set()
    seen_references: set[str] = set()
    for index, capture in enumerate(manifest["captures"]):
        if not isinstance(capture, dict):
            raise ManifestSigningError(f"CAPTURE_STRUCTURE_INVALID (index={index})")
        capture_id = capture.get("capture_id")
        if not isinstance(capture_id, str) or not capture_id.strip() or capture_id in seen_capture_ids:
            raise ManifestSigningError(f"CAPTURE_ID_INVALID_OR_DUPLICATED (index={index})")
        seen_capture_ids.add(capture_id)
        # Pre-DNS v1 captures have none of the three resolver fields.
        legacy = schema == V1 and not any(
            key in capture for key in ("dns_intelligence", "resolved_remote_ip_source", "resolved_remote_ip")
        )
        fields = ("capture_type", "capture_utc", "source_url", "page_title")
        if not legacy:
            fields += ("resolved_remote_ip_source",)
        for field in fields:
            if not isinstance(capture.get(field), str):
                raise ManifestSigningError(f"CAPTURE_FIELD_INVALID ({field}; capture={capture_id})")
        if not isinstance(capture.get("capture_details"), dict) or (not legacy and not isinstance(capture.get("dns_intelligence"), dict)):
            raise ManifestSigningError(f"CAPTURE_OBJECT_FIELD_INVALID (capture={capture_id})")
        remote_ip = capture.get("resolved_remote_ip")
        if remote_ip is not None and not isinstance(remote_ip, str):
            raise ManifestSigningError(f"CAPTURE_FIELD_INVALID (resolved_remote_ip; capture={capture_id})")
        for prefix in ARTIFACTS[schema]:
            name, digest = capture.get(f"{prefix}_file"), capture.get(f"{prefix}_sha256")
            if not isinstance(name, str) or not name.strip():
                raise ManifestSigningError(f"ARTIFACT_NAME_MISSING_OR_INVALID ({prefix}; capture={capture_id})")
            hashed = schema == V2 or prefix != "metadata"
            if hashed and (not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest)):
                raise ManifestSigningError(f"ARTIFACT_SHA256_INVALID ({prefix}; capture={capture_id})")
            canonical = _canonical_artifact_reference(name)
            if canonical in seen_references:
                raise ManifestSigningError(f"ARTIFACT_REFERENCE_DUPLICATED_OR_EQUIVALENT ({prefix}; capture={capture_id})")
            seen_references.add(canonical)


def _canonical_artifact_reference(name: str) -> str:
    if "\\" in name or "\x00" in name:
        raise ManifestSigningError("ARTIFACT_PATH_INVALID")
    rel = PurePosixPath(name)
    if rel.is_absolute() or re.match(r"^[A-Za-z]:", name) or not rel.parts or any(part in {"", ".", ".."} for part in name.split("/")):
        raise ManifestSigningError("ARTIFACT_PATH_UNSAFE")
    # normcase catches equivalent references on case-insensitive platforms;
    # POSIX separators and dot-segment rejection keep the manifest portable.
    normalized = unicodedata.normalize("NFC", "/".join(rel.parts))
    return os.path.normcase(normalized)


def _open_absolute_file(path: Path) -> tuple[int, os.stat_result]:
    """Open an absolute regular file while refusing symlinks in every component."""
    absolute = Path(os.path.abspath(path))
    if not absolute.is_absolute() or not absolute.parts:
        raise OSError("invalid absolute path")
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory_flag = getattr(os, "O_DIRECTORY", 0)
    current = os.open(absolute.anchor or "/", os.O_RDONLY | directory_flag)
    try:
        parts = absolute.parts[1:]
        if not parts:
            raise ManifestSigningError("UNSAFE_PATH_NOT_REGULAR")
        for part in parts[:-1]:
            nxt = os.open(part, os.O_RDONLY | directory_flag | nofollow, dir_fd=current)
            os.close(current)
            current = nxt
        descriptor = os.open(parts[-1], os.O_RDONLY | nofollow | os.O_NONBLOCK, dir_fd=current)
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            os.close(descriptor)
            raise ManifestSigningError("UNSAFE_PATH_NOT_REGULAR")
        return descriptor, info
    finally:
        os.close(current)


def _open_absolute_directory(path: Path) -> int:
    """Open a directory by walking components without following symlinks."""
    absolute = Path(os.path.abspath(path))
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    directory_flag = getattr(os, "O_DIRECTORY", 0)
    current = os.open(absolute.anchor or "/", os.O_RDONLY | directory_flag)
    try:
        for part in absolute.parts[1:]:
            nxt = os.open(part, os.O_RDONLY | directory_flag | nofollow, dir_fd=current)
            os.close(current)
            current = nxt
        result = current
        current = -1
        return result
    finally:
        if current >= 0:
            os.close(current)


def _stat_identity(info: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_mode)


def _read_stable_file(path: Path) -> tuple[bytes, os.stat_result]:
    descriptor, before = _open_absolute_file(path)
    try:
        chunks: list[bytes] = []
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            chunks.append(chunk)
        after = os.fstat(descriptor)
        if _stat_identity(before) != _stat_identity(after):
            raise ManifestSigningError("FILE_CHANGED_DURING_READ")
        # Also detect path replacement while the descriptor was being read.
        verify_fd, path_info = _open_absolute_file(path)
        os.close(verify_fd)
        if _stat_identity(after) != _stat_identity(path_info):
            raise ManifestSigningError("FILE_REPLACED_DURING_READ")
        data = b"".join(chunks)
        if len(data) != after.st_size:
            raise ManifestSigningError("FILE_SIZE_CHANGED_DURING_READ")
        return data, after
    finally:
        os.close(descriptor)


def _default_signature_path(manifest_path: Path) -> Path:
    return manifest_path.with_name(manifest_path.name + DEFAULT_SIGNATURE_SUFFIX)


def _atomic_create_no_replace(path: Path, payload: bytes) -> None:
    """Publish a complete file atomically without replacing an existing path."""
    path = path.absolute()
    if path.name in {"", ".", ".."}:
        raise ManifestSigningError("SIGNATURE_OUTPUT_PATH_INVALID")
    temp_name = f".{path.name}.{os.getpid()}.{uuid.uuid4().hex}.tmp"
    descriptor: int | None = None
    directory_fd: int | None = None
    temp_created = False
    try:
        directory_fd = _open_absolute_directory(path.parent)
        descriptor = os.open(temp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644, dir_fd=directory_fd)
        temp_created = True
        with os.fdopen(descriptor, "wb") as stream:
            descriptor = None
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        # A same-directory hard link is an atomic create-if-absent operation.
        os.link(temp_name, path.name, src_dir_fd=directory_fd, dst_dir_fd=directory_fd)
        try:
            os.fsync(directory_fd)
        except OSError:
            pass
    except FileExistsError:
        raise
    except FileNotFoundError as exc:
        if directory_fd is None:
            raise ManifestSigningError("SIGNATURE_OUTPUT_DIRECTORY_NOT_FOUND") from None
        raise ManifestSigningError(f"ATOMIC_SIGNATURE_WRITE_FAILED ({type(exc).__name__})") from None
    except OSError as exc:
        raise ManifestSigningError(f"ATOMIC_SIGNATURE_WRITE_FAILED ({type(exc).__name__})") from None
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if directory_fd is not None and temp_created:
            try:
                os.unlink(temp_name, dir_fd=directory_fd)
            except FileNotFoundError:
                pass
            except OSError:
                pass
            os.close(directory_fd)


def _cms_signature(manifest_bytes: bytes, private_key: rsa.RSAPrivateKey, cert: x509.Certificate, chain: Iterable[x509.Certificate]) -> bytes:
    builder = pkcs7.PKCS7SignatureBuilder().set_data(manifest_bytes).add_signer(cert, private_key, hashes.SHA256())
    for chain_cert in chain:
        # Avoid duplicate leaf entries if a P12 redundantly includes it.
        if chain_cert.fingerprint(hashes.SHA256()) != cert.fingerprint(hashes.SHA256()):
            builder = builder.add_certificate(chain_cert)
    return builder.sign(
        Encoding.DER,
        [pkcs7.PKCS7Options.DetachedSignature, pkcs7.PKCS7Options.Binary, pkcs7.PKCS7Options.NoCapabilities],
    )


def _verify_existing(signature_path: Path, manifest_path: Path, manifest_bytes: bytes, cert_sha256: str) -> bool:
    report = verify_manifest_signature(manifest_path, signature_path)
    return (
        report.get("signature_status") == "SIGNATURE_VALID"
        and report.get("manifest_integrity") == "MANIFEST_INTEGRITY_MATCH"
        and report.get("signer", {}).get("certificate_sha256") == cert_sha256
        and report.get("manifest_sha256") == hashlib.sha256(manifest_bytes).hexdigest()
    )


def sign_manifest(
    manifest_path: str | Path,
    p12_path: str | Path,
    password: str | bytes | None,
    signature_path: str | Path | None = None,
) -> dict[str, Any]:
    """Create a detached DER CMS signature over the exact manifest bytes."""
    manifest = Path(manifest_path)
    # Native capture records already have a lock. Use it without creating
    # files in historical or read-only directories.
    lock_path = manifest.parent / ".record_manifest.lock"
    if os.name == "posix" and os.path.lexists(lock_path):
        import fcntl

        lock_fd, _ = _open_absolute_file(lock_path)
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return _sign_snapshot(manifest, p12_path, password, signature_path)
        except BlockingIOError:
            raise ManifestSigningError("RECORD_BUSY") from None
        finally:
            os.close(lock_fd)
    return _sign_snapshot(manifest, p12_path, password, signature_path)


def _sign_snapshot(manifest: Path, p12_path, password, signature_path):
    try:
        manifest_bytes, manifest_identity = _read_stable_file(manifest)
    except FileNotFoundError:
        raise ManifestSigningError("MANIFEST_MISSING") from None
    manifest_doc = _parse_manifest(manifest_bytes)
    private_key, cert, chain = _load_signer(p12_path, password)
    output = Path(signature_path) if signature_path is not None else _default_signature_path(manifest)
    if manifest_doc["schema"] == V2 and any(
        os.path.abspath(output) == os.path.abspath(manifest.parent / capture[f"{kind}_file"])
        for capture in manifest_doc["captures"] for kind in ARTIFACTS[V2]
    ):
        raise ManifestSigningError("SIGNATURE_PATH_IS_ARTIFACT")
    if output.absolute() == manifest.absolute():
        raise ManifestSigningError("SIGNATURE_PATH_MUST_DIFFER_FROM_MANIFEST")

    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
    cert_sha256 = cert.fingerprint(hashes.SHA256()).hex()
    if output.exists():
        if _verify_existing(output, manifest, manifest_bytes, cert_sha256):
            latest, latest_identity = _read_stable_file(manifest)
            if hashlib.sha256(latest).hexdigest() != manifest_sha256 or _stat_identity(latest_identity) != _stat_identity(manifest_identity):
                raise ManifestSigningError("MANIFEST_CHANGED_DURING_SIGNING")
            return {
                "status": "ALREADY_SIGNED",
                "manifest_sha256": manifest_sha256,
                "signature_path": str(output),
                "record_id": manifest_doc["record_id"],
                "signer_certificate_sha256": cert_sha256,
            }
        raise SignatureExistsError("SIGNATURE_FILE_EXISTS_AND_WILL_NOT_BE_REPLACED")

    signature = _cms_signature(manifest_bytes, private_key, cert, chain)
    latest, latest_identity = _read_stable_file(manifest)
    if hashlib.sha256(latest).hexdigest() != manifest_sha256 or _stat_identity(latest_identity) != _stat_identity(manifest_identity):
        raise ManifestSigningError("MANIFEST_CHANGED_DURING_SIGNING")
    try:
        _atomic_create_no_replace(output, signature)
    except FileExistsError:
        if _verify_existing(output, manifest, manifest_bytes, cert_sha256):
            status = "ALREADY_SIGNED"
        else:
            raise SignatureExistsError("SIGNATURE_FILE_CREATED_CONCURRENTLY_AND_WILL_NOT_BE_REPLACED") from None
    else:
        status = "SIGNED"
    return {
        "status": status,
        "manifest_sha256": manifest_sha256,
        "signature_path": str(output),
        "record_id": manifest_doc["record_id"],
        "signer_certificate_sha256": cert_sha256,
        "signature_format": "CMS/PKCS#7 detached DER",
        "digest_algorithm": "SHA-256",
        "signature_algorithm": "RSA PKCS#1 v1.5 with SHA-256",
    }


def _cms_certificates(signed_data: cms.SignedData) -> list[asn1_x509.Certificate]:
    result: list[asn1_x509.Certificate] = []
    certificates = signed_data["certificates"]
    if certificates.native is None:
        return result
    for choice in certificates:
        if choice.name == "certificate":
            result.append(choice.chosen)
    return result


def _find_signer_certificate(signer_info: cms.SignerInfo, certificates: list[asn1_x509.Certificate]) -> asn1_x509.Certificate | None:
    sid = signer_info["sid"]
    if sid.name == "issuer_and_serial_number":
        wanted = sid.chosen
        serial = wanted["serial_number"].native
        issuer_der = wanted["issuer"].dump()
        for cert in certificates:
            if cert.serial_number == serial and cert.issuer.dump() == issuer_der:
                return cert
    elif sid.name == "subject_key_identifier":
        wanted_key_id = sid.chosen.native
        for cert in certificates:
            try:
                key_id = cert.key_identifier
            except Exception:
                continue
            if key_id == wanted_key_id:
                return cert
    return None


def _signed_attribute_values(signer_info: cms.SignerInfo, attribute_name: str) -> list[Any]:
    values: list[Any] = []
    attrs = signer_info["signed_attrs"]
    if attrs.native is None:
        return values
    for attribute in attrs:
        if attribute["type"].native == attribute_name:
            values.extend(item.native for item in attribute["values"])
    return values


def _verify_cms(manifest_bytes: bytes, signature_der: bytes) -> tuple[bool, bool, x509.Certificate | None, list[x509.Certificate], str | None]:
    """Return (math-valid, content-digest-matches, signer, chain, error-code)."""
    try:
        content_info = cms.ContentInfo.load(signature_der, strict=True)
        if content_info["content_type"].native != "signed_data":
            return False, False, None, [], "CMS_CONTENT_TYPE_INVALID"
        signed_data = content_info["content"]
        if signed_data["encap_content_info"]["content"].native is not None:
            return False, False, None, [], "CMS_SIGNATURE_IS_NOT_DETACHED"
        signer_infos = signed_data["signer_infos"]
        if len(signer_infos) != 1:
            return False, False, None, [], "CMS_SIGNER_COUNT_INVALID"
        signer_info = signer_infos[0]
        if signer_info["digest_algorithm"]["algorithm"].native != "sha256":
            return False, False, None, [], "CMS_DIGEST_ALGORITHM_UNSUPPORTED"
        certificates = _cms_certificates(signed_data)
        signer_asn = _find_signer_certificate(signer_info, certificates)
        if signer_asn is None:
            return False, False, None, [], "CMS_SIGNER_CERTIFICATE_MISSING"
        signer_cert = x509.load_der_x509_certificate(signer_asn.dump())
        chain = [
            x509.load_der_x509_certificate(item.dump())
            for item in certificates
            if item.dump() != signer_asn.dump()
        ]
        digest_values = _signed_attribute_values(signer_info, "message_digest")
        content_types = _signed_attribute_values(signer_info, "content_type")
        digest_matches = len(digest_values) == 1 and digest_values[0] == hashlib.sha256(manifest_bytes).digest()
        if len(content_types) != 1 or content_types[0] != "data":
            return False, digest_matches, signer_cert, chain, "CMS_CONTENT_TYPE_ATTRIBUTE_INVALID"
        if signer_info["signature_algorithm"]["algorithm"].native != "rsassa_pkcs1v15":
            return False, digest_matches, signer_cert, chain, "CMS_SIGNATURE_ALGORITHM_UNSUPPORTED"
        signed_attrs = signer_info["signed_attrs"]
        if signed_attrs.native is None:
            return False, digest_matches, signer_cert, chain, "CMS_SIGNED_ATTRIBUTES_MISSING"
        signed_attrs_der = signed_attrs.untag().dump()
        signature = signer_info["signature"].native
        public_key = signer_cert.public_key()
        if not isinstance(public_key, rsa.RSAPublicKey):
            return False, digest_matches, signer_cert, chain, "CMS_SIGNER_KEY_TYPE_UNSUPPORTED"
        try:
            public_key.verify(signature, signed_attrs_der, padding.PKCS1v15(), hashes.SHA256())
        except Exception as exc:
            return False, digest_matches, signer_cert, chain, f"CMS_SIGNATURE_CRYPTOGRAPHIC_CHECK_FAILED ({type(exc).__name__})"
        return True, digest_matches, signer_cert, chain, None if digest_matches else "MANIFEST_DIGEST_MISMATCH"
    except Exception as exc:
        return False, False, None, [], f"CMS_SIGNATURE_INVALID ({type(exc).__name__})"


def _load_trust_roots(trust_roots: str | Path | Iterable[x509.Certificate] | None) -> list[x509.Certificate]:
    if trust_roots is None:
        return []
    if isinstance(trust_roots, (str, Path)):
        path = Path(trust_roots)
        if not path.is_file():
            raise FileNotFoundError("trust roots file not found")
        raw = path.read_bytes()
        try:
            certs = x509.load_pem_x509_certificates(raw)
        except ValueError:
            certs = [x509.load_der_x509_certificate(raw)]
        if not certs:
            raise ValueError("trust roots file contains no certificates")
        return certs
    roots: list[x509.Certificate] = []
    for item in trust_roots:
        if isinstance(item, x509.Certificate):
            roots.append(item)
        elif isinstance(item, bytes):
            try:
                roots.append(x509.load_pem_x509_certificate(item))
            except ValueError:
                roots.append(x509.load_der_x509_certificate(item))
        else:
            raise TypeError("trust_roots entries must be certificates or PEM/DER bytes")
    return roots


def _validate_certificate_chain(
    signer: x509.Certificate,
    intermediates: list[x509.Certificate],
    trust_roots: str | Path | Iterable[x509.Certificate] | None,
) -> tuple[str, str]:
    if trust_roots is None:
        return "TRUST_NOT_CHECKED", "NOT_CHECKED"
    try:
        roots = _load_trust_roots(trust_roots)
        if not roots:
            return "TRUST_NOT_CHECKED", "ROOTS_EMPTY"
    except Exception as exc:
        return "TRUST_NOT_CHECKED", f"TRUST_ROOTS_UNAVAILABLE ({type(exc).__name__})"
    try:
        from pyhanko_certvalidator import CertificateValidator, ValidationContext

        asn_roots = [asn1_x509.Certificate.load(item.public_bytes(Encoding.DER)) for item in roots]
        asn_intermediates = [asn1_x509.Certificate.load(item.public_bytes(Encoding.DER)) for item in intermediates]
        asn_signer = asn1_x509.Certificate.load(signer.public_bytes(Encoding.DER))
        context = ValidationContext(
            trust_roots=asn_roots,
            other_certs=asn_intermediates,
            moment=datetime.now(timezone.utc),
            allow_fetching=False,
            revocation_mode="soft-fail",
        )
        try:
            cert_usage = signer.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
            accepted_key_usage = {"digital_signature"} if cert_usage.digital_signature else {"non_repudiation"}
        except x509.ExtensionNotFound:
            accepted_key_usage = None
        validator = CertificateValidator(
            asn_signer,
            intermediate_certs=asn_intermediates,
            validation_context=context,
        )
        asyncio.run(validator.async_validate_usage(key_usage=accepted_key_usage))
        return "CERTIFICATE_CHAIN_VALID", "NOT_CHECKED"
    except ModuleNotFoundError:
        return "TRUST_NOT_CHECKED", "VALIDATOR_UNAVAILABLE"
    except Exception as exc:
        return "CERTIFICATE_CHAIN_UNTRUSTED", type(exc).__name__


def _verify_artifacts(
    manifest: dict[str, Any], manifest_directory: Path, *, snapshots: dict[str, os.stat_result] | None = None,
) -> tuple[str, list[dict[str, str]]]:
    """Check all declared artifacts. A proven mismatch outranks unavailable data."""
    schema = manifest["schema"]
    results: list[dict[str, str]] = []
    observed: set[tuple[int, int]] = set()
    for capture in manifest["captures"]:
        for kind in ARTIFACTS[schema]:
            name = capture[f"{kind}_file"]
            item = {"capture_id": capture["capture_id"], "artifact": kind, "file": name}
            results.append(item)
            try:
                data, info = _read_stable_file(manifest_directory / name)
            except FileNotFoundError:
                item["status"] = "MISSING"
                continue
            except ManifestSigningError as exc:
                item["status"] = "UNSAFE_PATH" if "UNSAFE" in str(exc) else "CHANGED_DURING_READ"
                continue
            except OSError as exc:
                item["status"] = "UNSAFE_PATH" if exc.errno in (errno.ELOOP, errno.ENOTDIR) else "READ_ERROR"
                continue
            identity = (info.st_dev, info.st_ino)
            if identity in observed:
                item["status"] = "AMBIGUOUS_REFERENCE"
            elif schema == V1 and kind == "metadata":
                # Never infer historical coverage from optional fields.
                item["status"] = "NOT_HASHED_BY_SCHEMA"
            else:
                item["sha256"] = hashlib.sha256(data).hexdigest()
                expected = capture[f"{kind}_sha256"].lower()
                item["status"] = "MATCH" if item["sha256"] == expected else "MISMATCH"
            if snapshots is not None and item["status"] == "MATCH":
                snapshots[name] = info
            observed.add(identity)

    statuses = {item["status"] for item in results}
    if statuses & {"MISMATCH", "UNSAFE_PATH", "AMBIGUOUS_REFERENCE"}:
        return "INTEGRITY_INVALID", results
    if schema == V1 or statuses != {"MATCH"}:
        return "INTEGRITY_INCOMPLETE", results
    return "INTEGRITY_COMPLETE", results


def _still_same_file(path: Path, expected: os.stat_result) -> bool:
    try:
        fd, current = _open_absolute_file(path)
        os.close(fd)
    except (OSError, ManifestSigningError):
        return False
    return _stat_identity(current) == _stat_identity(expected)


def verify_manifest_signature(
    manifest_path: str | Path,
    signature_path: str | Path | None = None,
    trust_roots: str | Path | Iterable[x509.Certificate] | None = None,
    expected_cert_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify exact-byte CMS integrity and return independent status fields."""
    manifest = Path(manifest_path)
    signature = Path(signature_path) if signature_path is not None else _default_signature_path(manifest)
    report: dict[str, Any] = {
        "manifest_path": str(manifest),
        "signature_path": str(signature),
        "manifest_sha256": None,
        "manifest_schema": None,
        "manifest_schema_status": "NOT_CHECKED",
        "signature_math_status": "NOT_CHECKED",
        "manifest_integrity": "UNVERIFIABLE",
        "artifact_integrity_status": "INTEGRITY_INVALID",
        "manifest_snapshot_status": "NOT_CHECKED",
        "signature_status": "NOT_CHECKED",
        "certificate_status": "NOT_CHECKED",
        "certificate_identity_status": "NOT_CHECKED",
        "certificate_chain_status": "TRUST_NOT_CHECKED",
        "revocation_status": "NOT_CHECKED",
        "signer_certificate_status": "NOT_CHECKED",
        "signer": {},
        "artifact_checks": [],
        "errors": [],
    }
    try:
        manifest_bytes, manifest_identity = _read_stable_file(manifest)
    except (OSError, ManifestSigningError) as exc:
        missing = isinstance(exc, FileNotFoundError)
        error = "MANIFEST_MISSING" if missing else "MANIFEST_READ_ERROR"
        report["manifest_integrity"] = error
        report["artifact_integrity_status"] = "INTEGRITY_INCOMPLETE"
        report["errors"].append(error)
        return report
    report["manifest_sha256"] = hashlib.sha256(manifest_bytes).hexdigest()
    snapshots: dict[str, os.stat_result] = {}
    signature_info = None
    try:
        manifest_doc = _parse_manifest(manifest_bytes)
        report["manifest_schema"] = manifest_doc["schema"]
        report["manifest_schema_status"] = "SCHEMA_VALID"
        report["record_id"] = manifest_doc["record_id"]
        report["artifact_integrity_status"], report["artifact_checks"] = _verify_artifacts(
            manifest_doc, manifest.parent, snapshots=snapshots,
        )
    except ManifestSigningError as exc:
        manifest_doc = None
        report["manifest_schema_status"] = "SCHEMA_INVALID"
        report["artifact_integrity_status"] = "INTEGRITY_INVALID"
        report["errors"].append(str(exc))

    def check_final_snapshot() -> None:
        for item in report["artifact_checks"]:
            name = item["file"]
            if name in snapshots and not _still_same_file(manifest.parent / name, snapshots[name]):
                item["status"] = "CHANGED_DURING_VERIFICATION"
                if report["artifact_integrity_status"] == "INTEGRITY_COMPLETE":
                    report["artifact_integrity_status"] = "INTEGRITY_INCOMPLETE"
        if signature_info is not None and not _still_same_file(signature, signature_info):
            report["signature_status"] = "SIGNATURE_INVALID"
            report["errors"].append("SIGNATURE_CHANGED_DURING_VERIFICATION")
        try:
            current_bytes, current_identity = _read_stable_file(manifest)
            changed = (
                hashlib.sha256(current_bytes).hexdigest() != report["manifest_sha256"]
                or _stat_identity(current_identity) != _stat_identity(manifest_identity)
            )
        except (OSError, ManifestSigningError):
            changed = True
        if changed:
            report["manifest_snapshot_status"] = "CHANGED_DURING_VERIFICATION"
            if report["artifact_integrity_status"] not in {"INTEGRITY_INVALID", "INTEGRITY_INCOMPLETE"}:
                report["artifact_integrity_status"] = "INTEGRITY_INCOMPLETE"
            if "MANIFEST_CHANGED_DURING_VERIFICATION" not in report["errors"]:
                report["errors"].append("MANIFEST_CHANGED_DURING_VERIFICATION")
        else:
            report["manifest_snapshot_status"] = "STABLE"

    try:
        signature_der, signature_info = _read_stable_file(signature)
    except FileNotFoundError:
        report["manifest_integrity"] = "UNVERIFIABLE"
        report["signature_status"] = "SIGNATURE_MISSING"
        report["errors"].append("SIGNATURE_MISSING")
        check_final_snapshot()
        return report
    except (OSError, ManifestSigningError):
        report["signature_status"] = "SIGNATURE_INVALID"
        report["errors"].append("SIGNATURE_READ_ERROR")
        check_final_snapshot()
        return report

    math_valid, digest_matches, signer, intermediates, error = _verify_cms(manifest_bytes, signature_der)
    if digest_matches:
        report["manifest_integrity"] = "MANIFEST_INTEGRITY_MATCH"
    elif error == "MANIFEST_DIGEST_MISMATCH" or (error and error.startswith("CMS_SIGNATURE_CRYPTOGRAPHIC_CHECK_FAILED")):
        report["manifest_integrity"] = "MANIFEST_INTEGRITY_MISMATCH"
    else:
        report["manifest_integrity"] = "UNVERIFIABLE"
    if math_valid:
        report["signature_math_status"] = "VALID"
    elif error and error.startswith("CMS_SIGNATURE_CRYPTOGRAPHIC_CHECK_FAILED"):
        report["signature_math_status"] = "INVALID"
    report["signature_status"] = "SIGNATURE_VALID" if math_valid and digest_matches else "SIGNATURE_INVALID"
    if error:
        report["errors"].append(error)
    if signer is None:
        report["certificate_status"] = "NOT_CHECKED"
        if error == "CMS_SIGNER_CERTIFICATE_MISSING":
            report["signer_certificate_status"] = "SIGNER_CERTIFICATE_MISSING"
            report["certificate_identity_status"] = "SIGNER_CERTIFICATE_MISSING"
        report["certificate_chain_status"] = "TRUST_NOT_CHECKED"
        report["revocation_status"] = "NOT_CHECKED"
        check_final_snapshot()
        return report

    report["signer_certificate_status"] = "SIGNER_CERTIFICATE_FOUND"
    signer_info = inspect_certificate(signer)
    report["signer"] = signer_info
    report["certificate_status"] = signer_info["certificate_validity"]
    report["certificate_usage"] = signer_info["certificate_usage"]
    if expected_cert_sha256 is not None:
        matches = signer_info["certificate_sha256"].lower() == expected_cert_sha256.replace(":", "").lower()
        report["certificate_identity_status"] = "CERTIFICATE_IDENTITY_MATCH" if matches else "CERTIFICATE_INVALID"
        if not matches:
            report["errors"].append("EXPECTED_CERTIFICATE_MISMATCH")
    else:
        report["certificate_identity_status"] = "CERTIFICATE_IDENTIFIED"
    chain_status, chain_detail = _validate_certificate_chain(signer, intermediates, trust_roots)
    report["certificate_chain_status"] = chain_status
    report["certificate_chain_detail"] = chain_detail
    # Check again after CMS processing to catch a late producer write.
    check_final_snapshot()
    return report


def inspect_signature(signature_path: str | Path) -> dict[str, Any]:
    path = Path(signature_path)
    if not path.is_file():
        raise ManifestSigningError("SIGNATURE_MISSING")
    try:
        content_info = cms.ContentInfo.load(path.read_bytes(), strict=True)
        if content_info["content_type"].native != "signed_data":
            raise ValueError("CMS_CONTENT_TYPE_INVALID")
        signed_data = content_info["content"]
        signer_infos = signed_data["signer_infos"]
        if len(signer_infos) != 1:
            raise ValueError("CMS_SIGNER_COUNT_INVALID")
        signer_asn = _find_signer_certificate(signer_infos[0], _cms_certificates(signed_data))
        if signer_asn is None:
            raise ValueError("CMS_SIGNER_CERTIFICATE_MISSING")
        cert = x509.load_der_x509_certificate(signer_asn.dump())
        return {
            "signature_path": str(path),
            "signature_format": "CMS/PKCS#7 detached DER",
            "detached": signed_data["encap_content_info"]["content"].native is None,
            "digest_algorithm": signer_infos[0]["digest_algorithm"]["algorithm"].native,
            "signature_algorithm": signer_infos[0]["signature_algorithm"]["algorithm"].native,
            "signer": inspect_certificate(cert),
        }
    except Exception as exc:
        raise ManifestSigningError(f"SIGNATURE_INVALID ({type(exc).__name__})") from None


def inspect_p12(p12_path: str | Path, password: str | bytes | None) -> dict[str, Any]:
    path = Path(p12_path)
    if not path.is_file():
        raise CertificateError("P12_NOT_FOUND")
    try:
        private_key, cert, _chain = pkcs12.load_key_and_certificates(path.read_bytes(), _password_bytes(password))
    except Exception as exc:
        raise CertificateError(f"P12_INVALID_OR_PASSWORD_REJECTED ({type(exc).__name__})") from None
    if private_key is None or cert is None:
        raise CertificateError("P12_MUST_CONTAIN_PRIVATE_KEY_AND_LEAF_CERTIFICATE")
    details = inspect_certificate(cert)
    details["private_key_present"] = True
    details["private_key_matches_certificate"] = (
        check_key_certificate_match(private_key, cert)
    )
    details["private_key_type"] = type(private_key).__name__
    details["private_key_bits"] = getattr(private_key, "key_size", None)
    return details


def _read_passphrase_file(path: str | Path) -> bytes:
    pass_path = Path(path)
    try:
        info = pass_path.stat(follow_symlinks=False)
    except OSError:
        raise ManifestSigningError("PASSPHRASE_FILE_UNAVAILABLE") from None
    if not stat.S_ISREG(info.st_mode) or pass_path.is_symlink():
        raise ManifestSigningError("PASSPHRASE_FILE_MUST_BE_A_REGULAR_NON_SYMLINK_FILE")
    if os.name != "nt" and info.st_mode & 0o077:
        raise ManifestSigningError("PASSPHRASE_FILE_PERMISSIONS_MUST_EXCLUDE_GROUP_AND_OTHER")
    try:
        value = pass_path.read_bytes()
    except OSError:
        raise ManifestSigningError("PASSPHRASE_FILE_UNREADABLE") from None
    if value.endswith(b"\r\n"):
        value = value[:-2]
    elif value.endswith((b"\n", b"\r")):
        value = value[:-1]
    return value


def _get_passphrase(pass_file: str | None) -> bytes:
    if pass_file:
        return _read_passphrase_file(pass_file)
    env_value = os.environ.get("GIGA_MANIFEST_P12_PASSWORD")
    if env_value is not None:
        return env_value.encode("utf-8")
    if sys.stdin.isatty():
        import getpass

        return getpass.getpass("PKCS#12 password: ").encode("utf-8")
    raise ManifestSigningError("PASSPHRASE_REQUIRED_USE_SECURE_FILE_ENV_OR_TTY_PROMPT")


def _json_print(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Firma detached CMS de manifiestos IV Browser (sin iniciar Chromium).")
    sub = parser.add_subparsers(dest="command", required=True)

    sign = sub.add_parser("sign", help="Firma los bytes exactos de un manifest.json v1 o v2.")
    sign.add_argument("--manifest", required=True, help="Ruta al manifest.json original.")
    sign.add_argument("--p12", required=True, help="PKCS#12 con clave privada y certificado firmante.")
    sign.add_argument("--p12-pass-file", default=None, help="Archivo de contraseña protegido (sin pasar la contraseña en argv).")
    sign.add_argument("--signature", default=None, help="Ruta .p7s; por defecto, manifest.json.p7s junto al manifiesto.")

    verify = sub.add_parser("verify", help="Verifica CMS y archivos v1/v2. La cobertura de v1 siempre es limitada.")
    verify.add_argument("--manifest", required=True, help="Ruta al manifest.json recibido.")
    verify.add_argument("--signature", default=None, help="Ruta .p7s (por defecto, manifest.json.p7s).")
    verify.add_argument("--trust-roots", default=None, help="Bundle PEM de raíces de confianza; no se consulta la red.")
    verify.add_argument("--expected-cert-sha256", default=None, help="Huella SHA-256 esperada del certificado (opcional).")

    modes = verify.add_mutually_exclusive_group()
    modes.add_argument("--policy", type=Path, help="Perfil JSON estricto local y explícito.")
    modes.add_argument("--integrity-json", action="store_true", help="Solo integridad de archivos.")

    inspect = sub.add_parser("inspect", help="Inspecciona certificado o identidad CMS sin firmar.")
    choice = inspect.add_mutually_exclusive_group(required=True)
    choice.add_argument("--signature", default=None, help="Inspecciona el CMS detached existente.")
    choice.add_argument("--p12", default=None, help="Inspecciona certificado/clave del PKCS#12 sin exportarla.")
    inspect.add_argument("--p12-pass-file", default=None, help="Archivo de contraseña protegido para --p12.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "sign":
            result = sign_manifest(
                args.manifest,
                args.p12,
                _get_passphrase(args.p12_pass_file),
                args.signature,
            )
            _json_print(result)
            return 0
        if args.command == "verify":
            if args.policy or args.integrity_json:
                if args.trust_roots or args.expected_cert_sha256:
                    parser.error("Use las anclas e identidad del perfil JSON")
                if not __package__:
                    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
                from iv_browser.validation import evaluate
                result, code = evaluate(args.manifest, args.policy, signature=args.signature)
                _json_print(result)
                return code
            result = verify_manifest_signature(
                args.manifest,
                args.signature,
                args.trust_roots,
                args.expected_cert_sha256,
            )
            _json_print(result)
            good = (
                result["signature_status"] == "SIGNATURE_VALID"
                and result["manifest_integrity"] == "MANIFEST_INTEGRITY_MATCH"
                and result.get("manifest_schema_status") == "SCHEMA_VALID"
                and result.get("artifact_integrity_status") == "INTEGRITY_COMPLETE"
                and result.get("manifest_snapshot_status") == "STABLE"
                and result["certificate_status"] == "CERTIFICATE_VALID"
                and result.get("certificate_usage") == "SIGNING_USAGE_ALLOWED"
                and result["certificate_identity_status"] in {"NOT_CHECKED", "CERTIFICATE_IDENTIFIED", "CERTIFICATE_IDENTITY_MATCH"}
                and result["signer"]["algorithm_status"] == "ALGORITHM_ALLOWED_RSA_SHA256"
                and (args.trust_roots is None or result["certificate_chain_status"] == "CERTIFICATE_CHAIN_VALID")
                and all(item.get("status") == "MATCH" for item in result.get("artifact_checks", []))
            )
            return 0 if good else 2
        if args.command == "inspect":
            result = inspect_signature(args.signature) if args.signature else inspect_p12(args.p12, _get_passphrase(args.p12_pass_file))
            _json_print(result)
            return 0
        parser.error("Unsupported command")
    except (ManifestSigningError, OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
