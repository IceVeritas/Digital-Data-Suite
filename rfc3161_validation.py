# Copyright (C) 2026 Atanas Atanasov (IceVeritas)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""IV Browser. Preservación independiente, sellado de copias y cierre verificable."""
"""Strict RFC 3161 request and validation helpers for Web_Audit."""
from __future__ import annotations

import asyncio
import hashlib
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from asn1crypto import cms, tsp
from pyhanko.keys import load_certs_from_pemder
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.timestamps import HTTPTimeStamper, TimestampRequestError
from pyhanko.sign.validation import KeyUsageConstraints
from pyhanko.sign.validation.pdf_embedded import async_validate_pdf_signature
from pyhanko.sign.validation.generic_cms import validate_tst_signed_data
from pyhanko.sign.validation.status import TimestampSignatureStatus
from pyhanko_certvalidator import ValidationContext

DEFAULT_TRUST_BUNDLE = Path("/etc/ssl/certs/DigiCert_Trusted_Root_G4.pem")
DEFAULT_SIGNER_TRUST_BUNDLE = Path("/etc/ssl/certs/ca-certificates.crt")
DEFAULT_TSA_URL = "http://timestamp.digicert.com"
RFC3161_VALIDATION_VERSION = "1.2.0"
DEFAULT_DIGICERT_POLICY_OID = "2.16.840.1.114412.7.1"
REVOCATION_MODE = "hard-fail"
REVOCATION_FETCHING = True
MAX_FUTURE_SKEW = timedelta(minutes=5)
MAX_ACCURACY_SECONDS = 60.0
ALLOWED_HASH_ALGORITHMS = frozenset({"sha256", "sha384", "sha512"})


class RFC3161InvalidToken(ValueError):
    """A returned timestamp token failed a cryptographic or policy check."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class RFC3161TransportFailure(IOError):
    """The TSA could not return a usable successful response."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class TSAConfigurationError(ValueError):
    """Explicit TSA trust or policy configuration is missing or invalid."""


@dataclass(frozen=True)
class TSAValidationConfig:
    trust_roots_path: Path
    allowed_policy_oids: frozenset[str]
    revocation_mode: str = REVOCATION_MODE
    allow_fetching: bool = REVOCATION_FETCHING

    @classmethod
    def from_environment(cls) -> "TSAValidationConfig":
        roots_value = os.environ.get("GV_TSA_TRUST_ROOTS", "").strip()
        roots_path = Path(roots_value).expanduser() if roots_value else DEFAULT_TRUST_BUNDLE
        if not roots_path.is_file():
            raise TSAConfigurationError("TSA_TRUST_ROOTS_NOT_FOUND")
        policy_value = os.environ.get("GV_TSA_POLICY_OIDS", DEFAULT_DIGICERT_POLICY_OID)
        policy_oids = frozenset(item.strip() for item in policy_value.split(",") if item.strip())
        if not policy_oids or any(not _valid_oid(item) for item in policy_oids):
            raise TSAConfigurationError("TSA_POLICY_OID_INVALID")
        return cls(roots_path, policy_oids)

    def load_trust_roots(self) -> list[Any]:
        try:
            roots = list(load_certs_from_pemder([str(self.trust_roots_path)]))
        except Exception as exc:
            raise TSAConfigurationError("TSA_TRUST_ROOTS_UNREADABLE") from exc
        if not roots:
            raise TSAConfigurationError("TSA_TRUST_ROOTS_EMPTY")
        return roots

    def validation_context(self, *, best_signature_time: datetime | None = None) -> ValidationContext:
        return ValidationContext(
            trust_roots=self.load_trust_roots(),
            best_signature_time=best_signature_time,
            allow_fetching=self.allow_fetching,
            revocation_mode=self.revocation_mode,
        )


def _valid_oid(value: str) -> bool:
    parts = value.split(".")
    return len(parts) >= 2 and all(part.isdigit() for part in parts)


def resolve_timestamp_profile(cli_profile: str | None) -> str:
    """Resolve one profile; all explicitly set sources must agree."""
    configured: list[tuple[str, str]] = []
    if cli_profile:
        configured.append(("--timestamp-profile", cli_profile.strip().upper()))
    env_profile = os.environ.get("GV_TIMESTAMP_PROFILE", "").strip()
    if env_profile:
        configured.append(("GV_TIMESTAMP_PROFILE", env_profile.upper()))
    env_required = os.environ.get("TSA_REQUIRED")
    if env_required is not None:
        normalized = env_required.strip().lower()
        if normalized not in {"true", "false"}:
            raise ValueError("TSA_REQUIRED must be exactly true or false")
        configured.append(("TSA_REQUIRED", "TSA_REQUIRED" if normalized == "true" else "BITCOIN_FIRST"))
    for source, profile in configured:
        if profile not in {"BITCOIN_FIRST", "TSA_REQUIRED"}:
            raise ValueError(f"Invalid timestamp profile in {source}")
    profiles = {profile for _, profile in configured}
    if len(profiles) > 1:
        names = ", ".join(source for source, _ in configured)
        raise ValueError(f"Conflicting timestamp profile settings: {names}")
    return next(iter(profiles), "TSA_REQUIRED")


class ValidatingHTTPTimeStamper(HTTPTimeStamper):
    """HTTPTimeStamper that classifies transport, service, and nonce failures."""

    def __init__(self, url: str, timeout: int = 15):
        super().__init__(url=url, timeout=timeout)
        self.last_nonce: int | None = None
        self.last_token: cms.ContentInfo | None = None
        self.nonce_verified = False

    async def async_timestamp(self, message_digest: bytes, md_algorithm: str) -> cms.ContentInfo:
        nonce, request = self.request_cms(message_digest, md_algorithm)
        self.last_nonce = nonce
        try:
            response = await self.async_request_tsa_response(request)
        except (TimestampRequestError, asyncio.TimeoutError, TimeoutError, OSError) as exc:
            raise RFC3161TransportFailure(type(exc).__name__) from exc
        except Exception as exc:
            # Errors before a response is parsed are transport/HTTP failures.
            raise RFC3161TransportFailure(type(exc).__name__) from exc
        try:
            status = response["status"]["status"].native
            if status != "granted":
                raise RFC3161TransportFailure("TSA_REQUEST_REJECTED")
            token = response["time_stamp_token"]
            if token.native is None:
                raise RFC3161InvalidToken("TSA_TOKEN_MISSING")
            tst_info = _tst_info(token)
            received_nonce = tst_info["nonce"].native
            self.last_token = token
            if nonce is not None and received_nonce != nonce:
                raise RFC3161InvalidToken("TSA_NONCE_MISMATCH")
            if nonce is not None and received_nonce is None:
                raise RFC3161InvalidToken("TSA_NONCE_MISSING")
            self.nonce_verified = nonce is None or received_nonce == nonce
            return token
        except (RFC3161TransportFailure, RFC3161InvalidToken):
            raise
        except Exception as exc:
            raise RFC3161InvalidToken("TSA_RESPONSE_MALFORMED") from exc


def _tst_info(token: cms.ContentInfo) -> tsp.TSTInfo:
    try:
        value = token["content"]["encap_content_info"]["content"].parsed
    except Exception as exc:
        raise RFC3161InvalidToken("TSA_TSTINFO_MALFORMED") from exc
    if not isinstance(value, tsp.TSTInfo):
        raise RFC3161InvalidToken("TSA_TSTINFO_MISSING")
    return value


def _signer_certificate(signed_data: cms.SignedData):
    try:
        signer = signed_data["signer_infos"][0]
        sid = signer["sid"]
        chosen = sid.chosen
        for candidate in signed_data["certificates"]:
            if candidate.name != "certificate":
                continue
            cert = candidate.chosen
            if sid.name == "issuer_and_serial_number":
                if (cert.issuer.dump() == chosen["issuer"].dump()
                        and cert.serial_number == chosen["serial_number"].native):
                    return cert
            elif sid.name == "subject_key_identifier":
                try:
                    cert_ski = next(
                        ext["extn_value"].native
                        for ext in cert["tbs_certificate"]["extensions"]
                        if ext["extn_id"].native == "key_identifier"
                    )
                except (KeyError, StopIteration):
                    continue
                if cert_ski == chosen.native:
                    return cert
    except Exception as exc:
        raise RFC3161InvalidToken("TSA_SIGNER_CERTIFICATE_MISSING") from exc
    raise RFC3161InvalidToken("TSA_SIGNER_CERTIFICATE_MISSING")


def _check_eku_critical(cert) -> None:
    try:
        extension = next(
            ext for ext in cert["tbs_certificate"]["extensions"]
            if ext["extn_id"].native == "extended_key_usage"
        )
        purposes = extension["extn_value"].native
        if not extension["critical"].native or "time_stamping" not in purposes:
            raise RFC3161InvalidToken("TSA_EKU_INVALID")
    except RFC3161InvalidToken:
        raise
    except Exception as exc:
        raise RFC3161InvalidToken("TSA_EKU_MISSING") from exc


def _check_certificate_time(cert, gen_time: datetime) -> None:
    try:
        validity = cert["tbs_certificate"]["validity"]
        not_before = validity["not_before"].native
        not_after = validity["not_after"].native
        if gen_time < not_before or gen_time > not_after:
            raise RFC3161InvalidToken("TSA_CERTIFICATE_OUTSIDE_VALIDITY")
    except RFC3161InvalidToken:
        raise
    except Exception as exc:
        raise RFC3161InvalidToken("TSA_CERTIFICATE_TIME_INVALID") from exc


def _accuracy_seconds(tst: tsp.TSTInfo) -> float | None:
    try:
        accuracy = tst["accuracy"].native
    except Exception as exc:
        raise RFC3161InvalidToken("TSA_ACCURACY_MALFORMED") from exc
    if accuracy is None:
        return None
    seconds = float(accuracy.get("seconds") or 0)
    millis = float(accuracy.get("millis") or 0)
    micros = float(accuracy.get("micros") or 0)
    if millis >= 1000 or micros >= 1000 or min(seconds, millis, micros) < 0:
        raise RFC3161InvalidToken("TSA_ACCURACY_INVALID")
    total = seconds + millis / 1000.0 + micros / 1_000_000.0
    if total > MAX_ACCURACY_SECONDS:
        raise RFC3161InvalidToken("TSA_ACCURACY_EXCEEDS_POLICY")
    return total


def _check_time_and_policy(tst: tsp.TSTInfo, config: TSAValidationConfig) -> tuple[str, datetime, float | None]:
    try:
        policy_oid = tst["policy"].native
        gen_time = tst["gen_time"].native
    except Exception as exc:
        raise RFC3161InvalidToken("TSA_TIME_OR_POLICY_MISSING") from exc
    if policy_oid not in config.allowed_policy_oids:
        raise RFC3161InvalidToken("TSA_POLICY_NOT_ALLOWED")
    if not isinstance(gen_time, datetime) or gen_time.tzinfo is None:
        raise RFC3161InvalidToken("TSA_GENTIME_INVALID")
    if gen_time > datetime.now(timezone.utc) + MAX_FUTURE_SKEW:
        raise RFC3161InvalidToken("TSA_GENTIME_IN_FUTURE")
    return policy_oid, gen_time, _accuracy_seconds(tst)


def validate_timestamp_token(
    token: cms.ContentInfo,
    *,
    expected_imprint: bytes,
    expected_algorithm: str,
    expected_nonce: int | None,
    config: TSAValidationConfig,
) -> dict[str, Any]:
    """Validate token content, signer, EKU, trust path, policy, time, and revocation."""
    tst = _tst_info(token)
    try:
        algorithm = tst["message_imprint"]["hash_algorithm"]["algorithm"].native
        imprint = tst["message_imprint"]["hashed_message"].native
    except Exception as exc:
        raise RFC3161InvalidToken("TSA_MESSAGE_IMPRINT_MALFORMED") from exc
    if algorithm not in ALLOWED_HASH_ALGORITHMS:
        raise RFC3161InvalidToken("TSA_HASH_ALGORITHM_NOT_ALLOWED")
    if algorithm != expected_algorithm or imprint != expected_imprint:
        raise RFC3161InvalidToken("TSA_MESSAGE_IMPRINT_MISMATCH")
    try:
        received_nonce = tst["nonce"].native
    except Exception as exc:
        raise RFC3161InvalidToken("TSA_NONCE_MALFORMED") from exc
    if expected_nonce is not None and received_nonce != expected_nonce:
        raise RFC3161InvalidToken("TSA_NONCE_MISMATCH")

    policy_oid, gen_time, accuracy = _check_time_and_policy(tst, config)
    signed_data = token["content"]
    signer_cert = _signer_certificate(signed_data)
    _check_eku_critical(signer_cert)
    _check_certificate_time(signer_cert, gen_time)

    try:
        validation_context = config.validation_context(best_signature_time=gen_time)
        async def _validate_and_close_context():
            try:
                return await validate_tst_signed_data(
                    signed_data,
                    validation_context=validation_context,
                    expected_tst_imprint=lambda _algorithm: expected_imprint,
                )
            finally:
                await validation_context.aclose()

        status_args = asyncio.run(_validate_and_close_context())
        validation_status = TimestampSignatureStatus(**status_args)
    except Exception as exc:
        raise RFC3161InvalidToken("TSA_SIGNATURE_OR_CHAIN_INVALID") from exc
    if not validation_status.intact:
        raise RFC3161InvalidToken("TSA_SIGNATURE_OR_IMPRINT_INVALID")
    if not validation_status.valid or not validation_status.trusted:
        raise RFC3161InvalidToken("TSA_CERTIFICATE_CHAIN_INVALID")
    return {
        "status": "VALID",
        "message_imprint": "VALID",
        "cms_signature": "VALID",
        "tsa_certificate": "VALID",
        "tsa_eku_time_stamping_critical": "VALID",
        "trust_chain": "VALID",
        "policy_oid": policy_oid,
        "policy": "VALID",
        "nonce": "VALID" if expected_nonce is not None else "NOT_REQUESTED",
        "gen_time_utc": gen_time.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "gen_time": "VALID",
        "accuracy_seconds": accuracy,
        "accuracy": "VALID" if accuracy is not None else "UNSPECIFIED",
        "revocation": "VALID",
        "revocation_mode": config.revocation_mode,
        "trust_roots": str(config.trust_roots_path),
    }


def validate_pades_pdf(
    pdf_path: Path,
    *,
    config: TSAValidationConfig,
    tsa_requested: bool,
    nonce_verified_at_request: bool,
    tsa_request_state: str | None = None,
) -> dict[str, Any]:
    """Validate the PAdES signature and its RFC 3161 signature-time-stamp."""
    if not pdf_path.is_file():
        return {"signature_status": "INVALID", "timestamp_status": "FAILED", "error_code": "PADES_PDF_MISSING"}
    try:
        signer_context = ValidationContext(
            trust_roots=list(load_certs_from_pemder([str(DEFAULT_SIGNER_TRUST_BUNDLE)])),
            allow_fetching=False,
            revocation_mode="soft-fail",
        )
        tsa_context = config.validation_context()
        with pdf_path.open("rb") as stream:
            reader = PdfFileReader(stream)
            signatures = reader.embedded_signatures
            if not signatures:
                return {"signature_status": "INVALID", "timestamp_status": "INVALID" if tsa_requested else "NOT_CONFIGURED", "error_code": "PADES_SIGNATURE_MISSING"}
            async def _validate_and_close_contexts():
                try:
                    return [await async_validate_pdf_signature(
                        embedded,
                        signer_validation_context=signer_context,
                        ts_validation_context=tsa_context,
                        key_usage_settings=KeyUsageConstraints(key_usage=["digital_signature", "non_repudiation"], match_all_key_usages=False),
                    ) for embedded in signatures]
                finally:
                    await signer_context.aclose()
                    await tsa_context.aclose()

            statuses = asyncio.run(_validate_and_close_contexts())
            signature_valid = all(status.intact and status.valid and status.trusted for status in statuses)
            coverage = [getattr(status.coverage, "name", str(status.coverage)) for status in statuses]
            if not signature_valid:
                return {"signature_status": "INVALID", "timestamp_status": "INVALID" if tsa_requested else "NOT_CONFIGURED", "coverage": coverage, "error_code": "PADES_SIGNATURE_VALIDATION_FAILED"}
            if not tsa_requested:
                return {"signature_status": "VALID", "timestamp_status": "NOT_CONFIGURED", "coverage": coverage}
            if tsa_request_state == "INVALID":
                return {"signature_status": "VALID", "timestamp_status": "INVALID", "coverage": coverage, "error_code": "TSA_RESPONSE_INVALID"}
            if tsa_request_state == "FAILED":
                return {"signature_status": "VALID", "timestamp_status": "FAILED", "coverage": coverage, "error_code": "TSA_REQUEST_FAILED"}
            if any(status.timestamp_validity is None for status in statuses):
                return {"signature_status": "VALID", "timestamp_status": "FAILED", "coverage": coverage, "error_code": "PADES_TIMESTAMP_MISSING"}
            if not nonce_verified_at_request:
                return {"signature_status": "VALID", "timestamp_status": "INVALID", "coverage": coverage, "error_code": "TSA_NONCE_NOT_VERIFIED"}
            if not all(status.timestamp_validity.intact and status.timestamp_validity.valid and status.timestamp_validity.trusted for status in statuses):
                return {"signature_status": "VALID", "timestamp_status": "INVALID", "coverage": coverage, "error_code": "PADES_TIMESTAMP_VALIDATION_FAILED"}
            # PyHanko checked the CMS timestamp signature, EKU, path and revocation.
            # Inspect each token's TSTInfo for the configured policy/time/accuracy.
            for embedded in signatures:
                contents = embedded.sig_object["/Contents"].original_bytes
                signed = cms.ContentInfo.load(contents)["content"]
                signer_info = signed["signer_infos"][0]
                attrs = signer_info["unsigned_attrs"]
                ts_attrs = [attr for attr in attrs if attr["type"].native == "signature_time_stamp_token"]
                if not ts_attrs:
                    return {"signature_status": "VALID", "timestamp_status": "INVALID", "coverage": coverage, "error_code": "PADES_TIMESTAMP_MISSING"}
                token = ts_attrs[0]["values"][0]
                tst = _tst_info(token)
                policy_oid, gen_time, accuracy = _check_time_and_policy(tst, config)
                cert = _signer_certificate(token["content"])
                _check_eku_critical(cert)
                _check_certificate_time(cert, gen_time)
            return {
                "signature_status": "VALID",
                "timestamp_status": "VALID",
                "coverage": coverage,
                "nonce": "VALIDATED_AT_REQUEST",
                "policy_oid": policy_oid,
                "gen_time_utc": gen_time.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
                "accuracy_seconds": accuracy,
                "revocation": "VALID",
                "revocation_mode": config.revocation_mode,
                "trust_roots": str(config.trust_roots_path),
            }
    except RFC3161InvalidToken as exc:
        return {"signature_status": "VALID", "timestamp_status": "INVALID", "error_code": exc.code}
    except Exception as exc:
        return {"signature_status": "INVALID", "timestamp_status": "INVALID" if tsa_requested else "NOT_CONFIGURED", "error_code": type(exc).__name__}
