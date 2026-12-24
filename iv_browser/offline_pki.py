# Copyright (C) 2026 Atanas Atanasov (IceVeritas)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline PKIX and revocation checks for the IV Browser strict profile."""
import asyncio
import hashlib
from datetime import timedelta

from asn1crypto import x509 as asn_cert
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU, SignatureAlgorithmOID
from pyhanko_certvalidator import CertificateValidator, ValidationContext
from pyhanko_certvalidator.errors import PathError, ValidationError


TSA_INTEROP = "interop-v1"


class Decision(ValueError):
    def __init__(self, code, result="INVALID"):
        self.code = code
        self.result = result
        super().__init__(code)


def require(condition, code, result="INVALID"):
    if not condition:
        raise Decision(code, result)


def fingerprint(cert):
    return cert.fingerprint(hashes.SHA256()).hex()


def check_window(start, end, moment, label, status):
    require(start <= moment, label + "_NOT_YET_VALID", status)
    require(end is not None, label + "_NO_NEXT_UPDATE", status)
    require(moment < end, label + "_EXPIRED", status)


def check_ocsp(raw, leaf, issuer, moment, now, row):
    response = ocsp.load_der_ocsp_response(raw)
    require(response.response_status == ocsp.OCSPResponseStatus.SUCCESSFUL,
            "OCSP_UNSUCCESSFUL", "INDETERMINATE")
    entries = list(response.responses)
    require(len(entries) == 1, "OCSP_COUNT")
    item = entries[0]
    require(not any(e.critical for e in response.extensions)
            and not any(e.critical for e in response.single_extensions), "OCSP_EXTENSION")
    expected = ocsp.OCSPRequestBuilder().add_certificate(leaf, issuer, item.hash_algorithm).build()
    require((item.serial_number, item.issuer_name_hash, item.issuer_key_hash)
            == (expected.serial_number, expected.issuer_name_hash, expected.issuer_key_hash),
            "OCSP_CERT_ID")
    # This profile only accepts responses signed directly by the issuing CA.
    key_id = x509.SubjectKeyIdentifier.from_public_key(issuer.public_key()).digest
    require((response.responder_name == issuer.subject if response.responder_name is not None
             else response.responder_key_hash == key_id), "OCSP_UNAUTHORIZED")
    require(issuer.extensions.get_extension_for_class(x509.KeyUsage).value.digital_signature,
            "OCSP_ISSUER_USAGE")
    require(response.signature_algorithm_oid == SignatureAlgorithmOID.RSA_WITH_SHA256,
            "OCSP_ALGORITHM", "POLICY_REJECTED")
    try:
        issuer.public_key().verify(response.signature, response.tbs_response_bytes,
                                   padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        raise Decision("OCSP_BAD_SIGNATURE") from None
    row.update(this_update=item.this_update_utc.isoformat(),
               produced_at=response.produced_at_utc.isoformat(),
               next_update=item.next_update_utc.isoformat() if item.next_update_utc else None)
    check_window(item.this_update_utc, item.next_update_utc, moment, "OCSP", "INDETERMINATE")
    require(item.this_update_utc <= response.produced_at_utc <= now
            and issuer.not_valid_before_utc <= response.produced_at_utc <= issuer.not_valid_after_utc,
            "OCSP_PRODUCED_AT", "INDETERMINATE")
    require(item.certificate_status != ocsp.OCSPCertStatus.UNKNOWN, "OCSP_UNKNOWN", "INDETERMINATE")
    return item.revocation_time_utc


def _full_direct_crl(idp, leaf):
    # RFC 5280 §6.3.3(b): only support direct, complete, all-reasons
    # CRLs. The signed distribution point must match a name in the
    # certificate. Never fetch the URL or infer scope from the file name.
    if (not idp.full_name or idp.relative_name or idp.indirect_crl or idp.only_some_reasons
            or idp.only_contains_user_certs or idp.only_contains_ca_certs
            or idp.only_contains_attribute_certs):
        return False
    try:
        points = leaf.extensions.get_extension_for_class(x509.CRLDistributionPoints).value
    except x509.ExtensionNotFound:
        return False
    return any(isinstance(name, x509.UniformResourceIdentifier) and name in idp.full_name
               for dp in points if dp.full_name and dp.crl_issuer is None and dp.reasons is None
               for name in dp.full_name)


def check_crl(raw, leaf, issuer, moment, row, *, interop=False, anchor_issued=False):
    crl = x509.load_der_x509_crl(raw)
    require(crl.issuer == issuer.subject, "CRL_WRONG_ISSUER")
    require(issuer.extensions.get_extension_for_class(x509.KeyUsage).value.crl_sign, "CRL_USAGE")
    require(crl.signature_algorithm_oid == SignatureAlgorithmOID.RSA_WITH_SHA256 or
            (interop and anchor_issued and crl.signature_algorithm_oid == SignatureAlgorithmOID.RSA_WITH_SHA384),
            "CRL_ALGORITHM", "POLICY_REJECTED")
    require(crl.is_signature_valid(issuer.public_key()), "CRL_BAD_SIGNATURE")
    row["signature_algorithm"] = crl.signature_algorithm_oid.dotted_string
    for e in crl.extensions:
        if interop and isinstance(e.value, x509.IssuingDistributionPoint):
            require(e.critical and _full_direct_crl(e.value, leaf),
                    "CRL_UNSUPPORTED_SCOPE", "INDETERMINATE")
            row["distribution_point"] = "MATCHED_FULL_DIRECT"
            continue
        require(not e.critical and not isinstance(e.value, (x509.DeltaCRLIndicator,
                x509.IssuingDistributionPoint)), "CRL_UNSUPPORTED_SCOPE", "INDETERMINATE")
        if isinstance(e.value, x509.AuthorityKeyIdentifier) and e.value.key_identifier:
            require(e.value.key_identifier == x509.SubjectKeyIdentifier.from_public_key(
                issuer.public_key()).digest, "CRL_KEY_ID")
    row.update(this_update=crl.last_update_utc.isoformat(),
               next_update=crl.next_update_utc.isoformat() if crl.next_update_utc else None)
    check_window(crl.last_update_utc, crl.next_update_utc, moment, "CRL", "INDETERMINATE")
    require(crl.last_update_utc >= issuer.not_valid_before_utc, "CRL_ISSUER_TIME")
    entry = crl.get_revoked_certificate_by_serial_number(leaf.serial_number)
    if entry is not None:
        require(not any(e.critical or isinstance(e.value, x509.CertificateIssuer)
                        for e in entry.extensions), "CRL_ENTRY_SCOPE", "INDETERMINATE")
        return entry.revocation_date_utc
    return None


def revocation(config, leaf, issuer, moment, now, row, *, interop=False, anchor_issued=False):
    evidence = config.get("revocation", {}).get(fingerprint(leaf))
    require(evidence, "REVOCATION_MISSING", "INDETERMINATE")
    require(isinstance(evidence, dict) and set(evidence) in ({"crl"}, {"ocsp"}),
            "REVOCATION_CONFIG", "POLICY_REJECTED")
    kind, path = next(iter(evidence.items()))
    raw = config["read"](path)
    row.update(method=kind, evidence_sha256=hashlib.sha256(raw).hexdigest())
    revoked = (check_crl(raw, leaf, issuer, moment, row, interop=interop,
                         anchor_issued=anchor_issued) if kind == "crl"
               else check_ocsp(raw, leaf, issuer, moment, now, row))
    if revoked:
        row["revoked_at"] = revoked.isoformat()
        require(revoked > moment, "REVOKED")
        raise Decision("REVOKED_LATER", "INDETERMINATE")
    row["status"] = "GOOD"


async def build_path(leaf, others, roots, moment):
    # Build and validate the path only. The mandatory offline evidence check
    # below runs on every non-anchor certificate in the selected path.
    ctx = ValidationContext(trust_roots=roots, moment=moment, time_tolerance=timedelta(0),
                            allow_fetching=False, revocation_mode="soft-fail")
    try:
        validator = CertificateValidator(leaf, intermediate_certs=others, validation_context=ctx)
        return await validator.async_validate_path()
    finally:
        if hasattr(ctx, "aclose"):
            await ctx.aclose()


def validate_path(config, leaf, others, moment, now, report, tsa=False):
    cert = x509.load_der_x509_certificate(leaf.dump())
    report.update(subject=cert.subject.rfc4514_string(), certificate_sha256=fingerprint(cert),
                  validation_time=moment.isoformat(), identity="DECLARED",
                  currently_valid=cert.not_valid_before_utc <= now <= cert.not_valid_after_utc)
    if moment < cert.not_valid_before_utc or moment > cert.not_valid_after_utc:
        status = "EXPIRED" if moment > cert.not_valid_after_utc else "NOT_YET_VALID"
        report["certificate_validity"] = status
        raise Decision("CERT_" + status, "POLICY_REJECTED")
    report["certificate_validity"] = "VALID"
    try:
        require(not cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca,
                "LEAF_CA", "POLICY_REJECTED")
        ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
        require(ku.digital_signature and not ku.key_cert_sign, "KEY_USAGE", "POLICY_REJECTED")
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        if tsa:
            require(eku.critical and list(eku.value) == [EKU.TIME_STAMPING],
                    "TSA_EKU", "POLICY_REJECTED")
        else:
            require(EKU.CODE_SIGNING in eku.value, "SIGNER_EKU", "POLICY_REJECTED")
    except x509.ExtensionNotFound:
        raise Decision("REQUIRED_EXTENSION_MISSING", "POLICY_REJECTED") from None

    if cert.subject == cert.issuer:
        try:
            cert.verify_directly_issued_by(cert)
        except InvalidSignature:
            raise Decision("SELF_ISSUED_UNSUPPORTED", "POLICY_REJECTED") from None
        raise Decision("SELF_SIGNED", "POLICY_REJECTED")
    for ext in cert.extensions:
        require(not ext.critical or not isinstance(ext.value, x509.UnrecognizedExtension),
                "UNKNOWN_CRITICAL_EXTENSION", "POLICY_REJECTED")
    path = config.get("tsa_roots" if tsa else "signer_roots")
    require(path, "TRUST_NOT_CONFIGURED", "INDETERMINATE")
    roots = [asn_cert.Certificate.load(c.public_bytes(Encoding.DER))
             for c in x509.load_pem_x509_certificates(config["read"](path))]
    require(roots, "ROOTS_EMPTY", "INDETERMINATE")
    report["certificate_trust"] = "UNTRUSTED"
    # Enforce explicit trust-anchor constraints even if not processed by PKIX.
    for anchor in roots:
        root = x509.load_der_x509_certificate(anchor.dump())
        constraints = root.extensions.get_extension_for_class(x509.BasicConstraints)
        require(constraints.critical and constraints.value.ca
                and root.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign,
                "ROOT_CONSTRAINTS", "POLICY_REJECTED")
    try:
        validated = asyncio.run(build_path(leaf, others, roots, moment))
    except PathError:
        if not any(c.subject == leaf.issuer for c in others + roots) and leaf.issuer != leaf.subject:
            raise Decision("ISSUER_MISSING", "INDETERMINATE") from None
        raise Decision("UNTRUSTED_PATH", "POLICY_REJECTED") from None
    except ValidationError as exc:
        raise Decision("PATH_" + type(exc).__name__, "POLICY_REJECTED") from None
    chain = [x509.load_der_x509_certificate(c.dump()) for c in validated.iter_certs(True)]
    require(len(chain) >= 2 and chain[0].public_bytes(Encoding.DER) in [c.dump() for c in roots]
            and chain[-1] == cert, "ANCHOR_MISMATCH")
    interop = tsa and config.get("tsa_profile") == TSA_INTEROP
    for i, current in enumerate(chain):
        key = current.public_key()
        # RFC 5280 §6.1: the external trust anchor is an input to path
        # validation. Permit RSA/SHA-384 only for its self-signature and
        # its directly issued CRL. CMS, child certs and CP14 stay SHA-256.
        anchor384 = (interop and i == 0 and current.subject == current.issuer
                     and current.signature_algorithm_oid == SignatureAlgorithmOID.RSA_WITH_SHA384)
        require(isinstance(key, rsa.RSAPublicKey) and key.key_size >= 2048
                and (current.signature_algorithm_oid == SignatureAlgorithmOID.RSA_WITH_SHA256 or anchor384),
                "CERT_ALGORITHM", "POLICY_REJECTED")
        if anchor384:
            try:
                current.verify_directly_issued_by(current)
            except InvalidSignature:
                raise Decision("ANCHOR_SIGNATURE_INVALID") from None
            report["anchor_self_signature"] = "RSA-SHA384"
        require(current.not_valid_before_utc <= moment <= current.not_valid_after_utc,
                "PATH_TIME", "POLICY_REJECTED")
        if current != cert:
            bc = current.extensions.get_extension_for_class(x509.BasicConstraints)
            require(bc.critical and bc.value.ca and (bc.value.path_length is None
                    or bc.value.path_length >= len(chain)-i-2)
                    and current.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign,
                    "CA_CONSTRAINTS", "POLICY_REJECTED")
            for ext in current.extensions:
                if isinstance(ext.value, x509.ExtendedKeyUsage):
                    require((EKU.TIME_STAMPING if tsa else EKU.CODE_SIGNING) in ext.value,
                            "CA_EKU", "POLICY_REJECTED")
                if i == 0 and ext.critical:
                    require(isinstance(ext.value, (x509.KeyUsage, x509.BasicConstraints,
                            x509.ExtendedKeyUsage)), "ANCHOR_CRITICAL_EXTENSION", "POLICY_REJECTED")
    report.update(certificate_trust="TRUSTED_PATH", path=[fingerprint(c) for c in chain])
    if not tsa:
        pin = config.get("signer_sha256")
        require(pin, "IDENTITY_NOT_CONFIGURED", "INDETERMINATE")
        require(pin == fingerprint(cert), "SIGNER_MISMATCH", "POLICY_REJECTED")
        report["identity"] = "PIN_MATCH"
    report["revocation"] = []
    for issuer, child in reversed(list(zip(chain, chain[1:]))):
        row = {"certificate": fingerprint(child)}
        report["revocation"].append(row)
        try:
            revocation(config, child, issuer, moment, now, row, interop=interop,
                       anchor_issued=issuer == chain[0])
        except Decision as exc:
            row["status"] = exc.code
            report["revocation_status"] = exc.code
            raise
    report["revocation_status"] = "GOOD"

