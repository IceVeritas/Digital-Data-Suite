# Copyright (C) 2026 Atanas Atanasov (IceVeritas)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""IV Browser strict offline profile. No system roots, remote lookups or writes."""
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from asn1crypto import cms, core, tsp
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from . import manifest_signing as records
from .offline_pki import Decision, require, validate_path, TSA_INTEROP


class Response(core.Sequence):
    # RFC 3161 permits rejection without a timeStampToken.
    _fields = [("status", tsp.PKIStatusInfo), ("token", cms.ContentInfo, {"optional": True})]


# RFC 3161 §§2.4.2, 3.4 require DER for TSTInfo and the HTTP reply.
# CMS permits BER for CertificateSet (RFC 5652 §§2, 10.2.3), which is
# outside the signed bytes. X.690 §11.6 still requires SET OF ordering
# for DER. This second schema is only a comparison probe. It preserves
# wire order at that single IMPLICIT [0] field during a forced DER dump.
# Never verify, hash, save or substitute the probe's output as evidence.
class _WireCertificates(core.SequenceOf):
    _child_spec = cms.CertificateChoices


class _WireSignedData(cms.SignedData):
    _fields = [(name, _WireCertificates if name == "certificates" else spec, *options)
               for name, spec, *options in cms.SignedData._fields]


class _WireToken(core.Sequence):
    _fields = [("content_type", cms.ContentType), ("content", _WireSignedData, {"explicit": 0})]


class _WireResponse(core.Sequence):
    _fields = [("status", tsp.PKIStatusInfo), ("token", _WireToken)]


def parse_json(raw):
    return json.loads(raw, object_pairs_hook=records._reject_duplicate_keys,
                      parse_constant=records._reject_nonfinite)


def read(path):
    return records._read_stable_file(Path(path).absolute())[0]


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def policy(path, protected):
    def outside(p):
        p = p.resolve(strict=True)
        require(not p.is_relative_to(protected), "EMBEDDED_TRUST_INPUT", "POLICY_REJECTED")
        return p

    source = outside(Path(path))
    raw = read(source)
    data = parse_json(raw)
    keys = {"signer_roots", "tsa_roots", "signer_sha256", "tsa_policy", "request", "response",
            "require_timestamp", "revocation", "allowed_algorithms", "tsa_profile"}
    require(isinstance(data, dict) and data.keys() <= keys and
            data.get("tsa_profile", "cp14") in ("cp14", TSA_INTEROP) and
            type(data.get("require_timestamp", True)) is bool and
            isinstance(data.get("revocation", {}), dict) and
            isinstance(data.get("allowed_algorithms", []), list),
            "CONFIG_INVALID", "POLICY_REJECTED")
    data["profile_sha256"] = sha(raw)
    data["read"] = lambda name: read(outside(source.parent / name))
    return data


def properties():
    return dict(signature_validity="NOT_CHECKED", signature_math="NOT_CHECKED",
                certificate_trust="NOT_CHECKED", certificate_validity="NOT_CHECKED",
                revocation_status="NOT_CHECKED", identity="NOT_CHECKED")


def der(cls, raw, code):
    try:
        obj = cls.load(raw, strict=True)
        require(obj.dump(force=True) == raw, code)
        return obj
    except (ValueError, TypeError, IndexError, KeyError) as exc:
        raise Decision(code) from exc


def _read_response(response, result):
    # dump(force=True) can mutate nested ASN.1 objects. Keep the primary
    # parse independent so the exact embedded token can be compared later.
    result["response_encoding"] = "NOT_ESTABLISHED"
    try:
        original = Response.load(response, strict=True)
        if Response.load(response, strict=True).dump(force=True) == response:
            result["response_encoding"] = "DER"
        else:
            probe = der(_WireResponse, response, "RESPONSE_DER")
            require(probe["token"]["content_type"].native == "signed_data", "RESPONSE_DER")
            certs = probe["token"]["content"]["certificates"]
            require(certs.native is not None and all(c.name == "certificate" for c in certs),
                    "RESPONSE_DER")
            members = [c.dump() for c in certs]
            require(members != sorted(members), "RESPONSE_DER")
            result["response_encoding"] = "NON_DER_CERTIFICATE_ORDER"
        return original
    except (ValueError, TypeError, IndexError, KeyError, AttributeError, OverflowError) as exc:
        raise Decision("RESPONSE_DER") from exc


def check_ess(attrs, leaf, required):
    names = {"signing_certificate", "signing_certificate_v2"} & attrs.keys()
    require(not required or names, "ESS_MISSING")
    for name in names:
        ident = attrs[name]["certs"][0]
        if name == "signing_certificate":
            digest = hashlib.sha1(leaf.dump()).digest()  # ESS v1 identifier only
        else:
            require(ident["hash_algorithm"]["algorithm"].native == "sha256",
                    "ESS_ALGORITHM", "POLICY_REJECTED")
            digest = hashlib.sha256(leaf.dump()).digest()
        require(ident["cert_hash"].native == digest, "ESS_MISMATCH")
        serial = ident["issuer_serial"]
        if serial.native is not None:
            issuers = serial["issuer"]
            require(serial["serial_number"].native == leaf.serial_number and len(issuers) == 1
                    and issuers[0].name == "directory_name"
                    and issuers[0].chosen.untag().dump() == leaf.issuer.dump(), "ESS_ISSUER")


def signed_bytes(raw, detached, config, result):
    """Standalone CMS always requires DER, including standalone TSA tokens."""
    ci = der(cms.ContentInfo, raw, "CMS_MALFORMED")
    return _verify_signed_data(ci, detached, config, result)


def _verify_signed_data(ci, detached, config, result):
    tsa = detached is None
    typ = "tst_info" if tsa else "data"
    require(ci["content_type"].native == "signed_data", "CMS_TYPE")
    sd = ci["content"]
    enc = sd["encap_content_info"]
    require(enc["content_type"].native == typ, "CMS_CONTENT_TYPE")
    require((enc["content"].native is not None) == tsa, "CMS_DETACHMENT")
    require(len(sd["signer_infos"]) == 1, "CMS_SIGNER_COUNT")
    si = sd["signer_infos"][0]
    sid = si["sid"]
    require(si["version"].native == ("v1" if sid.name == "issuer_and_serial_number" else "v3")
            and sd["version"].native == ("v3" if tsa or si["version"].native == "v3" else "v1"),
            "CMS_VERSION")
    alg = si["digest_algorithm"]
    sig = si["signature_algorithm"]
    require(alg["algorithm"].native == "sha256" and sig["algorithm"].native in
            ("sha256_rsa", "rsassa_pkcs1v15"), "CMS_UNSUPPORTED_ALGORITHM", "POLICY_REJECTED")
    require(alg["parameters"].native is None and sig["parameters"].native is None
            and len(sd["digest_algorithms"]) == 1
            and sd["digest_algorithms"][0].native == alg.native, "CMS_ALGORITHM_MISMATCH")
    certs = records._cms_certificates(sd)
    matches = [c for c in certs if records._find_signer_certificate(si, [c]) is not None]
    require(matches, "CMS_CERTIFICATE_MISSING", "INDETERMINATE")
    require(len(matches) == 1, "CMS_CERTIFICATE_AMBIGUOUS")
    if tsa:
        require(len(certs) == len(sd["certificates"]), "CMS_CERTIFICATE_TYPE")
        require(len({c.dump() for c in certs}) == len(certs), "CMS_CERTIFICATE_DUPLICATE")
        require(len({(c.issuer.dump(), c.serial_number) for c in certs}) == len(certs),
                "CMS_CERTIFICATE_AMBIGUOUS")
        for cert in certs:
            x509.load_der_x509_certificate(cert.dump())
    leaf = matches[0]
    attrs = {}
    for attr in si["signed_attrs"]:
        name = attr["type"].native
        require(name not in attrs and len(attr["values"]) == 1, "CMS_ATTRIBUTE_COUNT")
        attrs[name] = attr["values"][0]
    require("message_digest" in attrs and "content_type" in attrs
            and attrs["content_type"].native == typ, "CMS_ATTRIBUTES")
    if "cms_algorithm_protection" in attrs:
        cap = attrs["cms_algorithm_protection"]
        require(cap["digest_algorithm"].native == alg.native
                and cap["signature_algorithm"].native == sig.native
                and cap["mac_algorithm"].native is None, "CMS_ALGORITHM_PROTECTION")
    key = x509.load_der_x509_certificate(leaf.dump()).public_key()
    require(isinstance(key, rsa.RSAPublicKey), "CMS_INCOMPATIBLE_KEY", "POLICY_REJECTED")
    # RFC 5652 §5.4: verify the original DER attributes with SET OF tag.
    # Do not silently sort the received attributes before verification.
    wire_attrs = si["signed_attrs"].dump()
    require(wire_attrs[:1] == b"\xa0", "CMS_ATTRIBUTES")
    signed_attrs = b"\x31" + wire_attrs[1:]
    der(cms.CMSAttributes, signed_attrs, "CMS_ATTRIBUTES_DER")
    try:
        key.verify(si["signature"].native, signed_attrs,
                   padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        result.update(signature_math="INVALID", signature_validity="INVALID")
        raise Decision("CMS_SIGNATURE_INVALID") from None
    result["signature_math"] = "VALID"
    content = enc["content"].contents if tsa else detached
    result["digest_match"] = attrs["message_digest"].native == hashlib.sha256(content).digest()
    if not result["digest_match"]:
        result["signature_validity"] = "INVALID"
        raise Decision("CMS_CONTENT_MISMATCH")
    check_ess(attrs, leaf, tsa)
    result["signature_validity"] = "VALID"
    if "signing_time" in attrs:
        result["declared_signing_time"] = attrs["signing_time"].native.isoformat()
    require(key.key_size >= 2048 and "RSA-SHA256" in
            config.get("allowed_algorithms", ["RSA-SHA256"]), "ALGORITHM_DENIED", "POLICY_REJECTED")
    return leaf, [c for c in certs if c is not leaf], content


def timestamp(raw, request, response, manifest, receipt, config, now, result):
    result.update(request_sha256=sha(request), response_sha256=sha(response), token_sha256=sha(raw),
                  tsa_profile=config.get("tsa_profile", "cp14"))
    req = der(tsp.TimeStampReq, request, "REQUEST_DER")
    res = _read_response(response, result)
    require(res["status"]["status"].native == "granted" and
            res["status"]["fail_info"].native is None, "TSA_REJECTED")
    require(res["token"].native is not None, "TOKEN_ABSENT", "INDETERMINATE")
    require(res["token"].dump() == raw and response.endswith(raw), "RESPONSE_TOKEN_MISMATCH")
    require(res["token"]["content_type"].native == "signed_data", "CMS_TYPE")
    require(req["cert_req"].native or res["token"]["content"]["certificates"].native is None,
            "TSA_UNREQUESTED_CERTIFICATES")
    leaf, chain, content = _verify_signed_data(res["token"], None, config, result)
    tst = der(tsp.TSTInfo, content, "TST_INFO_DER")
    for item in (req, tst):
        require(item["version"].native == "v1" and not item["extensions"].native,
                "TSA_VERSION_OR_EXTENSIONS", "POLICY_REJECTED")
        imprint = item["message_imprint"]
        require(imprint["hash_algorithm"]["algorithm"].native == "sha256"
                and imprint["hash_algorithm"]["parameters"].native is None,
                "IMPRINT_ALGORITHM", "POLICY_REJECTED")
        require(imprint["hashed_message"].native.hex() == sha(manifest), "IMPRINT_MISMATCH")
    require(req["nonce"].native == tst["nonce"].native, "NONCE_MISMATCH")
    require(config.get("tsa_policy"), "TSA_POLICY_MISSING", "INDETERMINATE")
    require(req["req_policy"].native in (None, config["tsa_policy"]) and
            tst["policy"].dotted == config["tsa_policy"], "TSA_POLICY", "POLICY_REJECTED")
    moment = tst["gen_time"].native
    require(moment <= now and tst["serial_number"].native > 0, "TSA_TIME_OR_SERIAL")
    name = tst["tsa"]
    if name.native is not None:
        require(name.name == "directory_name" and name.chosen.untag().dump() == leaf.subject.dump(),
                "TSA_NAME")
    if tst["accuracy"].native:
        for unit, value in tst["accuracy"].native.items():
            if value is not None:
                require(value >= 0 if unit == "seconds" else 1 <= value <= 999, "TSA_ACCURACY")
    result.update(gen_time=moment.isoformat(), serial=tst["serial_number"].native,
                  policy=tst["policy"].dotted, nonce=tst["nonce"].native,
                  imprint=sha(manifest), imprint_algorithm="SHA-256")
    require(receipt.get("schema") == "iceveritas.rfc3161_receipt.v1" and
            receipt.get("generation_time_utc") == moment.isoformat().replace("+00:00", "Z")
            and receipt.get("status") == "TIMESTAMPED" and receipt.get("hash_algorithm") == "SHA-256"
            and receipt.get("manifest_sha256") == sha(manifest)
            and receipt.get("manifest_path") == "ingesta_manifest.json"
            and receipt.get("token_path") == "proofs/ingesta_manifest.tsr"
            and receipt.get("token_sha256") == sha(raw) and receipt.get("artifact_role") == "PROOF"
            and receipt.get("error_type") is None and receipt.get("tsa_url") is None,
            "RECEIPT_MISMATCH")
    result["tst_info_encoding"] = result["signed_attrs_encoding"] = "DER"
    if result["response_encoding"] != "DER":
        require(result["tsa_profile"] == TSA_INTEROP, "RESPONSE_DER", "POLICY_REJECTED")
    validate_path(config, leaf, chain, moment, now, result, tsa=True)
    return moment


def check_record(manifest, signature, config, moment, now, result, inventory=None):
    raw = read(manifest)
    doc = records._parse_manifest(raw)
    report = records.verify_manifest_signature(manifest, signature)
    result.update(manifest_coverage=report["artifact_integrity_status"],
                  schema=doc["schema"], declared_capture_times=[c.get("capture_utc") for c in doc["captures"]],
                  legacy_signature=report["signature_status"])
    require(report["manifest_snapshot_status"] == "STABLE" and report["manifest_sha256"] == sha(raw),
            "MANIFEST_UNSTABLE")
    require(result["manifest_coverage"] == "INTEGRITY_COMPLETE" and doc["schema"] == records.V2
            and doc["captures"], "COVERAGE_INCOMPLETE", "POLICY_REJECTED")
    if report["signature_status"] == "SIGNATURE_MISSING":
        result["signature_validity"] = "MISSING"
        raise Decision("SIGNATURE_MISSING", "POLICY_REJECTED")
    sig = read(signature)
    if inventory is not None:
        for path, data in ((manifest, raw), (signature, sig)):
            require(inventory.get(path) == sha(data), "UNBOUND_RECORD")
    leaf, chain, _ = signed_bytes(sig, raw, config, result)
    require(report["signature_status"] == "SIGNATURE_VALID", "LEGACY_SIGNATURE_INVALID")
    validate_path(config, leaf, chain, moment, now, result)
    require(read(signature) == sig and read(manifest) == raw and
            records.verify_manifest_signature(manifest, signature) == report, "RECORD_CHANGED")
    return {manifest, signature} | {manifest.parent / a["file"] for a in report["artifact_checks"]}


def evaluate(path, policy_file=None, *, run=False, signature=None):
    from modulos import ingesta_manifest as inv
    now = datetime.now(timezone.utc)
    target = Path(path).absolute()
    result = dict(schema="iceveritas.validation.v1", verified_at=now.isoformat(),
                  mode="strict" if policy_file is not None else "integrity", integrity="NOT_CHECKED",
                  timestamp_validity="NOT_CHECKED", temporal_evidence="NOT_ESTABLISHED",
                  tsa=properties(), records={})
    try:
        if run:
            validated = inv.verify_run(target)
            result["integrity"] = "VALID"
            result["portable"] = validated
            result["timestamp_validity"] = ("NOT_CONFIGURED" if
                validated["timestamp"] == "NOT_CONFIGURED" else "IMPRINT_ONLY")
            if policy_file is None:
                result["policy_result"] = "INTEGRITY_ONLY"
                return result, 0
        else:
            result["timestamp_validity"] = "NOT_APPLICABLE"
            report = records.verify_manifest_signature(target, signature)
            result["manifest"] = report
            result["integrity"] = report["artifact_integrity_status"]
            if policy_file is None:
                require(result["integrity"] == "INTEGRITY_COMPLETE" and
                        report["manifest_snapshot_status"] == "STABLE", "INTEGRITY_INCOMPLETE")
                result["policy_result"] = "INTEGRITY_ONLY"
                return result, 0
        protected = (target if run else target.parent).resolve()
        cfg = policy(policy_file, protected)
        result["profile_sha256"] = cfg["profile_sha256"]
        if run and cfg.get("tsa_profile") == TSA_INTEROP:
            result["mode"] = TSA_INTEROP
        needs_time = cfg.get("require_timestamp", True)
        result["require_timestamp"] = needs_time
        moment = now
        if run:
            manifest = target / inv.MANIFEST
            receipt = target / "proofs" / inv.RECEIPT
            raw, rec = read(manifest), read(receipt)
            doc = parse_json(raw)
            require(doc["run_id"] == validated["run_id"] and doc["records"] == validated["records"]
                    and parse_json(rec)["manifest_sha256"] == sha(raw),
                    "RUN_BINDING")
            if validated["timestamp"] == "TIMESTAMPED":
                require(cfg.get("request") and cfg.get("response"), "TSA_TRANSCRIPT_MISSING",
                        "INDETERMINATE")
                result["timestamp_validity"] = "NOT_ESTABLISHED"
                moment = timestamp(read(target / "proofs/ingesta_manifest.tsr"),
                                   cfg["read"](cfg["request"]), cfg["read"](cfg["response"]),
                                   raw, parse_json(rec), cfg, now, result["tsa"])
                result.update(timestamp_validity="VALID", temporal_evidence="INGESTA_MANIFEST_AT_GEN_TIME")
            inventory = {target / "originals" / a["relative_path"]: a["sha256"]
                         for a in doc["artifacts"] if a["location"] == "originals"}
            require(doc["records"], "NO_SIGNED_RECORDS", "POLICY_REJECTED")
            covered = set()
            for name in sorted(doc["records"]):
                record = target / "originals" / name
                row = result["records"][name] = properties()
                covered.update(check_record(record, records._default_signature_path(record),
                                            cfg, moment, now, row, inventory))
            require(covered == set(inventory), "UNSIGNED_ORIGINALS", "POLICY_REJECTED")
            require(inv.verify_run(target) == validated and read(manifest) == raw and
                    read(receipt) == rec, "RUN_CHANGED")
        else:
            row = result["records"][target.name] = properties()
            check_record(target, Path(signature) if signature else records._default_signature_path(target),
                         cfg, moment, now, row)
        require(not needs_time or result["timestamp_validity"] == "VALID",
                "TIMESTAMP_REQUIRED", "POLICY_REJECTED")
        result["policy_result"] = ("INTEROP_ACCEPTED" if result["tsa"].get("tsa_profile") == TSA_INTEROP
                                   else "STRICT_ACCEPTED")
        return result, 0
    except Decision as exc:
        result.update(policy_result=exc.result, diagnostic=exc.code)
    except OSError as exc:
        result.update(policy_result="INDETERMINATE", diagnostic=type(exc).__name__)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError, UnsupportedAlgorithm,
            x509.UnsupportedGeneralNameType, RecursionError,
            x509.ExtensionNotFound, x509.DuplicateExtension, records.ManifestSigningError,
            inv.Issue, EOFError, OverflowError) as exc:
        result.update(policy_result="INVALID", diagnostic=f"{type(exc).__name__}: {exc}")
    if result["integrity"] == "NOT_CHECKED":
        result["integrity"] = "UNVERIFIED"
    return result, 3 if result["policy_result"] == "INDETERMINATE" else 2

