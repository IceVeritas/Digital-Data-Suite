#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# Copyright (C) 2026 Atanas Atanasov (IceVeritas)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
GigaVeritas Digital Evidence Framework - Blockchain Anchor (OpenTimestamps)
Project: GigaVeritas-Digital-Evidence-Framework | Brand: IceVeritas
Author: Atanas Bozhidarov Atanasov
Version: 1.3.0

Ancla criptográficamente la raíz de Merkle (SHA-256) en calendarios públicos de
OpenTimestamps. No requiere paquetes Python externos; para la integración RPC
usa el bitcoin-cli instalado localmente.
Subcomandos:
  - stamp   : Envía la merkle_root a calendarios OTS y genera .ots + JSON.
  - upgrade : Consulta los calendarios pendientes para completar la prueba de bloque Bitcoin.
  - verify  : Verifica las atestaciones OTS contra las cabeceras del Bitcoin Core local.
  - inspect : Analiza la estructura de un recibo .ots sin consultar Bitcoin Core.
"""

import argparse
from iv_browser.temporal_archive import save_new, save_text
import asyncio
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from bitcoin_rpc import BitcoinCoreRPC, BitcoinRPCConfig, BitcoinRPCError
PROGRAM_VERSION = "Blockchain Anchor V1.3.2"
SCHEMA_STAMP = "iceveritas.blockchain_anchor.v1"
SCHEMA_UPGRADE = "iceveritas.blockchain_upgrade.v1"
SCHEMA_VERIFY = "iceveritas.bitcoin_verification.v1"

# Cabecera mágica estándar del protocolo OpenTimestamps v1
OTS_HEADER_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
OTS_MAJOR_VERSION = b"\x01"
OTS_TAG_FORK = 0xFF
OTS_TAG_ATTESTATION = 0x00

# Etiquetas de atestación de 8 bytes (OpenTimestamps v1)
ATTESTATION_PENDING = bytes.fromhex("83dfe30d2ef90c8e")
ATTESTATION_BITCOIN = bytes.fromhex("0588960d73d71901")
ATTESTATION_LITECOIN = bytes.fromhex("06869a0d73d71901")
ATTESTATION_ETHEREUM = bytes.fromhex("30fe8087b5c7ea0d")

# Operaciones unarias (1 byte)
UNARY_OPS = {
    0x02: ("SHA1", lambda d: hashlib.sha1(d).digest()),
    0x03: ("RIPEMD160", lambda d: hashlib.new("ripemd160", d).digest()),
    0x08: ("SHA256", lambda d: hashlib.sha256(d).digest()),
    0x67: ("KECCAK256", None),
    0xF2: ("REVERSE", lambda d: d[::-1]),
    0xF3: ("HEXLIFY", lambda d: d.hex().encode("ascii")),
}

# Operaciones binarias con payload varbytes (1 byte + varbytes)
BINARY_OPS = {
    0xF0: ("APPEND", lambda d, arg: d + arg),
    0xF1: ("PREPEND", lambda d, arg: arg + d),
}

DEFAULT_CALENDARS = [
    "https://alice.btc.calendar.opentimestamps.org",
    "https://bob.btc.calendar.opentimestamps.org",
    "https://finney.calendar.eternitywall.com",
    "https://ots.btc.catallaxy.com",
]
DEFAULT_ANCHOR_DIR = Path.home() / "GigaVeritas" / "Blockchain_Anchor"


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_now_compact() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(filepath: Path) -> str:
    h = hashlib.sha256()
    with filepath.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Serialización / Deserialización de primitivas OpenTimestamps (varuint/varbytes)
# ---------------------------------------------------------------------------

class OTSStream:
    def __init__(self, data: bytes, pos: int = 0):
        self.data = data
        self.pos = pos

    def read_bytes(self, n: int) -> bytes:
        if self.pos + n > len(self.data):
            raise EOFError("Fin inesperado del flujo binario OTS.")
        out = self.data[self.pos : self.pos + n]
        self.pos += n
        return out

    def read_byte(self) -> int:
        return self.read_bytes(1)[0]

    def read_varuint(self) -> int:
        value = 0
        shift = 0
        while True:
            if shift > 63:
                raise ValueError("OTS integer too long")
            b = self.read_byte()
            value |= (b & 0x7F) << shift
            if not (b & 0x80):
                break
            shift += 7
        return value

    def read_varbytes(self) -> bytes:
        length = self.read_varuint()
        return self.read_bytes(length)


def encode_varuint(value: int) -> bytes:
    out = bytearray()
    while True:
        b = value & 0x7F
        value >>= 7
        if value:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def encode_varbytes(payload: bytes) -> bytes:
    return encode_varuint(len(payload)) + payload


# ---------------------------------------------------------------------------
# Parser y transformador del árbol de marcas de tiempo (Timestamp Tree)
# ---------------------------------------------------------------------------

def parse_timestamp_node(stream: OTSStream, current_digest: bytes) -> dict:
    """Parsea recursivamente un nodo del árbol OpenTimestamps a partir de current_digest."""
    branches = []
    while True:
        tag = stream.read_byte()
        if tag == OTS_TAG_FORK:
            branches.append(parse_branch(stream, current_digest))
        else:
            branches.append(parse_branch_from_tag(tag, stream, current_digest))
            break
    return {"digest": current_digest, "branches": branches}


def parse_branch(stream: OTSStream, current_digest: bytes) -> dict:
    tag = stream.read_byte()
    return parse_branch_from_tag(tag, stream, current_digest)


def parse_branch_from_tag(tag: int, stream: OTSStream, current_digest: bytes) -> dict:
    if tag == OTS_TAG_ATTESTATION:
        att_type = stream.read_bytes(8)
        payload = stream.read_varbytes()
        info = {"type": "attestation", "att_type": att_type, "payload": payload, "digest": current_digest}
        if att_type == ATTESTATION_PENDING:
            p_stream = OTSStream(payload)
            uri = p_stream.read_varbytes().decode("utf-8", errors="replace")
            if p_stream.pos != len(payload):
                raise ValueError("Payload de atestación pending malformado.")
            info["kind"] = "pending"
            info["calendar_uri"] = uri
        elif att_type == ATTESTATION_BITCOIN:
            p_stream = OTSStream(payload)
            height = p_stream.read_varuint()
            if p_stream.pos != len(payload):
                raise ValueError("Payload de atestación Bitcoin malformado.")
            info["kind"] = "bitcoin"
            info["block_height"] = height
        else:
            info["kind"] = f"unknown_{att_type.hex()}"
        return info

    if tag in UNARY_OPS:
        op_name, fn = UNARY_OPS[tag]
        next_digest = fn(current_digest) if fn else current_digest
        if len(next_digest) > 4096:
            raise ValueError("OTS operation too large")
        child = parse_timestamp_node(stream, next_digest)
        return {"type": "op", "tag": tag, "op_name": op_name, "arg": None, "child": child}

    if tag in BINARY_OPS:
        op_name, fn = BINARY_OPS[tag]
        arg = stream.read_varbytes()
        if len(current_digest) + len(arg) > 4096:
            raise ValueError("OTS operation too large")
        next_digest = fn(current_digest, arg)
        child = parse_timestamp_node(stream, next_digest)
        return {"type": "op", "tag": tag, "op_name": op_name, "arg": arg, "child": child}

    raise ValueError(f"Etiqueta de operación OTS desconocida: 0x{tag:02x}")


def serialize_timestamp_node(node: dict) -> bytes:
    """Serializa de nuevo un nodo del árbol OTS en formato binario estándar."""
    branches = node["branches"]
    buf = bytearray()
    for idx, br in enumerate(branches):
        if idx < len(branches) - 1:
            buf.append(OTS_TAG_FORK)
        buf.extend(serialize_branch(br))
    return bytes(buf)


def serialize_branch(br: dict) -> bytes:
    if br["type"] == "attestation":
        return bytes([OTS_TAG_ATTESTATION]) + br["att_type"] + encode_varbytes(br["payload"])
    if br["type"] == "raw_tail":
        return br["raw_bytes"]
    if br["type"] == "op":
        buf = bytearray([br["tag"]])
        if br["arg"] is not None:
            buf.extend(encode_varbytes(br["arg"]))
        buf.extend(serialize_timestamp_node(br["child"]))
        return bytes(buf)
    raise ValueError(f"Nodo desconocido al serializar: {br['type']}")


def collect_attestations(node: dict, out: list[dict]) -> None:
    for br in node["branches"]:
        if br["type"] == "attestation":
            out.append(br)
        elif br["type"] == "op":
            collect_attestations(br["child"], out)


def validate_calendar_proof(digest_bytes: bytes, proof_bytes: bytes) -> dict:
    """Parse and validate a calendar response as a complete OTS timestamp tree."""
    if len(digest_bytes) != 32:
        raise ValueError("El compromiso OTS debe ser un digest SHA-256 de 32 bytes.")
    stream = OTSStream(proof_bytes)
    tree = parse_timestamp_node(stream, digest_bytes)
    if stream.pos != len(proof_bytes):
        raise ValueError("La respuesta de calendario contiene bytes sobrantes.")
    attestations: list[dict] = []
    collect_attestations(tree, attestations)
    if not attestations or any(item.get("kind") not in {"pending", "bitcoin", "litecoin", "ethereum"} and not str(item.get("kind", "")).startswith("unknown_") for item in attestations):
        raise ValueError("La respuesta de calendario no contiene atestaciones OTS.")
    return {"tree": tree, "attestations": attestations}


# ---------------------------------------------------------------------------
# Comunicación HTTP con calendarios OpenTimestamps
# ---------------------------------------------------------------------------

def submit_to_calendar(calendar_url: str, digest_bytes: bytes, timeout: int = 15) -> bytes:
    endpoint = f"{calendar_url.rstrip('/')}/digest"
    req = urllib.request.Request(
        endpoint,
        data=digest_bytes,
        method="POST",
        headers={
            "Accept": "application/vnd.opentimestamps.v1",
            "Content-Type": "application/x-www-form-urlencoded",
            "User-Agent": "GigaVeritas-BlockchainAnchor/1.1.0",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status != 200:
            raise RuntimeError(f"HTTP {resp.status} desde {endpoint}")
        return resp.read()


def fetch_upgraded_timestamp(calendar_url: str, commitment_bytes: bytes, timeout: int = 15) -> bytes:
    endpoint = f"{calendar_url.rstrip('/')}/timestamp/{commitment_bytes.hex()}"
    req = urllib.request.Request(
        endpoint,
        method="GET",
        headers={
            "Accept": "application/vnd.opentimestamps.v1",
            "User-Agent": "GigaVeritas-BlockchainAnchor/1.1.0",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if resp.status != 200:
            raise RuntimeError(f"HTTP {resp.status} desde {endpoint}")
        return resp.read()


def build_ots_proof(digest_bytes: bytes, calendar_responses: list[bytes]) -> bytes:
    if not calendar_responses:
        raise ValueError("Se requiere al menos una respuesta de calendario válida.")

    buf = bytearray()
    buf.extend(OTS_HEADER_MAGIC)
    buf.extend(OTS_MAJOR_VERSION)
    buf.append(0x08)  # SHA256
    buf.extend(digest_bytes)

    for response in calendar_responses:
        validate_calendar_proof(digest_bytes, response)

    total = len(calendar_responses)
    for idx, cal_proof in enumerate(calendar_responses):
        if idx < total - 1:
            buf.append(OTS_TAG_FORK)
        buf.extend(cal_proof)

    return bytes(buf)


def build_bitcoin_rpc(args: argparse.Namespace) -> BitcoinCoreRPC:
    return BitcoinCoreRPC(BitcoinRPCConfig(
        bitcoin_cli=getattr(args, "bitcoin_cli", "/usr/local/bin/bitcoin-cli"),
        conf=getattr(args, "bitcoin_conf", "/etc/bitcoin/bitcoin.conf"),
        datadir=getattr(args, "bitcoin_datadir", str(Path.home() / ".bitcoin")),
        use_sudo=getattr(args, "bitcoin_sudo", False) and not getattr(args, "no_bitcoin_sudo", False),
        timeout_sec=getattr(args, "bitcoin_timeout", 20),
        noipcconnect=True,
    ))


def load_ots_receipt(ots_path: Path) -> tuple[bytes, int, int, bytes, dict]:
    return decode_ots(ots_path.read_bytes())


def decode_ots(raw: bytes) -> tuple[bytes, int, int, bytes, dict]:
    if not raw.startswith(OTS_HEADER_MAGIC):
        raise ValueError("Cabecera mágica OpenTimestamps no válida.")
    stream = OTSStream(raw, pos=len(OTS_HEADER_MAGIC))
    version, op_hash = stream.read_byte(), stream.read_byte()
    if version != 1 or op_hash != 0x08:
        raise ValueError(f"Versión ({version}) u operación hash (0x{op_hash:02x}) no soportada.")
    root = stream.read_bytes(32)
    tree = parse_timestamp_node(stream, root)
    if stream.pos != len(raw):
        raise ValueError("El recibo OTS contiene bytes sobrantes o estructura malformada.")
    return raw, version, op_hash, root, tree


def verify_tree_against_core(tree: dict, rpc: BitcoinCoreRPC, expected_chain: str = "main") -> dict:
    """Comprueba estrictamente las transformaciones y atestaciones Bitcoin de un árbol OTS."""
    attestations: list[dict] = []
    unsupported: list[str] = []

    def walk(node: dict) -> None:
        for branch in node["branches"]:
            if branch["type"] == "attestation":
                attestations.append(branch)
            elif branch["type"] == "op":
                tag = branch["tag"]
                if tag in UNARY_OPS:
                    unsupported_op = UNARY_OPS[tag][1] is None
                elif tag in BINARY_OPS:
                    unsupported_op = BINARY_OPS[tag][1] is None
                else:
                    unsupported_op = True
                if unsupported_op:
                    unsupported.append(branch.get("op_name", f"tag_0x{branch['tag']:02x}"))
                walk(branch["child"])

    walk(tree)
    if unsupported:
        return {"status": "UNSUPPORTED_OPERATION", "opentimestamps_status": "ERROR", "unsupported_operations": sorted(set(unsupported)), "attestations": []}

    bitcoin_atts = [a for a in attestations if a.get("kind") == "bitcoin"]
    pending_count = sum(1 for a in attestations if a.get("kind") == "pending")
    unknown_attestations = [a for a in attestations if a.get("kind") not in {"bitcoin", "pending"}]
    ots_status = "bitcoin_attestation_present" if bitcoin_atts else ("pending" if pending_count else "no_bitcoin_attestation")

    # A pending OTS proof has no Bitcoin block to inspect. Preserve its
    # pending state independently of whether a local Core node is available.
    if not bitcoin_atts:
        state = "PENDING" if pending_count or not unknown_attestations else "INVALID"
        return {
            "status": "PENDING" if state == "PENDING" else "UNSUPPORTED_ATTESTATION",
            "opentimestamps_status": state,
            "pending_attestations": pending_count,
            "unsupported_attestations": len(unknown_attestations),
            "bitcoin_node_status": "NOT_REQUIRED",
            "attestations": [],
        }

    try:
        before = rpc.node_snapshot()
        if before.get("chain") != expected_chain:
            return {"status": "WRONG_CHAIN", "opentimestamps_status": "ERROR", "expected_chain": expected_chain, "node": before, "attestations": []}
        if any(type(before.get(k)) is not int for k in ("blocks", "headers")) or not before.get("bestblockhash") or type(before.get("initialblockdownload")) is not bool:
            return {"status": "INCOMPLETE_NODE_STATE", "opentimestamps_status": "ERROR", "attestations": []}
        if before.get("initialblockdownload") or int(before.get("blocks") or 0) < int(before.get("headers") or 0):
            return {"status": "NODE_SYNCING", "opentimestamps_status": "ERROR", "node": before, "attestations": []}
        checked = []
        for attestation in bitcoin_atts:
            height = int(attestation["block_height"])
            digest = attestation["digest"]
            if height < 0 or height > int(before.get("blocks") or -1):
                checked.append({"height": height, "status": "NOT_CONFIRMED", "error": "BLOCK_HEIGHT_NOT_IN_LOCAL_CHAIN"})
                continue
            block_hash = rpc.getblockhash(height)
            header = rpc.getblockheader(block_hash)
            if rpc.getblockhash(height) != block_hash:
                checked.append({"height": height, "status": "CHAIN_CHANGED_DURING_CHECK", "block_hash": block_hash})
                continue
            if int(header.get("height", -1)) != height or header.get("hash") != block_hash:
                checked.append({"height": height, "status": "INVALID_HEADER_IDENTITY", "block_hash": block_hash})
                continue
            # Core expone merkleroot en hexadecimal convencional; OTS guarda bytes serializados del header.
            header_root = bytes.fromhex(header["merkleroot"])[::-1]
            matches = digest == header_root and int(header.get("confirmations", 0)) > 0
            checked.append({
                "height": height,
                "block_hash": block_hash,
                "header_merkle_root": header["merkleroot"],
                "ots_commitment": digest.hex(),
                "status": "VERIFIED" if matches else ("NOT_CONFIRMED" if digest == header_root else "INVALID_COMMITMENT"),
                "confirmations": int(header.get("confirmations", 0)),
            })
        after = rpc.node_snapshot()
        if (before.get("chain") != after.get("chain")
                or before.get("bestblockhash") != after.get("bestblockhash")
                or before.get("blocks") != after.get("blocks")
                or before.get("headers") != after.get("headers")
                or before.get("initialblockdownload") != after.get("initialblockdownload")):
            return {"status": "CHAIN_CHANGED_DURING_CHECK", "opentimestamps_status": "ERROR", "node_before": before, "node_after": after, "attestations": checked}
        if any(item["status"] == "CHAIN_CHANGED_DURING_CHECK" for item in checked):
            status = "CHAIN_CHANGED_DURING_CHECK"
        elif all(item["status"] == "VERIFIED" for item in checked) and not pending_count and not unknown_attestations:
            status = "VERIFIED"
        elif any(item["status"] == "VERIFIED" for item in checked):
            status = "PARTIALLY_VERIFIED"
        elif all(item["status"] == "NOT_CONFIRMED" for item in checked):
            status = "NOT_CONFIRMED"
        else:
            status = "INVALID"
        ots_state = {"VERIFIED": "CONFIRMED", "PARTIALLY_VERIFIED": "PARTIAL",
                     "NOT_CONFIRMED": "PENDING", "CHAIN_CHANGED_DURING_CHECK": "ERROR"}.get(status, "INVALID")
        return {
            "status": status,
            "opentimestamps_status": ots_state,
            "checked_utc": utc_now_iso(),
            "node": after,
            "expected_chain": expected_chain,
            "attestations": checked,
            "pending_attestations": pending_count,
        }
    except (BitcoinRPCError, KeyError, TypeError, ValueError) as exc:
        return {"status": "BITCOIN_CORE_UNAVAILABLE_OR_INVALID_RESPONSE", "opentimestamps_status": "ERROR", "ots_status": ots_status, "error": str(exc), "attestations": []}


def _safe_tsa_url(url: str) -> str:
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if parts.port:
            host = f"{host}:{parts.port}"
        return urlunsplit((parts.scheme, host, parts.path, "", ""))
    except ValueError:
        return "[invalid-url]"


def create_rfc3161_receipt(
    *,
    output_dir: Path,
    receipt_base: str,
    target_filename: str,
    target_type: str,
    imprint: bytes,
    tsa_url: str,
) -> dict:
    """Request and strictly validate a TSA token, preserving any returned token."""
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return {
            "schema": "iceveritas.rfc3161_artifact_receipt.v1",
            "status": "FAILED",
            "error_code": f"OUTPUT_DIR_{type(exc).__name__}",
            "target": {"filename": target_filename, "type": target_type, "message_imprint": imprint.hex()},
        }
    token_path = output_dir / f"{receipt_base}.tsr"
    metadata_path = output_dir / f"{receipt_base}.timestamp.json"
    from rfc3161_validation import (
        RFC3161InvalidToken, RFC3161TransportFailure, TSAConfigurationError,
        TSAValidationConfig, RFC3161_VALIDATION_VERSION, ValidatingHTTPTimeStamper,
        validate_timestamp_token,
    )
    config = None
    stamper = None
    token = None
    status = "FAILED"
    error_code = None
    validation = None
    try:
        config = TSAValidationConfig.from_environment()
        stamper = ValidatingHTTPTimeStamper(url=tsa_url, timeout=15)
        token = asyncio.run(stamper.async_timestamp(imprint, "sha256"))
        validation = validate_timestamp_token(
            token,
            expected_imprint=imprint,
            expected_algorithm="sha256",
            expected_nonce=stamper.last_nonce,
            config=config,
        )
        status = "VALID"
    except RFC3161InvalidToken as exc:
        status, error_code = "INVALID", exc.code
        token = token or (stamper.last_token if stamper else None)
    except RFC3161TransportFailure as exc:
        status, error_code = "FAILED", exc.code
        token = stamper.last_token if stamper else None
    except TSAConfigurationError as exc:
        status, error_code = "FAILED", str(exc)
    except Exception as exc:
        status, error_code = "FAILED", type(exc).__name__
        token = token or (stamper.last_token if stamper else None)

    token_bytes = token.dump() if token is not None else None
    token_sha256 = None
    if token_bytes is not None:
        try:
            with token_path.open("xb") as stream:
                stream.write(token_bytes)
                stream.flush()
                os.fsync(stream.fileno())
            token_sha256 = sha256_bytes(token_bytes)
        except FileExistsError:
            status, error_code = "FAILED", "TOKEN_PATH_ALREADY_EXISTS"
        except OSError as exc:
            status, error_code = "FAILED", type(exc).__name__

    details = {
        "schema": "iceveritas.rfc3161_artifact_receipt.v1",
        "validator_version": RFC3161_VALIDATION_VERSION,
        "status": status,
        "checked_utc": utc_now_iso(),
        "tsa_url": _safe_tsa_url(tsa_url),
        "target": {
            "filename": target_filename,
            "type": target_type,
            "hash_algorithm": "SHA-256",
            "message_imprint": imprint.hex(),
        },
        "token_path": token_path.name if token_sha256 else None,
        "token_sha256": token_sha256,
        "nonce": stamper.last_nonce if stamper else None,
        "generation_time_utc": validation.get("gen_time_utc") if validation else None,
        "policy_oid": validation.get("policy_oid") if validation else None,
        "accuracy_seconds": validation.get("accuracy_seconds") if validation else None,
        "validation": validation,
        "error_code": error_code,
        "metadata_path": metadata_path.name,
    }
    try:
        with metadata_path.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(details, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
    except FileExistsError:
        details["status"] = "FAILED"
        details["error_code"] = "METADATA_PATH_ALREADY_EXISTS"
    except OSError as exc:
        details["status"] = "FAILED"
        details["error_code"] = f"METADATA_WRITE_{type(exc).__name__}"
    return details


def resolve_tsa_url(args: argparse.Namespace) -> str:
    from rfc3161_validation import DEFAULT_TSA_URL
    configured = os.environ.get("TSA_URL") or None
    requested = getattr(args, "tsa_url", None)
    if configured and requested and configured != requested:
        raise ValueError("--tsa-url y TSA_URL contienen endpoints distintos.")
    return requested or configured or DEFAULT_TSA_URL


# ---------------------------------------------------------------------------
# Comandos CLI: stamp / upgrade / inspect
# ---------------------------------------------------------------------------

def cmd_stamp(args: argparse.Namespace) -> int:
    bundle_path = Path(args.bundle).resolve()
    if not bundle_path.is_file():
        print(f"[ERROR] No existe el archivo bundle de Merkle: {bundle_path}", file=sys.stderr)
        return 1

    rpc = build_bitcoin_rpc(args)
    try:
        core_snapshot = rpc.node_snapshot()
        if core_snapshot.get("chain") != args.expected_chain:
            core_preflight = {
                "status": "UNEXPECTED_CHAIN",
                "expected_chain": args.expected_chain,
                "node": core_snapshot,
            }
        elif core_snapshot.get("initialblockdownload"):
            core_preflight = {"status": "NODE_SYNCING", "expected_chain": args.expected_chain, "node": core_snapshot}
        else:
            core_preflight = {"status": "READY", "expected_chain": args.expected_chain, "node": core_snapshot}
    except BitcoinRPCError as exc:
        core_preflight = {"status": "UNAVAILABLE", "expected_chain": args.expected_chain, "error": str(exc)}
    if core_preflight["status"] != "READY":
        print(f"[INFO] Preflight local de Bitcoin Core: {core_preflight['status']}; se continuará con los calendarios OTS.")

    bundle_sha256 = sha256_file(bundle_path)
    with bundle_path.open("r", encoding="utf-8") as f:
        bundle_data = json.load(f)

    if bundle_data.get("schema") != "iceveritas.merkle_tree.v1":
        print(f"[ERROR] Esquema no soportado en bundle: {bundle_data.get('schema')}", file=sys.stderr)
        return 1

    merkle_root_hex = bundle_data["merkle_root"].strip().lower()
    if len(merkle_root_hex) != 64:
        print(f"[ERROR] merkle_root inválida: {merkle_root_hex}", file=sys.stderr)
        return 1

    digest_bytes = bytes.fromhex(merkle_root_hex)
    source_manifest = bundle_data.get("source_manifest", {})
    audit_id = source_manifest.get("audit_id", "UNKNOWN-AUDIT")

    out_dir = Path(args.output_dir).resolve() if args.output_dir else DEFAULT_ANCHOR_DIR
    out_dir.mkdir(parents=True, exist_ok=True)

    calendars = args.calendar if args.calendar else DEFAULT_CALENDARS
    calendar_results = []
    valid_proof_blobs = []

    print(f"[*] Anclando Merkle Root: {merkle_root_hex}")
    print(f"[*] Audit ID: {audit_id} | Hojas comprometidas: {bundle_data.get('leaf_count')}")

    for cal_url in calendars:
        try:
            blob = submit_to_calendar(cal_url, digest_bytes, timeout=args.timeout)
            parsed = validate_calendar_proof(digest_bytes, blob)
            valid_proof_blobs.append(blob)
            calendar_results.append({
                "calendar_url": cal_url,
                "status": "accepted",
                "response_bytes": len(blob),
                "response_sha256": sha256_bytes(blob),
                "attestations": [item.get("kind") for item in parsed["attestations"]],
                "error": None,
            })
            print(f"    [OK] {cal_url} ({len(blob)} bytes recibidos)")
        except Exception as exc:
            calendar_results.append({
                "calendar_url": cal_url,
                "status": "failed",
                "response_bytes": 0,
                "response_sha256": None,
                "error": str(exc),
            })
            print(f"    [WARN] {cal_url} -> {exc}", file=sys.stderr)

    if len(valid_proof_blobs) < args.min_calendars:
        print(
            f"[ERROR] Solo respondieron {len(valid_proof_blobs)} calendarios "
            f"(mínimo requerido: {args.min_calendars}).",
            file=sys.stderr,
        )
        return 2

    ts_compact = utc_now_compact()
    ts_iso = utc_now_iso()
    run_id = str(uuid.uuid4())

    ots_bytes = build_ots_proof(digest_bytes, valid_proof_blobs)
    ots_filename = f"merkle_root_{audit_id}_{ts_compact}.ots"
    ots_path = out_dir / ots_filename
    save_new(ots_path, ots_bytes)
    ots_sha256 = sha256_bytes(ots_bytes)
    if getattr(args, "no_rfc3161", False):
        rfc3161_receipt = {"status": "NOT_REQUESTED"}
    else:
        try:
            tsa_url = resolve_tsa_url(args)
        except ValueError as exc:
            print(f"[TSA_CONFIGURATION_ERROR] {exc}", file=sys.stderr)
            return 5
        rfc3161_receipt = create_rfc3161_receipt(
            output_dir=out_dir,
            receipt_base=ots_filename,
            target_filename=ots_filename,
            target_type="MERKLE_ROOT_SHA256",
            imprint=digest_bytes,
            tsa_url=tsa_url,
        )
    print(f"[*] RFC 3161 sobre raíz Merkle: {rfc3161_receipt['status']}")

    root_txt_filename = f"merkle_root_{audit_id}_{ts_compact}.sha256"
    root_txt_path = out_dir / root_txt_filename
    save_text(root_txt_path, f"{merkle_root_hex}  {bundle_path.name}\n", encoding="utf-8")

    anchor_record = {
        "schema": SCHEMA_STAMP,
        "project": "GigaVeritas-Digital-Evidence-Framework",
        "brand": "IceVeritas",
        "author": "Atanas Bozhidarov Atanasov",
        "program_version": PROGRAM_VERSION,
        "generated_utc": ts_iso,
        "run_id": run_id,
        "target_merkle_bundle": {
            "filename": bundle_path.name,
            "bundle_sha256": bundle_sha256,
            "merkle_root": merkle_root_hex,
            "leaf_count": bundle_data.get("leaf_count"),
            "tree_depth": bundle_data.get("tree_depth"),
            "audit_id": audit_id,
            "manifest_filename": source_manifest.get("filename"),
            "manifest_sha256": source_manifest.get("manifest_sha256"),
        },
        "opentimestamps": {
            "protocol_version": 1,
            "target_hash_algorithm": "SHA-256",
            "status": "PENDING",
            "ots_receipt_file": ots_filename,
            "ots_receipt_sha256": ots_sha256,
            "ots_receipt_size_bytes": len(ots_bytes),
            "root_digest_file": root_txt_filename,
            "calendars_accepted": len(valid_proof_blobs),
            "calendars_queried": len(calendars),
            "calendars": calendar_results,
        },
        "bitcoin_core_preflight": {
            **core_preflight,
            "checked_utc": ts_iso,
        },
        "rfc3161_timestamp": rfc3161_receipt,
        "overall_status": "PENDING" if rfc3161_receipt["status"] == "NOT_REQUESTED" else "PARTIAL",
    }

    anchor_json_filename = f"blockchain_anchor_{audit_id}_{ts_compact}.json"
    anchor_json_path = out_dir / anchor_json_filename
    save_text(anchor_json_path,
        json.dumps(anchor_record, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print(f"\n[SUCCESS] Sello OpenTimestamps generado:")
    print(f"  - Recibo binario OTS : {ots_path} (SHA-256: {ots_sha256})")
    print(f"  - Acta JSON          : {anchor_json_path}")
    print(f"  - Calendarios OK     : {len(valid_proof_blobs)}/{len(calendars)}")
    if rfc3161_receipt["status"] not in {"VALID", "NOT_REQUESTED"}:
        print(f"[TSA_{rfc3161_receipt['status']}] El recibo OTS se conservó; RFC 3161 mantiene su estado independiente.", file=sys.stderr)
    return 0


def upgrade_node_recursive(node: dict, timeout: int, report: list[dict], rpc: BitcoinCoreRPC, expected_chain: str) -> int:
    """Recorre el árbol OTS y sustituye atestaciones pendientes confirmadas por Bitcoin."""
    upgraded_count = 0
    new_branches = []

    for br in node["branches"]:
        if br["type"] == "attestation" and br.get("kind") == "pending":
            cal_uri = br["calendar_uri"]
            commitment = br["digest"]
            try:
                tail_bytes = fetch_upgraded_timestamp(cal_uri, commitment, timeout=timeout)
                # Parseamos la respuesta del calendario para verificar que contiene bloque Bitcoin
                sub_stream = OTSStream(tail_bytes)
                sub_tree = parse_timestamp_node(sub_stream, commitment)
                if sub_stream.pos != len(tail_bytes):
                    raise ValueError("La respuesta de calendario contiene bytes sobrantes.")
                sub_atts = []
                collect_attestations(sub_tree, sub_atts)
                btc_blocks = [a["block_height"] for a in sub_atts if a.get("kind") == "bitcoin"]
                core_verification = verify_tree_against_core(sub_tree, rpc, expected_chain)

                if btc_blocks and core_verification.get("status") == "VERIFIED":
                    # Reemplazamos la rama pendiente con las ramas confirmadas devueltas
                    for sub_br in sub_tree["branches"]:
                        new_branches.append(sub_br)
                    upgraded_count += 1
                    report.append({
                        "calendar_url": cal_uri,
                        "commitment_hex": commitment.hex(),
                        "status": "upgraded_to_bitcoin",
                        "bitcoin_block_heights": btc_blocks,
                        "bitcoin_core_verification": core_verification,
                        "error": None,
                    })
                    print(f"    [UPGRADED] {cal_uri} -> Confirmado en bloque Bitcoin #{btc_blocks[0]}")
                else:
                    new_branches.append(br)
                    verification_status = core_verification.get("status", "UNKNOWN")
                    report.append({
                        "calendar_url": cal_uri,
                        "commitment_hex": commitment.hex(),
                        "status": "bitcoin_verification_failed" if btc_blocks else "still_pending",
                        "bitcoin_block_heights": btc_blocks,
                        "bitcoin_core_verification": core_verification,
                        "error": (
                            f"El calendario devolvió atestación Bitcoin, pero Core no la verificó: {verification_status}."
                            if btc_blocks else "El calendario aún no devolvió una atestación de bloque Bitcoin."
                        ),
                    })
                    if btc_blocks:
                        print(f"    [VERIFY-FAILED] {cal_uri} -> atestación Bitcoin en {btc_blocks}; Core: {verification_status}")
                        if core_verification.get("error"):
                            print(f"                    {core_verification['error']}")
                    else:
                        print(f"    [PENDING]  {cal_uri} -> Aún sin atestación Bitcoin")
            except urllib.error.HTTPError as http_err:
                new_branches.append(br)
                msg = f"HTTP {http_err.code} (bloque aún pendiente de confirmación)" if http_err.code == 404 else str(http_err)
                report.append({
                    "calendar_url": cal_uri,
                    "commitment_hex": commitment.hex(),
                    "status": "still_pending",
                    "bitcoin_block_heights": [],
                    "error": msg,
                })
                print(f"    [PENDING]  {cal_uri} -> {msg}")
            except Exception as exc:
                new_branches.append(br)
                report.append({
                    "calendar_url": cal_uri,
                    "commitment_hex": commitment.hex(),
                    "status": "error",
                    "bitcoin_block_heights": [],
                    "error": str(exc),
                })
                print(f"    [WARN]     {cal_uri} -> {exc}", file=sys.stderr)
        elif br["type"] == "op":
            upgraded_count += upgrade_node_recursive(br["child"], timeout, report, rpc, expected_chain)
            new_branches.append(br)
        else:
            new_branches.append(br)

    node["branches"] = new_branches
    return upgraded_count


def cmd_upgrade(args: argparse.Namespace) -> int:
    ots_path = Path(args.ots).resolve()
    if not ots_path.is_file():
        print(f"[ERROR] No existe el archivo .ots: {ots_path}", file=sys.stderr)
        return 1

    try:
        raw, version, op_hash, root_digest, tree = load_ots_receipt(ots_path)
    except (ValueError, EOFError) as exc:
        print(f"[ERROR] Recibo OTS inválido: {exc}", file=sys.stderr)
        return 2

    rpc = build_bitcoin_rpc(args)
    try:
        core_snapshot = rpc.node_snapshot()
    except BitcoinRPCError as exc:
        print(f"[BITCOIN_CORE_UNAVAILABLE] No se actualiza el recibo: {exc}", file=sys.stderr)
        return 4
    if core_snapshot.get("chain") != args.expected_chain or core_snapshot.get("initialblockdownload"):
        print("[BITCOIN_CORE_NOT_READY] Cadena inesperada o nodo todavía en sincronización.", file=sys.stderr)
        return 4

    initial_atts = []
    collect_attestations(tree, initial_atts)
    already_btc = [a["block_height"] for a in initial_atts if a.get("kind") == "bitcoin"]
    pending_list = [a for a in initial_atts if a.get("kind") == "pending"]
    existing_verification = verify_tree_against_core(tree, rpc, args.expected_chain)

    print(f"[*] Inspeccionando recibo: {ots_path.name}")
    print(f"[*] Merkle Root comprometida: {root_digest.hex()}")
    print(f"[*] Atestaciones Bitcoin existentes: {len(already_btc)} | Pendientes: {len(pending_list)}")

    if not pending_list:
        if existing_verification.get("status") == "VERIFIED":
            ots_file_imprint = bytes.fromhex(sha256_bytes(raw))
            sidecar_path = ots_path.with_name(f"{ots_path.name}.timestamp.json")
            previous_receipt = {}
            if sidecar_path.is_file():
                try:
                    previous_receipt = json.loads(sidecar_path.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    previous_receipt = {}
            if (previous_receipt.get("status") == "VALID"
                    and previous_receipt.get("target", {}).get("type") == "OTS_FILE_SHA256"
                    and previous_receipt.get("target", {}).get("message_imprint") == ots_file_imprint.hex()):
                final_rfc3161 = previous_receipt
            elif getattr(args, "no_rfc3161", False):
                final_rfc3161 = {"status": "NOT_REQUESTED"}
            else:
                try:
                    tsa_url = resolve_tsa_url(args)
                except ValueError as exc:
                    print(f"[TSA_CONFIGURATION_ERROR] {exc}", file=sys.stderr)
                    return 5
                ts_compact = utc_now_compact()
                final_rfc3161 = create_rfc3161_receipt(
                    output_dir=Path(args.output_dir).resolve() if args.output_dir else DEFAULT_ANCHOR_DIR,
                    receipt_base=f"{ots_path.name}_final_{ts_compact}",
                    target_filename=ots_path.name,
                    target_type="OTS_FILE_SHA256",
                    imprint=ots_file_imprint,
                    tsa_url=tsa_url,
                )
        print(json.dumps({
            "status": existing_verification.get("status"),
            "message": "No quedan atestaciones pendientes.",
            "bitcoin_core_verification": existing_verification,
            "rfc3161_timestamp": final_rfc3161 if existing_verification.get("status") == "VERIFIED" else None,
        }, indent=2, ensure_ascii=False))
        if existing_verification.get("status") != "VERIFIED":
            return 3
        return 0

    report = []
    upgraded_count = upgrade_node_recursive(tree, timeout=args.timeout, report=report, rpc=rpc, expected_chain=args.expected_chain)

    if upgraded_count == 0:
        bitcoin_proofs = [item for item in report if item.get("bitcoin_block_heights")]
        if bitcoin_proofs:
            print("\n[BITCOIN_CORE_VERIFICATION_FAILED] Los calendarios devolvieron atestaciones Bitcoin, pero ninguna pasó la verificación local.")
            print(json.dumps({"calendar_checks": report}, indent=2, ensure_ascii=False))
        else:
            print("\n[INFO] Ningún calendario ha devuelto aún una atestación Bitcoin. Vuelve a ejecutar 'update' más tarde.")
        return 3

    out_dir = Path(args.output_dir).resolve() if args.output_dir else DEFAULT_ANCHOR_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    ts_compact = utc_now_compact()
    ts_iso = utc_now_iso()

    upgraded_bytes = (
        OTS_HEADER_MAGIC
        + bytes([version, op_hash])
        + root_digest
        + serialize_timestamp_node(tree)
    )

    final_atts = []
    collect_attestations(tree, final_atts)
    confirmed_blocks = sorted({a["block_height"] for a in final_atts if a.get("kind") == "bitcoin"})
    remaining_pending = sum(1 for a in final_atts if a.get("kind") == "pending")

    final_check = verify_tree_against_core(tree, rpc, args.expected_chain)
    complete = final_check["status"] == "VERIFIED"
    confirmed_blocks = sorted({row["height"] for row in final_check["attestations"]
                               if row["status"] == "VERIFIED"})

    upgraded_filename = f"{ots_path.stem}_upgraded_{ts_compact}.ots"
    upgraded_path = out_dir / upgraded_filename
    with upgraded_path.open("xb") as stream:
        stream.write(upgraded_bytes)
        stream.flush()
        os.fsync(stream.fileno())
    upgraded_sha256 = sha256_bytes(upgraded_bytes)
    if not complete or getattr(args, "no_rfc3161", False):
        rfc3161_receipt = {"status": "NOT_REQUESTED"}
    else:
        try:
            tsa_url = resolve_tsa_url(args)
        except ValueError as exc:
            print(f"[TSA_CONFIGURATION_ERROR] {exc}", file=sys.stderr)
            return 5
        rfc3161_receipt = create_rfc3161_receipt(
            output_dir=out_dir,
            receipt_base=upgraded_filename,
            target_filename=upgraded_filename,
            target_type="OTS_FILE_SHA256",
            imprint=bytes.fromhex(upgraded_sha256),
            tsa_url=tsa_url,
        )

    upgrade_record = {
        "schema": SCHEMA_UPGRADE,
        "project": "GigaVeritas-Digital-Evidence-Framework",
        "brand": "IceVeritas",
        "author": "Atanas Bozhidarov Atanasov",
        "program_version": PROGRAM_VERSION,
        "upgraded_utc": ts_iso,
        "run_id": str(uuid.uuid4()),
        "source_ots": {
            "filename": ots_path.name,
            "sha256": sha256_bytes(raw),
            "size_bytes": len(raw),
        },
        "upgraded_ots": {
            "filename": upgraded_filename,
            "sha256": upgraded_sha256,
            "size_bytes": len(upgraded_bytes),
            "merkle_root": root_digest.hex(),
            "status": "confirmed_in_bitcoin" if complete else "partial",
            "confirmed_bitcoin_blocks": confirmed_blocks,
            "calendars_upgraded_now": upgraded_count,
            "pending_attestations_remaining": remaining_pending,
        },
        "calendar_checks": report,
        "opentimestamps_verification": {"status": final_check["opentimestamps_status"]},
        "overall_status": "CONFIRMED" if complete and rfc3161_receipt["status"] == "VALID" else "PARTIAL",
        "rfc3161_timestamp": rfc3161_receipt,
        "bitcoin_core": {
            "status": "READY",
            "checked_utc": ts_iso,
            "expected_chain": args.expected_chain,
            "node": core_snapshot,
            "existing_receipt_verification": existing_verification,
            "updated_receipt_verification": final_check,
            "verification_policy": "Calendar-returned Bitcoin attestations are accepted only after local header Merkle-root verification.",
        },
    }

    upgrade_json_filename = f"blockchain_upgrade_{ots_path.stem}_{ts_compact}.json"
    upgrade_json_path = out_dir / upgrade_json_filename
    save_text(upgrade_json_path,
        json.dumps(upgrade_record, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print(f"Actualización OTS · {final_check['status']}")
    print(f"  - Nuevo archivo .ots   : {upgraded_path} (SHA-256: {upgraded_sha256})")
    print(f"  - Acta JSON upgrade    : {upgrade_json_path}")
    print(f"  - Bloques Bitcoin      : {confirmed_blocks}")
    print(f"  - Pendientes restantes : {remaining_pending}")
    print(f"  - RFC 3161             : {rfc3161_receipt['status']}")
    return 0 if complete else 4


def cmd_inspect(args: argparse.Namespace) -> int:
    ots_path = Path(args.ots).resolve()
    if not ots_path.is_file():
        print(f"[ERROR] No existe el archivo .ots: {ots_path}", file=sys.stderr)
        return 1

    try:
        raw, version, op_hash, root_digest, tree = load_ots_receipt(ots_path)
    except (ValueError, EOFError) as exc:
        print(json.dumps({"status": "INVALID", "error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2

    digest = root_digest.hex()

    print(f"[VALID OTS HEADER] Versión protocolo: {version} | Hash op: 0x{op_hash:02x}")
    print(f"  - Digest comprometido (Merkle Root): {digest}")
    print(f"  - Tamaño total del recibo          : {len(raw)} bytes")
    print(f"  - SHA-256 del archivo .ots         : {sha256_bytes(raw)}")

    atts: list[dict] = []
    collect_attestations(tree, atts)
    btc = [a["block_height"] for a in atts if a.get("kind") == "bitcoin"]
    pend = [a["calendar_uri"] for a in atts if a.get("kind") == "pending"]
    state = "PENDING" if pend else "BITCOIN_ATTESTATION_PRESENT_UNVERIFIED" if btc else "ERROR"
    print(f"  - Estado OTS estructural            : {state}")
    print(f"  - Atestaciones Bitcoin presentes    : {btc if btc else 'Ninguna'} (requieren verificación Core)")
    print(f"  - Atestaciones pendientes           : {len(pend)}")
    for uri in pend:
        print(f"      * {uri}")

    if args.expected_root:
        expected = args.expected_root.strip().lower()
        if digest == expected:
            print("[MATCH] El digest del .ots coincide exactamente con la raíz esperada.")
            return 0
        else:
            print(f"[MISMATCH] Esperado: {expected} | Encontrado: {digest}", file=sys.stderr)
            return 3
    return 0


def verify_rfc3161_for_ots(ots_path: Path, raw: bytes, root_digest: bytes) -> dict:
    sidecar_path = ots_path.with_name(f"{ots_path.name}.timestamp.json")
    if not sidecar_path.is_file():
        prefix = ots_path.name + "_final_"
        candidates = [p for p in ots_path.parent.iterdir() if p.name.startswith(prefix)
                      and p.name.endswith(".timestamp.json") and p.is_file()]
        if not candidates:
            return {"status": "NOT_FOUND", "metadata_path": str(sidecar_path)}
        if len(candidates) != 1:
            return {"status": "INVALID_METADATA", "error_code": "AMBIGUOUS_SIDECAR"}
        sidecar_path, = candidates
    from rfc3161_validation import (
        RFC3161InvalidToken, TSAConfigurationError, TSAValidationConfig, validate_timestamp_token,
    )
    try:
        metadata = json.loads(sidecar_path.read_text(encoding="utf-8"))
        if metadata.get("status") != "VALID":
            return {"status": metadata.get("status", "INVALID_METADATA"), "metadata_path": str(sidecar_path), "error_code": metadata.get("error_code")}
        target = metadata.get("target") or {}
        target_type = target.get("type")
        if target_type == "MERKLE_ROOT_SHA256":
            expected_imprint = root_digest
        elif target_type == "OTS_FILE_SHA256":
            expected_imprint = hashlib.sha256(raw).digest()
        else:
            return {"status": "INVALID_METADATA", "metadata_path": str(sidecar_path), "error_code": "RFC3161_TARGET_TYPE_UNKNOWN"}
        if target.get("message_imprint") != expected_imprint.hex():
            return {"status": "INVALID", "metadata_path": str(sidecar_path), "error_code": "RFC3161_IMPRINT_METADATA_MISMATCH"}
        token_value = metadata.get("token_path")
        if not token_value:
            return {"status": "INVALID", "metadata_path": str(sidecar_path), "error_code": "RFC3161_TOKEN_PATH_MISSING"}
        token_path = Path(token_value)
        # A relocated receipt must not redirect verification to its old host.
        if token_path.is_absolute():
            token_path = Path(token_path.name)
        if token_path.name != str(token_path):
            return {"status": "INVALID_METADATA", "error_code": "TOKEN_PATH_INVALID"}
        token_path = sidecar_path.parent / token_path
        from iv_browser.validation import read, records
        try:
            token_bytes = read(token_path)
        except records.ManifestSigningError:
            return {"status": "INVALID_METADATA", "error_code": "TOKEN_PATH_INVALID"}
        if sha256_bytes(token_bytes) != metadata.get("token_sha256"):
            return {"status": "INVALID", "metadata_path": str(sidecar_path), "token_path": str(token_path), "error_code": "RFC3161_TOKEN_HASH_MISMATCH"}
        from asn1crypto import cms
        token = cms.ContentInfo.load(token_bytes)
        config = TSAValidationConfig.from_environment()
        validation = validate_timestamp_token(
            token,
            expected_imprint=expected_imprint,
            expected_algorithm="sha256",
            expected_nonce=metadata.get("nonce"),
            config=config,
        )
        return {
            "status": "VALID",
            "metadata_path": str(sidecar_path),
            "token_path": str(token_path),
            "token_sha256": metadata["token_sha256"],
            "target_type": target_type,
            "generation_time_utc": validation["gen_time_utc"],
            "policy_oid": validation["policy_oid"],
            "validation": validation,
        }
    except RFC3161InvalidToken as exc:
        return {"status": "INVALID", "metadata_path": str(sidecar_path), "error_code": exc.code}
    except (TSAConfigurationError, OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        return {"status": "FAILED", "metadata_path": str(sidecar_path), "error_code": str(exc) or type(exc).__name__}


def cmd_verify(args: argparse.Namespace) -> int:
    ots_path = Path(args.ots).resolve()
    if not ots_path.is_file():
        print(f"[ERROR] No existe el archivo .ots: {ots_path}", file=sys.stderr)
        return 1
    try:
        raw, _version, _op_hash, root_digest, tree = load_ots_receipt(ots_path)
    except (ValueError, EOFError) as exc:
        print(json.dumps({
            "schema": SCHEMA_VERIFY,
            "overall_status": "INVALID",
            "opentimestamps": {"status": "INVALID"},
            "bitcoin_verification": {"status": "NOT_CHECKED"},
            "rfc3161_verification": {"status": "NOT_CHECKED"},
            "error": str(exc),
        }, ensure_ascii=False))
        return 2

    result = {
        "schema": SCHEMA_VERIFY,
        "program_version": PROGRAM_VERSION,
        "checked_utc": utc_now_iso(),
        "receipt": {
            "filename": ots_path.name,
            "path": str(ots_path),
            "sha256": sha256_bytes(raw),
            "size_bytes": len(raw),
            "ots_commitment": root_digest.hex(),
        },
        "integrity_type": "OpenTimestamps Bitcoin header Merkle-root commitment verified against local Bitcoin Core",
    }
    rfc3161_validation = verify_rfc3161_for_ots(ots_path, raw, root_digest)
    result["rfc3161_verification"] = rfc3161_validation
    try:
        validation = verify_tree_against_core(tree, build_bitcoin_rpc(args), args.expected_chain)
    except (BitcoinRPCError, OSError) as exc:
        validation = {"status": "BITCOIN_CORE_UNAVAILABLE", "error": str(exc), "attestations": []}
    result["bitcoin_verification"] = validation
    result["opentimestamps"] = {
        "status": validation.get("opentimestamps_status", "ERROR"),
        "bitcoin_attestation_status": validation.get("status", "ERROR"),
    }

    output_dir = Path(args.output_dir).resolve() if args.output_dir else DEFAULT_ANCHOR_DIR
    try:
        output_dir.mkdir(parents=True, exist_ok=True)
        report_path = output_dir / f"bitcoin_verification_{ots_path.stem}_{utc_now_compact()}.json"
        result["report_file"] = str(report_path)
        result["overall_status"] = aggregate_verification_status(validation, rfc3161_validation)
        save_text(report_path, json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    except OSError as exc:
        result["report_write_error"] = str(exc)
        result["overall_status"] = aggregate_verification_status(validation, rfc3161_validation)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return {"VERIFIED": 0, "PENDING": 3, "PARTIAL": 4, "INVALID": 5, "ERROR": 6}.get(result["overall_status"], 6)


def aggregate_verification_status(bitcoin: dict, rfc3161: dict) -> str:
    """Aggregate independent states without allowing one mechanism to mask another."""
    bitcoin_state = bitcoin.get("opentimestamps_status", "ERROR")
    rfc_state = rfc3161.get("status", "ERROR")
    if bitcoin.get("status") == "PARTIALLY_VERIFIED" or bitcoin_state == "PARTIAL":
        return "PARTIAL"
    btc_confirmed = bitcoin_state == "CONFIRMED" and bitcoin.get("status") == "VERIFIED"
    tsa_valid = rfc_state == "VALID"
    if btc_confirmed and tsa_valid:
        return "VERIFIED"
    if btc_confirmed or tsa_valid:
        return "PARTIAL"
    if bitcoin_state == "PENDING" and rfc_state in {"NOT_FOUND", "NOT_REQUESTED", "PENDING"}:
        return "PENDING"
    if bitcoin_state == "INVALID" or rfc_state == "INVALID":
        return "INVALID"
    return "ERROR"


def add_bitcoin_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--bitcoin-cli", default="/usr/local/bin/bitcoin-cli", help="Ruta a bitcoin-cli")
    parser.add_argument("--bitcoin-conf", default="/etc/bitcoin/bitcoin.conf", help="Configuración existente del nodo")
    parser.add_argument("--bitcoin-datadir", default=str(Path.home() / ".bitcoin"), help="Directorio de datos existente")
    parser.add_argument("--bitcoin-timeout", type=int, default=20, help="Timeout por llamada RPC en segundos")
    parser.add_argument("--expected-chain", default="main", help="Red esperada (main, test, signet o regtest)")
    parser.add_argument("--bitcoin-sudo", action="store_true", help="Solicita sudo explícitamente para cookie local")
    parser.add_argument("--no-bitcoin-sudo", action="store_true", help="Ejecuta bitcoin-cli con el usuario actual")


def add_tsa_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--tsa-url", default=None, help="TSA RFC 3161 (por defecto TSA_URL o el valor del módulo RFC 3161)")
    parser.add_argument("--no-rfc3161", action="store_true", help="No solicitar RFC 3161 en esta operación OTS.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="GigaVeritas Blockchain Anchor - Sellado y actualización OpenTimestamps (.ots)."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_stamp = sub.add_parser("stamp", help="Envía la merkle_root a calendarios OpenTimestamps y genera .ots + JSON.")
    p_stamp.add_argument("--bundle", required=True, help="Ruta al JSON generado por merkle_tree.py")
    p_stamp.add_argument("--output-dir", default=None, help="Directorio de salida (por defecto ~/GigaVeritas/Blockchain_Anchor)")
    p_stamp.add_argument("--calendar", action="append", default=None, help="URL de calendario OTS personalizado (repetible)")
    p_stamp.add_argument("--min-calendars", type=int, default=2, help="Mínimo de calendarios aceptados (defecto: 2)")
    p_stamp.add_argument("--timeout", type=int, default=15, help="Timeout HTTP en segundos (defecto: 15)")
    add_bitcoin_options(p_stamp)
    add_tsa_options(p_stamp)
    p_stamp.set_defaults(func=cmd_stamp)

    p_upg = sub.add_parser("upgrade", aliases=["update"], help="Actualiza un recibo .ots y valida las respuestas con Bitcoin Core local.")
    p_upg.add_argument("--ots", required=True, help="Ruta al archivo .ots generado por stamp")
    p_upg.add_argument("--output-dir", default=None, help="Directorio de salida (por defecto ~/GigaVeritas/Blockchain_Anchor)")
    p_upg.add_argument("--timeout", type=int, default=15, help="Timeout HTTP en segundos (defecto: 15)")
    add_bitcoin_options(p_upg)
    add_tsa_options(p_upg)
    p_upg.set_defaults(func=cmd_upgrade)

    p_insp = sub.add_parser("inspect", help="Inspecciona un recibo .ots, bloques confirmados y raíz comprometida.")
    p_insp.add_argument("--ots", required=True, help="Ruta al archivo .ots")
    p_insp.add_argument("--expected-root", default=None, help="Merkle root hexadecimal esperada para cotejo")
    p_insp.set_defaults(func=cmd_inspect)

    p_verify = sub.add_parser("verify", help="Verifica las atestaciones OTS contra Bitcoin Core local (solo lectura).")
    p_verify.add_argument("--ots", required=True, help="Ruta al archivo .ots")
    p_verify.add_argument("--output-dir", default=None, help="Carpeta para el informe JSON de verificación")
    add_bitcoin_options(p_verify)
    p_verify.set_defaults(func=cmd_verify)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
