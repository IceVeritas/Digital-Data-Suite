# Copyright (C) 2026 Atanas Atanasov (IceVeritas)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read-only portable temporal evidence verification, offline by default."""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from bitcoin_rpc import ADAPTER_VERSION, BitcoinRPCError
from merkle_tree import verify_merkle_bundle
from modulos import ingesta_manifest as inv
from . import validation as v
from .temporal_archive import save_new


INPUT_ERRORS = (ValueError, KeyError, TypeError, IndexError, AttributeError, EOFError,
                OverflowError, RecursionError, v.records.ManifestSigningError)


def encoded(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=False) + "\n").encode()


def paths(tree, prefix=()):
    for branch in tree["branches"]:
        if branch["type"] == "op":
            yield from paths(branch["child"], prefix + ((branch["tag"], branch["arg"]),))
        else:
            yield prefix, branch["kind"], branch["payload"]


def check_update(before, after):
    """Existing attestations must survive. Only pending paths may be extended."""
    from collections import Counter
    old, new = Counter(paths(before)), Counter(paths(after))
    removed, added = old - new, new - old
    if not removed or not added or any(k != "pending" for _, k, _ in removed):
        raise ValueError("OTS_NOT_AN_UPGRADE")
    for prefix, _, _ in removed:
        if not any(k == "bitcoin" and p[:len(prefix)] == prefix for p, k, _ in added):
            raise ValueError("OTS_DISCONNECTED_UPDATE")
    for p, _, _ in added:
        if not any(p[:len(prefix)] == prefix for prefix, _, _ in removed):
            raise ValueError("OTS_UNRELATED_BRANCH")


def check_ots(files, root, rpc):
    import _blockchain_anchor as anchor
    previous = None
    history = []
    for raw in files:
        _, _, _, commitment, tree = anchor.decode_ots(raw)
        if commitment.hex() != root:
            raise ValueError("OTS_ROOT_MISMATCH")
        if anchor.serialize_timestamp_node(tree) != raw[len(anchor.OTS_HEADER_MAGIC)+34:]:
            raise ValueError("OTS_NON_CANONICAL")
        if previous is not None:
            check_update(previous, tree)
        previous = tree
        leaves = list(paths(tree))
        if any(kind not in ("pending", "bitcoin") or any(tag == 0x67 for tag, _ in path)
               for path, kind, _ in leaves):
            raise ValueError("OTS_UNSUPPORTED_BRANCH")
        history.append(dict(sha256=v.sha(raw), pending=sum(k == "pending" for _, k, _ in leaves),
                            bitcoin=sum(k == "bitcoin" for _, k, _ in leaves)))
    ots = dict(status="BOUND", versions=history, commitment=root)
    if not history[-1]["bitcoin"]:
        return ots, {"status": "PENDING"}
    if rpc is None:
        return ots, {"status": "NOT_CHECKED", "reason": "CORE_NOT_REQUESTED"}
    try:
        client = rpc() if isinstance(rpc, type) else rpc
        result = anchor.verify_tree_against_core(previous, client, "main")
    except BitcoinRPCError as exc:
        result = {"status": "ERROR", "reason": str(exc)}
    return ots, result


def decide(report, required):
    integrity = report["integrity"]
    strict = report.get("validation", {})
    ots = report["opentimestamps"]["status"]
    core = report["bitcoin_core"]["status"]
    if (integrity == "INVALID" or ots == "INVALID" or core == "INVALID"
            or strict.get("policy_result") == "INVALID" or report.get("binding_error")):
        return "INVALID", 2
    if integrity != "VALID" or report.get("missing_input") or ots == "UNAVAILABLE":
        return "INDETERMINATE", 3
    if core == "PARTIALLY_VERIFIED":
        return "PARTIAL", 4
    if required == "integrity":
        return "INTEGRITY_ONLY", 0
    if required in ("rfc3161", "both"):
        if strict.get("policy_result") == "POLICY_REJECTED":
            return "POLICY_REJECTED", 2
        if (strict.get("policy_result") not in ("STRICT_ACCEPTED", "INTEROP_ACCEPTED")
                or report["rfc3161"] != "VALID"):
            return "INDETERMINATE", 3
    if required in ("bitcoin", "both") and (ots != "BOUND" or core != "VERIFIED"):
        return "INDETERMINATE", 3
    if required == "ots":
        return ("OTS_BOUND_ONLY", 0) if ots == "BOUND" else ("INDETERMINATE", 3)
    return "ACCEPTED", 0


def verify(run, policy=None, proofs=(), required="both", rpc=None, expected=None, save=None):
    if required not in ("integrity", "rfc3161", "ots", "bitcoin", "both"):
        raise ValueError("UNKNOWN_POLICY")
    run = Path(run).absolute()
    report = dict(schema="iceveritas.temporal.v1", checked_utc=datetime.now(timezone.utc).isoformat(),
                  required=required, integrity="NOT_CHECKED", rfc3161="NOT_CHECKED",
                  opentimestamps={"status": "NOT_PROVIDED"}, bitcoin_core={"status": "NOT_CHECKED"},
                  adapter=ADAPTER_VERSION)
    files = {}
    manifest = run / inv.MANIFEST
    folder = run / "proofs"
    try:
        files["manifest.json"] = v.read(manifest)
        doc = v.parse_json(files["manifest.json"])
        if doc["schema"] != inv.SCHEMA or doc["manifest_status"] != "FINALIZED":
            raise ValueError("UNSUPPORTED_RUN")
        bundle, = folder.glob("merkle_tree_*.json")
        files["merkle.json"] = v.read(bundle)
        ok, count, total = verify_merkle_bundle(bundle, source_manifest_path=manifest, _staging_root=run)
        if not ok or not count or count != total or v.read(bundle) != files["merkle.json"]:
            raise ValueError("MERKLE_INCOMPLETE")
        root = v.parse_json(files["merkle.json"])["merkle_root"]
        report.update(integrity="VALID", run_id=doc["run_id"], merkle_root=root, proofs=count)
    except (OSError, *INPUT_ERRORS) as exc:
        report.update(integrity="INVALID", diagnostic=str(exc))

    if report["integrity"] == "VALID":
        validation, _ = v.evaluate(run, policy, run=True)
        report["validation"] = validation
        report["response_encoding"] = validation["tsa"].get("response_encoding", "NOT_CHECKED")
        report["rfc3161"] = validation["timestamp_validity"]
        if doc["timestamp_status"] == "TIMESTAMPED" and report["rfc3161"] != "VALID":
            if validation["policy_result"] == "INVALID":
                report["rfc3161"] = "INVALID"
            elif validation["policy_result"] in ("INDETERMINATE", "POLICY_REJECTED"):
                report["rfc3161"] = validation["policy_result"]
        try:
            files["receipt.json"] = v.read(folder / inv.RECEIPT)
            if doc["timestamp_status"] == "TIMESTAMPED":
                files["token.cms"] = v.read(folder / "ingesta_manifest.tsr")
                if policy:
                    cfg = v.policy(policy, run.resolve())
                    if cfg["profile_sha256"] != validation.get("profile_sha256"):
                        raise ValueError("POLICY_CHANGED")
                    for key, name in (("request", "request.tsq"), ("response", "response.tsr")):
                        if cfg.get(key):
                            files[name] = cfg["read"](cfg[key])
                    if report["rfc3161"] == "VALID":
                        tsa = validation["tsa"]
                        for key, name in (("request","request.tsq"), ("response","response.tsr"),
                                          ("token","token.cms"), ("imprint","manifest.json")):
                            field = key if key == "imprint" else key + "_sha256"
                            if tsa[field] != v.sha(files[name]):
                                raise ValueError("TSA_INPUT_CHANGED")
            receipt = v.parse_json(files["receipt.json"])
            if (validation.get("portable", {}).get("root", root) != root
                    or v.read(manifest) != files["manifest.json"]
                    or receipt["manifest_sha256"] != v.sha(files["manifest.json"])
                    or receipt["merkle"]["bundle_sha256"] != v.sha(files["merkle.json"])
                    or v.read(bundle) != files["merkle.json"]
                    or ("token.cms" in files and receipt["token_sha256"] != v.sha(files["token.cms"]))):
                raise ValueError("RUN_CHANGED")
        except OSError as exc:
            report["missing_input"] = type(exc).__name__
        except INPUT_ERRORS as exc:
            report["binding_error"] = str(exc)
        if proofs:
            try:
                receipts = []
                for i, path in enumerate(proofs):
                    raw = v.read(path)
                    files[f"proof-{i:03}.ots"] = raw
                    receipts.append(raw)
                report["opentimestamps"], report["bitcoin_core"] = check_ots(receipts, root, rpc)
            except OSError as exc:
                report["opentimestamps"] = dict(status="UNAVAILABLE", reason=type(exc).__name__)
            except INPUT_ERRORS as exc:
                report["opentimestamps"] = dict(status="INVALID", reason=str(exc))

    binding = {name: v.sha(raw) for name, raw in files.items()}
    files["binding.json"] = encoded(binding)
    report["binding_sha256"] = v.sha(files["binding.json"])
    if expected is not None and report["binding_sha256"] != expected:
        report["binding_error"] = "BINDING_MISMATCH"
    decision, code = decide(report, required)
    report.update(result=decision, exit_code=code)
    if save is not None:
        dest = Path(save).resolve()
        if dest.is_relative_to(run.resolve()):
            raise ValueError("OUTPUT_INSIDE_RUN")
        dest.mkdir(mode=0o700)
        files["report.json"] = encoded(report)
        for name, raw in files.items():
            save_new(dest / name, raw)
        save_new(dest / "SHA256SUMS", "".join(f"{v.sha(raw)}  {name}\n"
                                             for name, raw in sorted(files.items())).encode())
    return report, code


def main(argv=None):
    p = argparse.ArgumentParser(description="IV Browser · comprobación temporal portátil")
    p.add_argument("run", type=Path)
    p.add_argument("--policy", type=Path, help="Perfil externo de confianza (CP14 por defecto)")
    p.add_argument("--require", choices=["integrity","rfc3161","ots","bitcoin","both"], default="both")
    p.add_argument("--ots", action="append", type=Path, default=[], help="Repetir en orden de actualización")
    p.add_argument("--expect-binding", help="SHA-256 independiente del binding.json")
    p.add_argument("--save", type=Path, help="Directorio nuevo externo para pruebas e informe")
    p.add_argument("--core", action="store_true", help="Usar explícitamente Bitcoin Core local, Mainnet")
    args = p.parse_args(argv)
    rpc = None
    if args.core:
        from bitcoin_rpc import BitcoinCoreRPC
        rpc = BitcoinCoreRPC
    try:
        report, code = verify(args.run, args.policy, args.ots, args.require, rpc, args.expect_binding, args.save)
    except (OSError, ValueError) as exc:
        report, code = {"result":"ERROR", "diagnostic":str(exc), "exit_code":1}, 1
    print(encoded(report).decode(), end="")
    return code


if __name__ == "__main__":
    raise SystemExit(main())
