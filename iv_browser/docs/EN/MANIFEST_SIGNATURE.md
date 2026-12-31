# Detached manifest signatures

The detached signature covers the exact manifest bytes. The [coverage table](FILE_FORMATS.md) shows which other files are bound by digest. V2 covers PNG, MHTML, metadata JSON and TXT. The PDF, its conversion report and the event log are independent.

## Artifact precedence and exit codes

| Result | Conditions | `verify` exit |
|---|---|---|
| `INTEGRITY_INVALID` | Unsupported schema, invalid structure, malformed or absent required digest, unsafe or ambiguous artifact path, or any confirmed mismatch | 2 |
| `INTEGRITY_INCOMPLETE` | No invalidating finding, but coverage or reading is incomplete. Includes v1, a missing artifact, a read race or an unavailable manifest | 2 |
| `INTEGRITY_COMPLETE` | All four files in every v2 capture match, but a separate signature, identity, certificate or requested trust check fails | 2 |
| `INTEGRITY_COMPLETE` | All four match, the manifest is stable, CMS is valid for its bytes, signer policy and all requested checks pass | 0 |

Invalid takes precedence over incomplete, then complete. Structural errors stop traversal, with details in `errors`. For well-formed records the verifier checks every referenced artifact even after a failure. A v1 metadata file yields `NOT_HASHED_BY_SCHEMA` when readable. No TXT coverage or historical digest is inferred. A proven v1 mismatch is invalid. The same rules apply to signed and unsigned inputs.

`signature_math_status` reports the verification of the signed CMS attributes. It can remain `VALID` after manifest editing while `manifest_integrity` reports a digest mismatch and `signature_status` is `SIGNATURE_INVALID`. A missing or corrupt signature prevents exit 0 even for a complete artifact set. Unrequested chain validation can yield `TRUST_NOT_CHECKED` with exit 0. If `--trust-roots` is supplied, validation must yield `CERTIFICATE_CHAIN_VALID`. For local revocation checks use a [strict profile](VALIDATION.md).

## Procedure

Use a completed record. The following example assumes a separate PKCS#12 and a trusted PEM root bundle supplied by the operator. Run from a terminal for the hidden prompt. No browser is started.

```sh
record="$HOME/records/session-01/IV-0001"
giga inspect browser-manifest --p12 "$HOME/keys/signer.p12"
giga sign browser-manifest --manifest "$record/manifest.json" --p12 "$HOME/keys/signer.p12"
giga inspect browser-manifest --signature "$record/manifest.json.p7s"
giga verify browser-manifest --manifest "$record/manifest.json" --trust-roots "$HOME/keys/roots.pem"
```

`--signature FILE` selects a custom signature path when signing or verifying. Use `--expected-cert-sha256 HEX` with an independently obtained certificate fingerprint when verifying. Inspection displays public certificate information. PKCS#12 inspection checks key correspondence. Neither inspection proves artifact integrity.

The password source order is `--p12-pass-file FILE`, `GIGA_MANIFEST_P12_PASSWORD` and hidden interactive input. A POSIX password file must be regular, without symlinks or group/other access (for example 0600). Avoid environment exposure and never put a password value in arguments.

## What is signed

The signer parses UTF-8 JSON and validates v1 or v2 structure, including unique IDs, digest syntax and distinct artifact references. It signs exact bytes including whitespace and final newline through CMS signed attributes and SHA-256. It does not recompute the artifact hashes when signing. The detached DER file contains the signer certificate and available chain certificates. The current signing policy requires a matching, currently valid RSA key pair of at least 2048 bits and uses PKCS#1 v1.5. If Key Usage exists, digital signature or content commitment must be allowed. If EKU exists, code signing or anyExtendedKeyUsage must be present.

A stability check precedes publication via a temporary file and same-directory hard link. A matching existing signature for the same certificate and manifest can return `ALREADY_SIGNED`. A conflicting signature is not replaced. Preserve every signed version with its corresponding manifest before any further additions.

## Reading the JSON

1. Check `manifest_schema_status`, `manifest_snapshot_status` and `errors`. Expect `SCHEMA_VALID` and `STABLE`. Investigate unsafe paths, duplicates and changes during reads.
2. Check `manifest_integrity` for `MANIFEST_INTEGRITY_MATCH` and `signature_status` for `SIGNATURE_VALID` separately. A modified manifest and a missing signature have different causes.
3. Review `certificate_status` at verification time, `certificate_usage`, `certificate_identity_status` and the fingerprint. `CERTIFICATE_IDENTIFIED` alone does not match an independently expected signer.
4. Check `certificate_chain_status` and `certificate_chain_detail`. Local validation disables fetching. Missing, empty or unreadable roots can yield `TRUST_NOT_CHECKED`. Distinguish that from `CERTIFICATE_CHAIN_VALID` and `CERTIFICATE_CHAIN_UNTRUSTED`. Revocation is `NOT_CHECKED`. CMS signing time is not a trusted timestamp.
5. Inspect every `artifact_checks` entry. Distinguish `MISSING`, `MISMATCH`, unsafe or ambiguous paths and read failures from v1 metadata without a digest. A late identity change is reported as `CHANGED_DURING_VERIFICATION`. A missing file still needs investigation even when the aggregate is already incomplete.

See [coverage](FILE_FORMATS.md).

[Ingesta](INGESTA.md) preserves `manifest.json` and the adjacent `manifest.json.p7s` unchanged. To repeat the above checks after transfer, set the record directory to `RUN_ID/originals/IV-0001`. Supply trusted roots independently. A portable run verdict does not extend CMS coverage to logs, PDFs or sealed copies.
