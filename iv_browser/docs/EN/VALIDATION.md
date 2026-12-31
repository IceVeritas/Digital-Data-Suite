# Offline validation · IV Browser 1.4.0b3

Existing commands retain their defaults. The almaz-manifest and tekmerion-manifest aliases remain available. Install project requirements in isolation.

```sh
giga verify browser-manifest --manifest RECORD/manifest.json --integrity-json
giga verify browser-manifest --manifest RECORD/manifest.json --policy TRUST/cms.json
python -m ingesta --verify-run RUN --integrity-json
python -m ingesta --verify-run RUN --policy TRUST/positive.json
```

```json
{
  "signer_roots": "root.pem",
  "signer_sha256": "<SHA256 signer DER>",
  "tsa_roots": "root.pem",
  "tsa_policy": "1.3.6.1.4.1.4146.2.2",
  "require_timestamp": true,
  "request": "positive.tsq",
  "response": "positive.tsr",
  "allowed_algorithms": ["RSA-SHA256"],
  "revocation": {
    "<SHA256 signer DER>": {"ocsp": "good.ocsp"},
    "<SHA256 TSA DER>": {"crl": "leaf.crl"},
    "<SHA256 intermediate DER>": {"crl": "ca.crl"}
  }
}
```

## Trust inputs

The sample uses OCSP for the acquisition signer. Replace placeholders with lowercase SHA-256 fingerprints of DER certificates. Approve each PEM trust anchor, the signer pin and the TSA policy OID independently. Keep the profile and all its inputs outside the record and run, under separate access controls. Relative paths start at the JSON file. Unknown top-level keys and legacy CLI trust flags alongside a profile are rejected.

Strict mode requires complete v2 coverage, CMS, a valid path and one local direct full CRL or issuer-signed OCSP response in DER per non-anchor certificate. Evidence must cover the relevant instant from thisUpdate inclusive to nextUpdate exclusive. Missing or later information cannot establish historical status. No system roots or remote lookups are used. The local profile only allows RSA ≥ 2048 bits and SHA-256. An empty algorithm list denies acceptance. Both leaves need digitalSignature. Acquisition requires codeSigning by local choice. The TSA needs critical timeStamping as its sole EKU.

A timestamp is mandatory by default. For standalone verification set require_timestamp to false in cms.json. This setting also permits an unstamped run. An existing run token is always evaluated. Archive the full request and response independently. The run .tsr only contains the token. Older runs without those inputs cannot demonstrate the entire exchange.

The default TSA profile is `cp14`. Explicitly setting `"tsa_profile": "interop-v1"` selects a distinct interoperability policy for the TSA only. Check the profile and policy digest before relying on the result.

## Read the decision

The independent iceveritas.validation.v1 report separates integrity, portable or manifest, records and tsa. Record fields distinguish coverage, signature math, content match, identity, validity, path and revocation. timestamp_validity and temporal_evidence distinguish an imprint from proof of existence. The report identifies the profile by SHA-256. Checks stop at the first blocker. NOT_CHECKED means unevaluated, NOT_CONFIGURED indicates an absent service and NOT_APPLICABLE indicates an irrelevant mechanism.

| Decision | Exit | Meaning |
|---|---:|---|
| --integrity-json · INTEGRITY_ONLY | 0 | Structural and binary checks. See portable.records for missing signatures. Standalone checks address artifact integrity. |
| --policy · STRICT_ACCEPTED | 0 | Acceptance under the approved profile only. Check require_timestamp and the profile hash. |
| --policy · INTEROP_ACCEPTED | 0 | Accepted under the interop-v1 TSA profile. |
| INVALID | 2 | Contradictory evidence such as CMS_CONTENT_MISMATCH or REVOKED. |
| POLICY_REJECTED | 2 | Unmet requirement such as TIMESTAMP_REQUIRED, SIGNATURE_MISSING or SIGNER_MISMATCH. |
| INDETERMINATE | 3 | Insufficient input such as REVOCATION_MISSING or TSA_TRANSCRIPT_MISSING. |

CLI syntax errors return 2. Never accept a launch failure or absent JSON. v1 retains partial coverage. Portable verification still checks physical inventory and custody. It can stop at a broken signature before path validation. Use the record command to diagnose it separately.

The signature binds bytes. The pin identifies an authorized certificate. Civil identity requires separate evidence. Neither capture time nor signingTime supplies independent time. Only a trusted timestamp bound to ingesta_manifest.json permits using genTime for the signer. Otherwise an allowed unstamped check uses the verification clock. A timestamp cannot prove accuracy of content or exact capture time. Synthetic checks confer no legal qualification or certification.
