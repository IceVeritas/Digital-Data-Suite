# Portable temporal verification · 1.4.0b3

The installed command is equivalent to `python -m iv_browser.temporal`. RUN is the complete finalized Ingesta directory. Supply the [strict profile](VALIDATION.md) separately, with approved roots, pin, TSA policy and revocation material. Use profile-relative paths such as ../exchange/request.tsq and ../exchange/response.tsr. Bitcoin Core access is off by default.

```sh
iv-verify-temporal RUN --require integrity
iv-verify-temporal RUN --require rfc3161 --policy trust/strict.json \
  --ots first.ots --ots updated.ots --save review-01
iv-verify-temporal RUN --require ots --ots first.ots --ots updated.ots
iv-verify-temporal RUN --require both --policy trust/strict.json \
  --ots first.ots --ots updated.ots --expect-binding SHA256
```

Replace SHA256 with the independently retained digest of binding.json. Supply --ots from oldest to newest. A successor must extend pending paths and preserve the other branches. The receipt commitment must match the reconstructed root. A single receipt on that root cannot establish the history. Check an external reference for the entire sequence to detect substitutions even for equivalent commitments.

| --require | Success criterion |
|---|---|
| integrity | Document and inventory checks. Inspect coverage for each record. |
| rfc3161 | Acceptance under the selected TSA profile (cp14 or interop-v1) with a valid timestamp on the closing manifest. |
| ots | Structure and root binding. OTS_BOUND_ONLY includes pending receipts. |
| bitcoin | All branches verified against local Bitcoin Core. |
| both | Default. Requires both rfc3161 and bitcoin. |

The iceveritas.temporal.v1 JSON reports separate checks. Exit 0 applies only to the selected criterion. Exit 1 signals an operational error, 2 invalidity or rejection, 3 insufficient information and 4 partial verification. Contradictions in submitted artifacts prevent acceptance. Without a policy the timestamp check is limited to the stored token imprint. Without a node, NOT_CHECKED or PENDING precludes confirmation. Archived reports cannot prove current chain status. Only after authorization, add --core for read-only access to Mainnet headers via local bitcoin-cli. The verifier does not contact calendars.

## Preservation

For an authorized future closure with --tsa-url, add --tsa-archive pointing to a fresh external directory with an existing parent. The client preserves original request and response bodies before DER parsing, excluding HTTP headers. Requires the suite extra. An outage may leave only the request. Legacy closure without this option does not archive the full exchange. The complete response is distinct from the run token.

--save requires a new external directory. It preserves the objects read, report, binding.json and SHA256SUMS. Inside the folder run `sha256sum -c SHA256SUMS`. The binding.json digest identifies captured bytes including numbered OTS versions. Protect the reference independently. Also retain the complete run, approved profile, public validation inputs and upgrade reports. Keep each version and diagnostic. Exclude keys and credentials.

For transfer, copy the complete run, original exchange and OTS history. Supply authorized roots and policy independently and repeat with the same inputs and expected digest. Historical report paths do not establish trust. The TSA time and Bitcoin confirmation are independent observations.

## Receipt target

The [PETI case](../../../../examples/real-world-peti-2026-12-29/README.md) uses an OTS receipt over the SHA-256 digest of the Merkle JSON file. Beta 3 `--require ots` expects the internal tree root and reports `OTS_ROOT_MISMATCH` for this receipt. Compare the receipt commitment with the digest of the entire file.
