# Portable ingestion and Merkle verification

IV Browser starts its PDF converter with the desktop controller. Start Ingesta separately. For a reproducible handover, finish acquisition, wait for `CONVERTED` reports and place any detached CMS signatures beside the final manifests. Choose two disjoint directories on a local filesystem. Keep unrelated files out of the inbox.

```sh
python -m ingesta --watch_dir "$HOME/records/session-01" --output_dir "$HOME/preserved" --once --tsa-url ""
```

Omit `--once` to monitor. Ingesta waits for a stable scan, copies immutable artifacts and seals verified copies. It defers the final native manifests, signatures and conversion pairs until Ctrl+C. Wait for the process to finish. Closing the terminal, losing power or a second interrupt can leave `IN_PROGRESS`. An empty inbox, an active writer at closure, missing conversions for v2, an invalid signature or a hash conflict prevent normal completion. Read the error before retrying with the same input and output roots. A changed inbox can require a new isolated output root. Preserve the interrupted run.

## Storage

```text
RUN_ID/
  originals/IV-0001/       PNG, MHTML, metadata JSON, TXT, manifest.json, optional manifest.json.p7s
  sealed/IV-0001/          PNG with embedded metadata
  derivatives/IV-0001/     PDF and *.png.conversion.json
  logs/ingesta_watcher.log
  ingesta_custody_log.jsonl
  ingesta_manifest.json
  proofs/                  merkle_tree_*.json, ingesta_manifest.timestamp.json, optional ingesta_manifest.tsr
```

The inventory uses `iceveritas.almaz.ingesta.v1`. In each entry `location` selects one directory, and `relative_path` is relative to that directory. The sole `run` inventory entry names the custody file at the root. Paths use forward slashes. The native index stays byte-identical beside its files. The converter records paths relative to the original inbox. Resolve its PNG below `originals` and its PDF below `derivatives`. A PDF without a conversion pair remains input evidence unless a mandatory v2 conversion is missing. MKV metadata embedding uses mkvpropedit or ffmpeg when available.

An exclusive run lock and no-replace links protect individual publications. The journal appends `PREPARED` before linking and `VERIFIED` after rehashing. Events bind run, record, capture, artifact ID, role, paths, SHA-256 digests, operation, tool, version, status and UTC time. IDs for unrelated input can be null. The conversion report carries the converter build and creation time. A copied input records its preserved path as the source reference. The log timestamp records the processing step. The journal can recover a matching prepared publication. An unknown destination or changed verified copy blocks closure. Never delete or edit the journal to force a retry.

## Coverage and exclusions

| Object | Check |
|---|---|
| ORIGINAL, MANIFEST, SIGNATURE | Source and preserved byte hashes, native index and any default CMS signature. v1 retains its original limits. |
| SEALED | Independent SHA-256 and source relationship. PNG also checks embedded source digest, dimensions and decoded RGBA pixels. |
| DERIVATIVE | PDF header, IDs, paths, sizes, both conversion digests and the separately hashed report. This does not compare the rendered PDF visually. |
| LOG and CUSTODY_LOG | File hashes, chain links, counts, head and correspondence to publications. |
| Closing manifest | One additional leaf commits its exact bytes and hence the path mapping. |
| PROOF | The receipt refers to the bundle and optional timestamp. They remain outside the tree to avoid recursion. |

Every inventoried file has exactly one leaf, even when two byte hashes match. The existing SHA-256 leaf and node prefixes remain unchanged. The tree size depends on the run. The verifier rebuilds the inventory, entries, levels, proofs and root. Keep an independently protected copy of the root or receipt for comparison. An internally consistent replacement of the entire unsigned set cannot be detected from that set alone.

Internal staging under `.work`, coordination locks and application caches are outside the protected namespaces. The watcher identifies empty record and conversion locks by context, and recognizes reserved temporary names associated with the writers. File locks can persist after release. Do not remove them while a process may be waiting. A received `.lock` or `.tmp` is evidence unless identified as an internal file. Keep Python environments and generated caches outside the acquisition root. The reserved cache form is `__pycache__/*.cpython-<ABI>[.opt-N].pyc`. Other received files, including untagged bytecode, remain protected. Separate evidence that itself uses a reserved internal name before monitoring.

## Verification after transfer

Copy the whole closed run. Rename its top directory if needed. These commands do not need the inbox or a network connection.

```sh
run="$HOME/preserved/transferred"
python -m ingesta --verify-run "$run"
python -m merkle_tree verify --bundle "$run"/proofs/merkle_tree_*.json --source-manifest "$run/ingesta_manifest.json"
```

The first command checks the receipt and physical run, returning 0 on success or 2 on verification failure. Inspect each native status and use the [signature procedure](MANIFEST_SIGNATURE.md) for identity and trust. A valid portable run can contain an unsigned record or a v1 record with incomplete native coverage. The second command checks the tree against the manifest and files. Without `--source-manifest` it checks inclusion mathematics alone. Ingestion errors return a nonzero exit code.

Historical Beta 2 runs need `--originals-root DIR` with the second command because `original_input` is external and `run_output` is under the historical run. Proof-only verification remains available. Do not rebuild or repair historical runs.

The host supplies UTC time. Only an explicit `--tsa-url` enables an RFC 3161 request. The optional token check compares its hash and message imprint. TSA trust, token signature validation, certificate identity, revocation and custody outside the tool require separate assessment. No live TSA was tested.

## Continuous monitoring and restart

For a known incomplete run add `--resume-run RUN_ID` to the original command, retaining both roots. Keep `--once` to finish a settled input or omit it to continue watching. A wrong or closed run is rejected, with no silent fallback. Stop the producer before requesting a final close. A monitoring restart and a request to close are different operations.

Once the file log is frozen for hashing, late closing errors go to stderr to keep those bytes stable. In particular, even if a proofs directory exists, always check the top-level manifest and run `--verify-run`.

## Timestamped runs

In the Beta 3 review environment a fresh `--verify-run` process reported a `message_imprint` parsing error. The [PETI case](../../../../examples/real-world-peti-2026-12-29/README.md) was checked with `python -m iv_browser.temporal RUN --require integrity`. Its `IMPRINT_ONLY` result covers only the timestamp imprint.
