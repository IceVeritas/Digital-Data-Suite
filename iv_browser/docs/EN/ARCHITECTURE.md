# Architecture and data flow

```text
giga
  browser -> Tkinter controller -> Chromium (local CDP) / X11
                   |                     |
                   |                     +-- page metadata and MHTML
                   +-- DNS context, PNG, MHTML, JSON, TXT -> manifest.json
                   +-- JSONL event log outside the record
                   +-- recursive PNG watcher -> PDF + conversion JSON
  sign / inspect / verify -> manifest_signing.py -> detached CMS or JSON report
```

## Capture path

The [dispatcher](../../../../giga/cli.py) starts a separate Python process. The [controller](../../../../iv_browser/iv_browser.py) loads navigation settings, launches Chromium with a dedicated profile and polls `127.0.0.1` on the configured port. It reads `/json` and chooses the first page excluding internal DevTools, Chrome and Edge targets. A small standard-library WebSocket client issues CDP commands. Navigation and capture use worker threads with UI callbacks.

Page images use `Page.captureScreenshot`. Window mode matches `wmctrl` output to the debugging port or process family and prefers the largest candidate. ImageMagick supplies window and screen pixels. Every mode separately obtains `Page.captureSnapshot` in MHTML format. Visual capture, page metadata, DNS and MHTML are separate observations.

## Record publication and recovery

1. After acquiring the image and snapshot in memory, the writer locks `.record_manifest.lock` in the record directory. It checks the existing schema, record ID and default signature path. A v1 record cannot be extended. A new directory starts v2.
2. The writer reserves the next number using both committed IDs and remaining filenames, including orphaned TXT files. It prepares the [four byte sequences](FILE_FORMATS.md) and their digests.
3. Each file is written to a private temporary file, flushed and synced. A same-directory hard link publishes a complete file exclusively. PNG is published last. The directory is synced before publishing the index.
4. The controller checks the candidate schema, stable reads, hashes of all referenced files, distinct file identities and the identities of the new files against publication. It checks the previous index identity before replacing it. The first index uses a no-replace link. Later indexes use atomic replacement. The directory is synced again.
5. The GUI logs completion only after success. Publication failures raise an exception and emit `capture_publication_error` with record ID, capture ID when allocated, error type, message and UTC. The GUI also records `capture_error`. Log writes can themselves fail.

The manifest is the commit point. A crash before it can leave unindexed originals or hidden temporary files. A crash after replacement or failure of the final directory sync can leave an indexed capture without a completion event. Preserve the directory, inspect the index and verify files before retrying. Never infer completion from a PNG, PDF or log alone. The program does not adopt orphaned files or invent hashes for them. A retry in the same active record skips residual IDs. Restarting normally creates a fresh record.

## Independent work

[PNGWatcher](../../../../modulos/gv_image_converter.py) uses watchdog and a queue. It scans existing files, waits for stable size and modification time, locks conversion and calls [png_to_pdf](../../../../modulos/png_to_pdf.py). Pillow decodes PNG and ReportLab renders RGB into a PDF. The worker checks source hashes around conversion and records [derivative status](FILE_FORMATS.md). For a managed capture the converter checks the native PNG digest under the record lock and renders a verified snapshot. The PDF is published separately after a final source check.

[Signing](MANIFEST_SIGNATURE.md) uses cryptography and asn1crypto. pyhanko-certvalidator handles optional local chain validation. The signing process does not start Chromium or the converter.

## Suite boundary

The package also ships companion modules. The table lists the implementations used by this distribution.

| Companion code | Separate responsibility |
|---|---|
| `ingesta.py`, `forensic_core.py`, `modulos/ingesta_manifest.py`, `run_manifest.py`, `modulos/provenance.py` | Ingestion, file inspection, processing records and chained logs |
| `rfc3161_validation.py` | RFC 3161 helpers |
| `merkle_tree.py`, `_blockchain_anchor.py`, `bitcoin_rpc.py` | Merkle processing, anchoring and node interaction |

The ingestion inventory associates v2 TXT files with their capture. The root Merkle reader includes all four v2 artifact leaves and retains the two original v1 leaves per capture, with an optional manifest leaf. Neither operation changes the signed index.

None of these companion workflows run through the acquisition CLI. The legacy ingestion schema `iceveritas.web_audit.run_manifest.v1` is retained for compatibility. It differs from the capture manifest. Companion modules can require [additional dependencies](INSTALLATION.md) and external services.

## Portable preservation

```mermaid
flowchart TD
  A[Chromium and X11] --> B[PNG, MHTML, JSON and TXT]
  B --> C[Native v2 manifest]
  C --> D[Optional detached CMS]
  C --> E[Verify PNG and convert to PDF]
  B --> F[Verify input and preserve originals]
  C --> F
  D --> F
  F --> G[Seal a separate copy]
  E --> H[Check PDF and conversion report]
  F --> H
  F --> I[Chained custody]
  G --> I
  H --> I
  I --> J[Inventory and closing manifest]
  J --> K[Merkle proofs and receipt]
  K --> L[Verify transferred run offline]
```

A record number is reserved after the in-memory capture. New directories follow the greatest existing number, including interrupted reservations. Reusing an active record advances only its capture counter. A collision, a skipped existing range or a publication error is logged separately.

The ingestion run is independent of the GUI. A durable journal supports recovery. The watcher publishes the final manifest only after it has verified the candidate against the physical files, committed the proofs and rechecked the source. A proof receipt is outside the inventory. See [storage and verification](INGESTA.md).
