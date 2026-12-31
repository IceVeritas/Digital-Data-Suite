# Record and file formats

An example after one full-page capture, successful conversion and optional signing follows. Lock files and temporary files are omitted.

```text
session-01/
  IV-0001/
    IV-0001-CAP-0001_full.png
    IV-0001-CAP-0001.mhtml
    IV-0001-CAP-0001.meta.json
    EVIDENCE_IV-0001-CAP-0001.txt
    manifest.json
    IV-0001-CAP-0001_full.pdf
    IV-0001-CAP-0001_full.png.conversion.json
    manifest.json.p7s
```

Record IDs combine the prefix and a zero-padded number. Capture numbers follow `-CAP-` within each record. The PNG suffix maps `full_page` to `_full`, `area` to `_area`, `window` to `_window` and `screen_area` to `_screen_area`. MHTML is the UTF-8 snapshot returned by Chromium. A selected PNG region does not crop the MHTML.

## Comparing v1 and v2

| Property | v1 | v2 |
|---|---|---|
| Schema | `iceveritas.record_manifest.v1` | `iceveritas.record_manifest.v2` |
| Acquisition | Historical, closed to append | Default for new records |
| PNG | `png_file` + `png_sha256` | Same |
| MHTML | `mhtml_file` + `mhtml_sha256` | Same |
| Metadata JSON | `metadata_file` only | `metadata_file` + `metadata_sha256` |
| TXT | No reference | `txt_file` + `txt_sha256` |
| PDF, conversion JSON and JSONL log | Outside the record signature | Outside the record signature |
| Best artifact result | `INTEGRITY_INCOMPLETE` | `INTEGRITY_COMPLETE` |

The writer emits `record_id`, `created_utc`, `updated_utc` and `captures`. Entries include the capture ID, type, area, details, UTC, URL, title and DNS context. Pre-DNS v1 entries can omit the resolver fields as a group. V2 requires at least one capture. Every digest field must contain 64 hexadecimal characters. References must be distinct safe relative paths. Unknown schemas and malformed record structures are rejected before following artifact references.

The PNG and UTF-8 MHTML digests are computed first. The `iceveritas.capture_sidecar.v1` JSON and the human-readable TXT include those digests, the tool version, context and operator note. Each is serialized once as UTF-8 with a final newline. The record manifest alone adds the hashes of those final JSON and TXT bytes. There is no self-reference. The separate CMS signature covers the exact manifest bytes. See [verification](MANIFEST_SIGNATURE.md).

## DNS Intelligence

`iceveritas.dns_intelligence.v1` uses dnspython with system resolver settings. Domain queries include A, AAAA, CNAME, MX, NS, SOA, TXT, CAA and SRV. PTR queries use distinct returned addresses or a literal IP. Consult per-query timing, answers, TTLs and errors. The 1.5 second query lifetime applies individually. Aggregate `RESOLVED` can coexist with an individual `NXDOMAIN`. DNSSEC is `NOT_PERFORMED`. The legacy `resolved_remote_ip` is a separate system lookup.

## Derivatives and events

`iceveritas.png_pdf_derivative.v1` records `generated_at_utc`, `converter_version` (the bundled converter build), possible record and capture IDs, and `source_png` and `derived_pdf` containing paths relative to the watch root, byte counts and SHA-256 values when available. Historical reports may lack the version and are not backfilled. IDs can be inferred from names or absent. Compare both hashes independently. `CONVERTED` indicates conversion, `PENDING` an unfinished stability check, `FAILED` a conversion error and `EXISTING_UNVERIFIED` a PDF whose association was not confirmed. Preserve an existing PDF for review.

The [local log](CONFIGURATION.md) appends one UTF-8 JSON object per event with `timestamp_utc` and `event`. Examples include `session_start`, `navigation_complete`, `redirect`, `capture_start`, `capture_complete`, `capture_error` and `session_end`. The completion event contains DNS context. Logging is separate from signed records and provides no tamper-proof custody history.

## Portable inventory

`iceveritas.almaz.ingesta.v1` adds a distinct run document. Each protected path is `location/relative_path` except for the root custody file. A closing leaf binds the path list. Provenance includes `run_id`, `record_id`, `capture_id`, `artifact_id`, `artifact_role`, `source_file`, `source_sha256`, `derived_file`, `derived_sha256`, `transformation_type`, tool, version, status and UTC. See [coverage and proof exclusions](INGESTA.md).

New application timestamps use UTC with a trailing Z and microseconds. Run IDs and filenames use compact UTC seconds and a unique suffix where needed. PNG tIME has whole-second precision. Historical timestamps remain unchanged.
