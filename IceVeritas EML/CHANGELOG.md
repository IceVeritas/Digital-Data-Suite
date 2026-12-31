# Development history

The order reflects the retained reports, manifests and test logs. Dates are UTC document or snapshot dates, not public release dates. No earlier public release is asserted.

| Date | Stage | Changes and evidence |
|---|---|---|
| 2026-11-19 to 2026-12-28 | Prototype, retrospectively classified | Retained module modification dates span this range. The suite's start date is unknown. Inventory, preservation, reporting and generic Merkle V1.0.1 existed before the audit. No formal suite version or consolidated test count was established. |
| 2026-12-28 | EML-00 | Technical audit identified exposure through inappropriate CSV input, weak custody checks, path risks and interpretation defects. Diagnostic review, no release test count assigned. |
| 2026-12-28 | EML-01 | Added strict public CSV checks, custody sequence and artifact reconciliation, path controls and tree reconstruction. 124 tests passed. Metadata interpretation remained limited. |
| 2026-12-28 | EML-03A | Merkle Tree V1.0.2 checked structure, multiplicity, proofs and optional documentary correspondence. 10 new test groups and 124 prior controls passed. Generic compatibility checks used synthetic receipts. |
| 2026-12-28 | EML-03A.1 | IceVeritas-Core 2.5.0, microsecond timestamps, unique run IDs and exclusive concurrent writes. Strict header checks retained. 149 tests passed. |
| 2026-12-28 | EML-02 | Private v2 extraction added ordered headers, private Bcc, date uncertainty, MIME and relationship analysis. Corrected mbox flags. Kept historical v1 verification. 171 tests passed. Signature validation remained out of scope. |
| 2026-12-28 | EML-03B | Standalone basic and detailed Merkle HTML, external digest and generic adapter with restricted disclosure. 184 tests passed. Numeric EML references required for this renderer. |
| 2026-12-28 | EML-05 | Prepared v1.0.0 source distribution, bilingual instructions, portable synthetic examples and local regression fixtures. 184 tests passed from the standalone directory. No change to CLI behavior or Merkle profiles. |

EML-04 was not implemented. Advanced pseudonymization and expanded public correspondence reporting are reserved for consideration in v1.1.0.
