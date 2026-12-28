
# IceVeritas EML v1.0.0

**Initial release — Email preservation and independent cryptographic verification**

IceVeritas EML v1.0.0 introduces a standalone toolkit for preserving electronic correspondence, documenting digital chain of custody, extracting EML metadata and generating independently verifiable documentary and cryptographic reports.

This release establishes the foundation for the continued development of email preservation tools within the GigaVeritas Digital Data Suite.

## Release highlights

### Preservation and custody

- Byte-for-byte preservation of original EML files.
- SHA-256 integrity verification.
- Hash-chained digital custody records.
- Evidence inventories and duplicate detection.
- Verification of preserved files, manifests and custody records.
- Protected file creation and concurrent execution controls.

### Documentary analysis

- Detailed extraction of email headers and metadata.
- Original date preservation and UTC normalization.
- Private handling of Bcc information.
- MIME structure and attachment classification.
- Message relationship and conversation analysis.
- Detection of duplicate messages and conflicting Message-ID values.

### Cryptographic verification

- Deterministic SHA-256 Merkle tree construction.
- Individual inclusion proofs.
- Full structural verification.
- Verification against original manifests.
- Comparison with independently obtained Merkle roots.
- Compatibility with historical IceVeritas Merkle profiles.

### Reporting

- Private documentary HTML reports.
- Public HTML reports with restricted disclosure.
- Standalone basic and interactive Merkle HTML reports.
- Reproducible Merkle report generation.
- Independent SHA-256 receipts for generated Merkle reports.

## Component versions

| Component | Version |
|---|---|
| IceVeritas EML | 1.0.0 |
| IceVeritas-Core | 2.5.0 |
| Merkle Tree | V1.0.2 |
| Private preservation schema | v2, with v1 reading compatibility |
| EML/MIME extraction profile | `iceveritas.eml_mime.v2` |
| Private HTML profile | `iceveritas.eml_html.private.v2` |
| Public EML Merkle profile | `iceveritas.eml_merkle_public.v1` |
| Generic Merkle profile | `iceveritas.merkle_tree.v1` |

## Validation

This release includes a standalone regression suite of **184 automated tests**.

All tests passed in the following environment:

- Windows 10, build 19045.
- CPython 3.14.10.
- Node.js 24.22.3.

The suite was executed successfully both from the standalone distribution directory and from the extracted distribution archive.

Additional validation included:

- Concurrent file creation and overwrite protection.
- Reproducible Merkle HTML generation.
- Visual inspection of generated HTML reports in Microsoft Edge.
- Verification of historical preservation records.
- Preservation of existing cryptographic commitments.

See the [independent verification guide](docs/verification.md) for additional information.

## Distribution

IceVeritas EML is distributed as a standalone source package containing:

- Seven Python modules.
- Automated regression tests.
- Synthetic example datasets.
- Documentary and cryptographic HTML examples.
- English and Spanish documentation.
- SHA-256 integrity manifest.

The runtime modules use the Python standard library and require no pip installation or external web services.

## Known limitations

- Full validation of this distribution on Linux and macOS remains pending.
- Cryptographic signature indicators are identified without establishing signature validity.
- Cryptographic integrity does not independently establish authorship, sender authenticity or trusted time.
- Advanced pseudonymization and extended public documentary reporting are reserved for a future release.

See [Known limitations](LIMITATIONS.md) for a detailed description.

## Roadmap

The next planned development cycle, v1.1.0, will focus on:

- Configurable pseudonymization of email addresses.
- Extended public documentary reports.
- Configurable disclosure policies.
- Preservation of documentary relationships while protecting personal information.

## Documentation

- [English documentation](README.md)
- [Documentación en español](docs/README.es.md)
- [Development history](CHANGELOG.md)
- [Independent verification](docs/verification.md)
- [Known limitations](LIMITATIONS.md)

## Copyright and license

Copyright © 2026 Atanas Atanasov — IceVeritas.

IceVeritas EML is free and open-source software distributed under the [GNU Affero General Public License v3.0 or later](LICENSE).

The software is distributed without warranty.

Website: [icedux.com](https://icedux.com)

Repository: [GigaVeritas Digital Data Suite](https://github.com/IceVeritas/GigaVeritas-Digital-Data-Suite)
