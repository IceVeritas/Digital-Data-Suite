
# IceVeritas EML v1.0.0

**English** | [Español](docs/README.es.md)

**Email preservation, digital chain of custody and independent cryptographic verification.**

[Features](#features) · [Architecture](#architecture) · [Requirements](#requirements) · [Getting started](#getting-started) · [Command-line reference](#command-line-reference) · [Verification](#independent-verification) · [Tests](#automated-tests) · [Changelog](CHANGELOG.md)

---

IceVeritas EML is an open-source toolkit designed to preserve email correspondence in EML format, maintain its binary integrity, extract documentary metadata and generate verifiable records of digital evidence.

Developed by **Atanas Atanasov — IceVeritas** as a component of the GigaVeritas Digital Data Suite.

## Features

### Email preservation

- Byte-for-byte preservation of original EML files.
- SHA-256 integrity verification.
- Hash-chained digital custody records.
- Evidence inventory and duplicate detection.
- Verification of preserved files, manifests and custody records.
- Safe file creation and protection against accidental overwrites.

### Documentary analysis

- Extraction of email headers and addresses.
- Private handling of Bcc information.
- Preservation of original date values and UTC normalization.
- MIME structure analysis.
- Classification of attachments, inline resources and signature indicators.
- Identification of message relationships and conversations.
- Detection of duplicate messages and conflicting Message-ID values.

### Cryptographic verification

- Deterministic SHA-256 Merkle tree construction.
- Individual inclusion proofs.
- Full structural verification.
- Verification of documentary correspondence.
- Comparison against independently obtained Merkle roots.
- Compatibility with historical IceVeritas Merkle profiles.

### Documentary reporting

- Private HTML reports with detailed email metadata.
- Public HTML reports containing authorized fields.
- Standalone basic and interactive Merkle HTML reports.
- Reproducible Merkle report generation.
- Independent SHA-256 receipts for generated Merkle HTML files.

All processing takes place locally. No external web services are required.

## Architecture

| Module | Responsibility |
|---|---|
| `forensic_core.py` | Shared file access, path validation, timestamps and controlled writes |
| `eml_documental.py` | EML header, date, address, MIME and relationship extraction |
| `inventariar_eml.py` | Email inventory generation |
| `preservar_eml.py` | Binary preservation, custody and batch verification |
| `merkle_tree.py` | Generic Merkle tree construction and verification |
| `generar_html_eml.py` | Public and private documentary reports |
| `generar_html_merkle.py` | Independent cryptographic HTML reports |

### Workflow

```mermaid
flowchart TD
    A["EML files"] --> B["Inventory"]
    A --> C["Binary preservation"]
    C --> D["Private manifest and custody"]
    C --> E["Public manifest and Merkle tree"]
    D --> F["Private HTML"]
    E --> G["Public HTML"]
    E --> H["Merkle HTML"]
```

## Requirements

Version 1.0.0 has been validated in the following environment:

| Component | Validated version |
|---|---|
| Operating system | Windows 10, build 19045 |
| Python | CPython 3.14.10 |
| Node.js | 24.22.3 |
| IceVeritas-Core | 2.5.0 |
| Merkle Tree | V1.0.2 |

The tools use the Python standard library. No pip installation is required.

Node.js is required when running the complete regression suite, which includes a simulated DOM test.

Linux and macOS have not completed the full validation process for this distribution.

Command-line messages and generated reports are currently in Spanish.

## Getting started

Extract the complete distribution archive into a new directory and open PowerShell in its root.

### 1. Explore the synthetic example

The [examples](examples/) directory contains a synthetic batch of ten EML files, together with manifests, custody records, Merkle proofs and HTML reports.

The dataset includes intentional duplicates, incomplete dates and malformed MIME structures to demonstrate how IceVeritas EML handles different input conditions.

All example correspondence is synthetic.

Verify the included batch:

```powershell
python -B src/preservar_eml.py verify --run-dir examples/batch
```

Explore the generated reports:

- [Private documentary report — synthetic example](examples/private.html)
- [Public documentary report](examples/public.html)
- [Basic Merkle report](examples/basic.html)
- [Interactive Merkle report](examples/detail.html)

### 2. Create an inventory

Prepare a writable `inbox` directory containing copies of the EML files.

```powershell
python -B src/inventariar_eml.py --input inbox
```

The inventory is a private document created inside the input directory.

Skip this operation when working with a read-only source.

### 3. Preserve a new EML batch

Prepare an independent output directory named `runs`.

```powershell
python -B src/preservar_eml.py preserve --input inbox --output runs
```

The preservation process produces copies of the original EML files, documentary manifests, custody records and a public Merkle commitment.

Select the intended preservation run.

```powershell
$run = (Get-ChildItem runs -Directory -Filter eml_run_* | Sort-Object Name -Descending | Select-Object -First 1).FullName
```

Confirm that `$run` refers to the correct batch before continuing.

### 4. Verify the preserved batch

```powershell
python -B src/preservar_eml.py verify --run-dir $run
```

### 5. Prepare report inputs

```powershell
$m = "$run/02_publico/eml_merkle_publico.json"
$c = "$run/02_publico/eml_manifiesto_publico.csv"
$p = "$run/01_privado/eml_manifest_privado.json"
```

Use new output filenames for the generated reports.

### 6. Generate a private documentary report

```powershell
python -B src/generar_html_eml.py private --manifest $p --merkle $m --csv $c --output private.html
```

Private reports contain detailed documentary information, including original email addresses and Bcc recipients when available.

Keep reports generated from real correspondence within the authorized private environment.

### 7. Generate a public documentary report

```powershell
python -B src/generar_html_eml.py public --merkle $m --csv $c --output public.html
```

Public reports use a restricted set of fields. Review the intended publication before making it available to third parties.

### 8. Generate independent Merkle reports

Basic report:

```powershell
python -B src/generar_html_merkle.py --merkle $m --output basic.html
```

Detailed interactive report:

```powershell
python -B src/generar_html_merkle.py --merkle $m --csv $c --view detail --output detail.html
```

Both reports contain cryptographic verification information and an associated external SHA-256 receipt.

## Command-line reference

### inventariar_eml.py

Creates a preliminary private inventory.

Required argument:

- `--input`

### preservar_eml.py

Commands:

- `preserve`
- `verify`

Optional reference mapping:

- `--ref-map`

Reference maps use semicolon-separated fields:

```csv
ruta_relativa;ref
```

### generar_html_eml.py

Commands:

- `private`
- `public`

Both support:

- `--output-root`
- `--overwrite`

Use `--overwrite` explicitly only when replacing an existing report is intended.

### generar_html_merkle.py

Required arguments:

- `--merkle`
- `--output`

Optional arguments:

- `--csv`
- `--expected-root`
- `--view basic`
- `--view detail`

For the EML Merkle profile, public evidence references must use the `EML-` prefix followed by at least four digits.

### merkle_tree.py

Supports generic manifests using the `iceveritas.manifest/2.0` profile.

Build a generic Merkle receipt:

```powershell
python -B src/merkle_tree.py build --manifest manifest.json --output receipts
```

Verify a receipt:

```powershell
python -B src/merkle_tree.py verify --bundle receipt.json
```

Additional options include:

- `--exclude-manifest-hash`
- `--manifest`
- `--expected-root`
- `--record-id`

Generic receipts may contain private names, references and paths. Review them before disclosure.

The standalone HTML adapter uses positional labels to restrict the information exposed in its reports.

For further command-line information:

```powershell
python -B src/merkle_tree.py --help
```

The same help option is available for the other command-line tools.

## Independent verification

IceVeritas EML provides independent verification procedures for the software distribution, preserved evidence and generated cryptographic reports.

- Verify the downloaded ZIP against its published SHA-256.
- Verify distributed files using `SHA256SUMS.txt`.
- Independently calculate the SHA-256 of original EML files.
- Compare file sizes, evidence references and multiplicity.
- Verify custody records and Merkle inclusion proofs.
- Compare the Merkle root against an independently trusted reference when available.

See the [independent verification guide](docs/verification.md) for detailed procedures.

## Automated tests

Version 1.0.0 includes a standalone regression suite of **184 automated tests**.

The tests cover preservation, custody, metadata extraction, Merkle construction, structural verification, report generation, privacy controls, path safety and concurrent file creation.

Run the complete suite:

```powershell
python -I -B -X utf8 -m unittest discover -s tests -v
```

The tests have passed both from the standalone distribution directory and from the extracted distribution ZIP.

## Methodological principles

IceVeritas EML distinguishes three aspects of digital evidence processing:

- **Preservation:** maintaining the original bytes and documenting their handling.
- **Verification:** checking the integrity and consistency of preserved records.
- **Interpretation:** extracting and organizing documentary information according to explicit processing rules.

Cryptographic integrity does not independently establish sender identity, authorship, authenticity or the truthfulness of a message.

Completeness is assessed against the expected evidence inventory.

An email date is a value declared within the message. It does not constitute independent temporal accreditation.

Cryptographic signature indicators are identified but their validity is not established by this version.

IceVeritas EML does not claim forensic certification.

See [Known limitations](LIMITATIONS.md) for further information.

## Development

IceVeritas EML is part of the continuous development of the IceVeritas digital evidence framework.

The next development cycle will focus on extended public documentary reporting, configurable disclosure policies and email address pseudonymization.

Development history and version changes are documented in the [Changelog](CHANGELOG.md) and [Release notes](RELEASE_NOTES.md).

## Author and license

**Atanas Atanasov — IceVeritas**

Website: [icedux.com](https://icedux.com)

Repository: [GigaVeritas Digital Data Suite](https://github.com/IceVeritas/GigaVeritas-Digital-Data-Suite)

Licensed under the [GNU Affero General Public License v3.0 or later](LICENSE).
