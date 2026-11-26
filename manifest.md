# GigaVeritas Digital Evidence Suite
## Project Manifest

**Manifest Version:** 1.1.0  
**Project Version:** TBD  
**Project Status:** Initial Specification - Modular Integration Phase  
**Document Type:** Project Architecture and Governance Manifest  
**Last Updated:** 2026-11-26

---

## 1. Project Identity

**Project Name:** GigaVeritas Digital Evidence Suite  
**Project Repository:** `GigaVeritas-Digital-Evidence-Suite`  
**Ecosystem:** GigaVeritas / IceVeritas

The GigaVeritas Digital Evidence Suite is a modular ecosystem for digital evidence acquisition, preservation, processing, verification, and documentation.

The Suite brings together independent tools and components under a common architectural framework. Its purpose is to provide a structured and traceable workflow for handling digital material while preserving the distinction between original evidence, derived artifacts, processing records, and verification data.

The Suite is designed as an evolving project. Existing implementations, reference components, planned modules, and platform-specific adaptations must remain clearly distinguishable throughout development.

## 2. Project Objectives

The principal objectives are:

1. Provide modular tools for acquiring digital material from supported sources.
2. Preserve original evidence and maintain traceability throughout processing.
3. Record acquisition and processing events through structured provenance mechanisms.
4. Generate cryptographic hashes and integrity-verification artifacts.
5. Support Merkle-based verification and external timestamp anchoring.
6. Produce structured manifests and documentary reports.
7. Separate acquisition, conversion, ingestion, verification, and reporting responsibilities.
8. Develop a consistent cross-platform architecture for Windows and Linux.
9. Maintain reproducible workflows and transparent technical limitations.
10. Preserve the provenance and licensing obligations of reused code.

The Suite does not treat a cryptographic hash as proof that the underlying information is authentic or factually correct. Hashes and verification structures establish integrity relative to a reference value; they do not independently establish the truth of the recorded content.

## 3. Architectural Principles

The Suite follows these principles:

- **Modularity:** Each component has a defined responsibility and interface.
- **Separation of concerns:** Acquisition, preservation, conversion, verification, and presentation must not be unnecessarily coupled.
- **Evidence preservation:** Original source artifacts must remain distinguishable from derived or processed files.
- **Traceability:** Relevant operations should produce identifiable records.
- **Verifiability:** Integrity claims must be supported by reproducible verification procedures.
- **Transparency:** Failed, pending, skipped, and incomplete operations must not be represented as successful.
- **Portability:** Platform-specific functionality must be isolated from portable application logic.
- **Provenance:** Reused code and external dependencies must retain identifiable origins and licensing information.

## 4. Core Components

The following components define the principal functional areas of the Suite. Their implementation and integration status must be evaluated independently.

### 4.1 GV Browser

**Primary responsibility:** Web-based evidence acquisition.

GV Browser is intended to provide a controlled environment for browsing, inspecting, and capturing web content.

Its scope includes:

- Browser-based acquisition workflows.
- Navigation and inspection of web resources.
- Evidence capture and associated records.
- Structured handling of capture-related metadata.
- Integration with the Suite's preservation and provenance mechanisms.

**Known development context:** GV Browser Beta 1.2.0 has been developed for Linux using X11.

**Status:** Existing reference implementation — integration and broader platform validation pending.

### 4.2 X Scraper

**Primary responsibility:** Acquisition and extraction of information from X.

The X acquisition component is intended to support the collection of publication-related information and associated evidence.

Its scope includes, where supported by the implementation:

- Locating individual publications.
- Extracting available publication text and account information.
- Recording publication and account availability states.
- Associating extracted information with visual evidence.
- Maintaining references to source URLs and acquisition records.

Automated extraction must not be treated as a substitute for the preservation of the underlying visual or source artifacts.

**Status:** Existing development components — Suite integration and validation pending.

### 4.3 Overpass Importer / Extractor

**Primary responsibility:** Geospatial data acquisition and processing.

This component is intended to support the import and extraction of geospatial information, including workflows based on Overpass data sources.

Its final scope, supported data formats, and interfaces must be defined against the actual implementation before being treated as a completed Suite component.

**Status:** Planned / implementation status to be confirmed.

### 4.4 Forensic Core

**Primary responsibility:** Shared forensic processing services.

Forensic Core provides or is intended to provide reusable functionality shared by the Suite's processing components.

Its responsibilities may include:

- Common file and metadata operations.
- Hash calculation and comparison.
- Shared validation routines.
- Common data structures and processing utilities.
- Coordination with provenance and evidence-preservation services.

The Core must not absorb responsibilities that belong to specialized modules such as image conversion, ingestion, or external timestamp anchoring.

**Status:** Existing reference implementation — integration scope to be confirmed.

### 4.5 Provenance

**Primary responsibility:** Event traceability and integrity of provenance records.

The Provenance component provides a structured mechanism for recording events in JSON Lines format.

The reference implementation includes:

- Sequential event records.
- SHA-256-based hash chaining.
- References to previous event hashes.
- Continuity and integrity verification.
- Synchronized writes to disk.

The hash chain provides a mechanism for detecting modifications to recorded event sequences. It must not be described as absolute immutability: an attacker with sufficient privileges may be able to alter or reconstruct records and their associated hashes.

**Status:** Existing reference implementation — Suite integration pending.

### 4.6 Merkle Tree

**Primary responsibility:** Structured cryptographic integrity verification.

The Merkle component provides mechanisms for constructing and verifying Merkle trees from evidence-related hashes.

The reference implementation includes:

- Deterministic tree construction.
- SHA-256 hashing.
- Domain separation for leaf and node hashing.
- Merkle root generation.
- Individual inclusion proofs.
- Verification of Merkle bundles and proofs.

The generated root commits cryptographically to the defined set of input hashes. An inclusion proof demonstrates that a particular entry belongs to the set represented by the examined root.

A successful verification does not independently establish the authenticity, origin, or factual accuracy of the underlying evidence.

**Status:** Existing reference implementation — Suite integration pending.

### 4.7 Blockchain Anchor

**Primary responsibility:** External timestamp anchoring.

The Blockchain Anchor component provides an external anchoring workflow based on OpenTimestamps.

Its reference implementation includes:

- Submission of cryptographic commitments to public calendars.
- Generation of `.ots` receipts.
- Inspection and upgrading of pending timestamp proofs.
- Examination of available attestations and Bitcoin confirmation status.

The component must distinguish between pending and confirmed proofs. A generated `.ots` receipt must not automatically be described as a completed or confirmed Bitcoin timestamp.

OpenTimestamps anchoring is a separate mechanism from RFC 3161 timestamping. They must remain technically and operationally distinguishable.

**Status:** Existing reference implementation — Suite integration pending.

### 4.8 Ingesta

**Primary responsibility:** Evidence reception, preservation, and custody registration.

Ingesta is responsible for handling incoming evidence and preparing it for preservation and subsequent processing.

Its responsibilities include, as supported by the implementation:

- Receiving and organizing evidence files.
- Preserving original files.
- Calculating and recording cryptographic hashes.
- Recording relevant metadata.
- Maintaining custody-related information.
- Generating structured manifests and processing records.
- Integrating with integrity-verification mechanisms where configured.

Ingesta is not the image-conversion component. PNG-to-PDF conversion belongs exclusively to GV Image Converter.

The system must distinguish original evidence from auxiliary files and generated derivatives.

**Status:** Existing reference implementation — Suite integration and validation pending.

### 4.9 GV Image Converter

**Primary responsibility:** Image conversion and derivative generation.

GV Image Converter is the designated component for image conversion workflows, including PNG-to-PDF conversion.

Its responsibilities must remain separate from Ingesta. Conversion produces a derivative artifact and must not silently replace or modify the original evidence file.

The relationship between the original image and its converted derivative should remain traceable through appropriate metadata and integrity records.

**Status:** Component identified in the project architecture — implementation and integration status to be confirmed.

### 4.10 Reporting and Presentation Layer

**Primary responsibility:** Structured presentation of collected and processed information.

The reporting layer is intended to generate human-readable representations of evidence records, findings, metadata, and associated references.

It must preserve distinctions between:

- Source publication dates.
- Acquisition timestamps.
- File-system timestamps.
- Processing timestamps.
- Verification results.
- Missing or unavailable metadata.

Reports must not silently convert unavailable information into asserted facts.

**Status:** Existing supporting scripts and reference implementations — consolidation into the Suite pending.

## 5. Evidence Integrity and Verification Layer

The Suite's integrity architecture is based on complementary mechanisms with distinct purposes.

| Component | Main function |
|---|---|
| Provenance | Records processing events and their sequence |
| SHA-256 | Identifies file content through cryptographic hashes |
| Merkle Tree | Organizes hashes into verifiable structures |
| Blockchain Anchor | Provides external timestamp anchoring through OpenTimestamps |
| RFC 3161 | Provides a separate trusted timestamping mechanism when configured |

These mechanisms are complementary, not interchangeable.

The Suite must report the actual result of each operation. In particular:

- A calculated hash is not equivalent to a verified chain of custody.
- A valid Merkle proof does not establish the authenticity of the source.
- A pending OpenTimestamps receipt is not a confirmed timestamp.
- An unavailable RFC 3161 service must be reported as unavailable or failed, not as successful.
- A successful integrity check applies only to the files and records actually examined.

## 6. Cross-Platform Development Strategy

The Suite is intended to support a cross-platform architecture.

Platform-specific functionality must be isolated through a dedicated Platform Layer. Portable business logic should not depend unnecessarily on operating-system-specific interfaces.

The initial validation matrix is:

| Component / Environment | Windows | Linux X11 | Linux Wayland |
|---|---|---|---|
| Original Digital Evidence Framework | Tested reference environment | Pending | Pending |
| GV Browser | Pending | Development / testing | Pending |
| Shared Suite architecture | Pending | Pending | Pending |
| Platform-specific capture functions | Pending | Under development | Pending |

The term *tested* applies only to the specific environment and configuration actually examined. Compatibility must not be inferred from the existence of a shared codebase.

Cross-platform reuse must follow a controlled process:

1. Identify portable logic and platform-dependent operations.
2. Isolate operating-system-specific dependencies.
3. Define common interfaces.
4. Adapt the platform implementation.
5. Test the adapted functionality independently.
6. Record the tested operating system, display server, dependencies, and limitations.

X11 and Wayland must be treated as distinct Linux display environments.

## 7. Repository Organization

The Suite is developed in a repository independent of the original public framework.

### 7.1 Original Repository

**Repository:** `GigaVeritas-Digital-Evidence-Framework`

The original repository remains independent and structurally intact.

Its existing code, Git history, documentation, and licensing must be preserved. The Suite may reference this repository and reuse eligible code under its applicable license conditions.

### 7.2 Suite Repository

**Repository:** `GigaVeritas-Digital-Evidence-Suite`

The Suite repository serves as the principal development and integration center for the modular ecosystem.

It may contain:

- Integrated components.
- Platform adapters.
- Shared libraries.
- Documentation.
- Tests and validation tools.
- Build and packaging configuration.
- Integration specifications.

References between the repositories are documentary links. They do not imply automatic synchronization, shared release cycles, or identical code.

## 8. Licensing and Third-Party Dependencies

The original `GigaVeritas-Digital-Evidence-Framework` repository is distributed under the MIT License.

When code from that repository is reused, the Suite must:

- Preserve applicable copyright notices.
- Include the MIT License text where required.
- Identify the source repository.
- Record the relevant source version or commit whenever practical.
- Document modifications.
- Maintain notices for third-party dependencies.

The Suite's own licensing model is independent and remains to be determined.

No licensing status should be inferred for a component solely because it is included in the same ecosystem.

## 9. Component Status Vocabulary

The following status terms should be used consistently:

| Status | Meaning |
|---|---|
| Implemented | Functionality exists and has been implemented |
| Existing Reference Implementation | Code exists but has not yet been integrated into the Suite |
| Integration Pending | Integration work remains outstanding |
| Planned | Component or functionality is specified but not yet implemented |
| Under Development | Active implementation work is in progress |
| Validation Pending | Required tests have not yet been completed |
| Platform Validation Pending | Compatibility with the specified platform has not been demonstrated |
| Deprecated | Component is no longer intended for active use |

A component may have more than one applicable status. For example, an existing implementation may also have integration and platform validation pending.

## 10. Testing and Validation

The Suite must adopt a validation process that distinguishes functional correctness, integrity verification, and platform compatibility.

Testing should cover:

- Unit tests for independent modules.
- Integration tests between components.
- File-preservation and hash-comparison tests.
- Provenance-chain verification.
- Merkle root and inclusion-proof verification.
- OpenTimestamps receipt generation and upgrade workflows.
- Error handling and incomplete operations.
- Platform-specific behavior.
- Regression testing after modifications.

Test results should identify the tested version, environment, configuration, and outcome.

A test that has not been executed must not be represented as passed.

## 11. Development Roadmap

The roadmap is organized into progressive stages.

### Stage 1 — Project Foundation

- Establish the independent Suite repository.
- Publish the project manifest.
- Define repository structure and contribution rules.
- Establish component status tracking.
- Document licensing and code provenance.

### Stage 2 — Component Inventory

- Review existing implementations.
- Identify dependencies and platform-specific code.
- Define module boundaries.
- Record integration requirements.
- Identify duplicated responsibilities.

### Stage 3 — Integrity Architecture

- Define interfaces for Provenance.
- Define Merkle integration.
- Define OpenTimestamps anchoring workflows.
- Document RFC 3161 as a separate timestamping mechanism.
- Standardize verification reporting.

### Stage 4 — Integration

- Integrate the existing reference components progressively.
- Establish common interfaces.
- Separate original evidence from derived artifacts.
- Consolidate reporting and manifest generation.

### Stage 5 — Cross-Platform Validation

- Validate Windows implementations.
- Validate Linux X11 implementations.
- Evaluate Linux Wayland compatibility.
- Record platform-specific limitations.

### Stage 6 — Suite Stabilization

- Complete integration testing.
- Establish release and versioning policies.
- Consolidate documentation.
- Publish stable release criteria.

The roadmap describes intended development stages and does not imply that any stage has already been completed.

## 12. Documentation Structure

The Suite repository should maintain a clear documentation structure.

Recommended documents:

- `README.md` — Project overview and entry point.
- `manifest.md` — Project identity, architecture, principles, and governance.
- `CHANGELOG.md` — Version history and notable changes.
- `ROADMAP.md` — Planned development stages.
- `LICENSE` — Suite licensing terms, once determined.
- `CONTRIBUTING.md` — Contribution and development guidelines.
- `docs/architecture/` — Architecture and component interfaces.
- `docs/components/` — Individual component documentation.
- `docs/security/` — Security and evidence-handling guidance.
- `docs/platforms/` — Platform-specific requirements and validation.
- `tests/` — Automated tests and validation procedures.

The project manifest is a static architectural and governance document. It is not a runtime evidence manifest and must not be confused with manifests generated for individual investigations or processing sessions.

## 13. Governance and Design Principles

The Suite must preserve the following governance principles:

1. Original repositories remain independently identifiable.
2. Code reuse must retain provenance and applicable licensing notices.
3. Components must have clearly defined responsibilities.
4. Original evidence must remain distinguishable from derivatives.
5. Processing operations must be traceable where technically supported.
6. Verification results must accurately reflect the operations performed.
7. Platform compatibility must be demonstrated through testing.
8. Documentation must distinguish implemented functionality from proposals.
9. No component should claim stronger guarantees than its implementation provides.
10. Architectural changes must be documented.

## 14. Manifest Version History

| Version | Date | Description |
|---|---|---|
| 1.0.0 | 2026-11-26 | Initial project manifest |
| 1.1.0 | 2026-11-26 | Expanded component inventory; added explicit Provenance, Merkle Tree, Blockchain Anchor, Ingesta, GV Image Converter, integrity architecture, component status vocabulary, and cross-platform validation strategy |

---

**End of Manifest**