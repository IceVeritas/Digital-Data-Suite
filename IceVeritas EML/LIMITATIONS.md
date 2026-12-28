
# Known limitations

## IceVeritas EML v1.0.0

IceVeritas EML provides tools for email preservation, documentary analysis and cryptographic verification. Its results must be interpreted within the scope of the operations performed and the evidence available.

## 1. Integrity and completeness

- Matching SHA-256 values establish consistency between the bytes compared.
- Completeness is assessed against the expected evidence inventory.
- Successful verification does not establish that every message from the original source was acquired.
- A consistently modified dataset cannot independently establish its own trusted reference.
- Documentary interpretation and binary preservation constitute separate verification processes.

Independent reference values are required when verifying a dataset against a previously established commitment.

## 2. Merkle tree verification

The current Merkle implementation uses SHA-256, domain-separated leaf and internal node hashes, and duplication of the final node at levels containing an odd number of nodes.

The Merkle root alone does not establish:

- Evidence identity.
- Documentary metadata.
- Original file location.
- Exact cardinality and multiplicity.
- Completeness of the original acquisition.

These properties require additional verification of manifests, references, ordering, indices and inclusion proofs.

The use of domain-separation prefixes does not constitute a claim of full RFC 6962 compliance.

## 3. Authenticity and temporal accreditation

IceVeritas EML does not independently establish:

- Sender identity.
- Message authorship.
- Authenticity of declared information.
- Veracity of message content.
- Independently accredited creation or transmission time.

Email Date and Received headers are documentary observations. Local system timestamps do not independently establish trusted time.

Cryptographic signature indicators and authentication headers are identified, but their presence does not establish successful authentication or signature validation.

Independent authentication and trusted timestamping mechanisms are required where these guarantees are necessary.

## 4. EML and MIME interpretation

Metadata extraction depends on the applicable extraction profile and the behavior of the Python email parser.

Interpretation may be affected by:

- Malformed or incomplete headers.
- Unsupported character encodings.
- Defective MIME structures.
- Ambiguous message identifiers.
- Missing or unreliable time zone information.
- Differences between parser versions.

Conversation grouping and message relationships may contain inferred associations and should remain subject to documentary review.

Historical manifests cannot provide metadata that was not recorded under their original extraction profile.

Original EML files remain the primary binary reference.

## 5. Privacy and public reporting

Public reports contain a restricted selection of documentary and cryptographic fields.

Nevertheless, references, hashes and other metadata may enable correlation with independently available information.

Public disclosure requires an appropriate review of the information selected for publication.

Private reports, inventories and manifests may contain:

- Personal email addresses.
- Bcc information.
- Message identifiers.
- Technical headers.
- File paths.
- Other identifying metadata.

These records should remain within the authorized private environment.

Advanced pseudonymization, configurable disclosure policies and extended public documentary reporting are outside the scope of v1.0.0.

## 6. Filesystem and operational limitations

Controlled file creation and overwrite protection depend on filesystem behavior and the operating environment.

An abrupt interruption may leave:

- An incomplete preservation batch.
- Temporary files requiring controlled review.
- An isolated HTML digest receipt without its corresponding report.

Only completed and successfully verified preservation batches should be treated as finalized.

The current implementation does not guarantee protection against a privileged administrator or a concurrent process controlling the storage environment.

## 7. Platform compatibility

Version 1.0.0 has completed validation under:

- Windows 10, build 19045.
- CPython 3.14.10.
- Node.js 24.22.3 for the complete regression suite.

Although the runtime modules use the Python standard library, full validation of this distribution under Linux and macOS remains pending.

Filesystem restrictions, permissions, symbolic links and path handling may behave differently across platforms.

## 8. Scope of use

IceVeritas EML is a technical toolkit supporting the preservation, documentation and verification of electronic correspondence.

It does not replace independent expert assessment or establish the legal admissibility of digital evidence in a particular jurisdiction.

No forensic certification is claimed.

The scope of each verification should be documented together with its inputs, results and limitations.

---

**IceVeritas — Atanas Atanasov**

[icedux.com](https://icedux.com)
