
# Contributing to IV Browser

Thank you for your interest in contributing to IV Browser,
developed within the IceVeritas — GigaVeritas Digital Data Suite.

IV Browser is designed to support the acquisition, documentation,
preservation and verification of digital evidence.

Contributions are evaluated not only for their technical quality,
but also for their impact on forensic integrity, traceability,
reproducibility and transparency.

## 1. Fundamental principles

All contributions must respect the following principles:

- Preservation of original evidence.
- Integrity and traceability of digital artifacts.
- Reproducibility and independent verification.
- Transparency of technical operations.
- Protection of personal and confidential information.
- Accurate documentation of limitations and uncertainties.
- Lawful and responsible use of technology.

Performance improvements must not compromise evidentiary integrity.

## 2. Areas of contribution

We welcome contributions in the following areas:

- Digital evidence acquisition.
- Cryptographic integrity verification.
- Chain-of-custody documentation.
- Timestamping and temporal verification.
- Merkle tree generation and verification.
- Reliability and error handling.
- Performance optimization.
- Cross-platform compatibility.
- Security research.
- Automated testing.
- Technical documentation and translations.
- Independent validation of forensic procedures.

## 3. Reporting issues

Before opening an issue, check whether the problem has already
been reported.

Bug reports should include:

- IV Browser version or commit identifier.
- Operating system and relevant dependencies.
- Steps required to reproduce the issue.
- Expected and observed behavior.
- Relevant logs, with sensitive information removed.
- Potential impact on evidence integrity or traceability.

Do not upload confidential evidence, credentials, authentication
tokens or personal information to public issues.

## 4. Submitting contributions

1. Fork the repository, where permitted.
2. Create a dedicated branch for your contribution.
3. Implement and document the proposed changes.
4. Perform relevant tests.
5. Submit a pull request.
6. Participate in the technical review process.

Significant architectural changes should be discussed with the
maintainers before implementation.

Each pull request should address a clearly defined objective.

## 5. Forensic integrity requirements

Contributions must not:

- Silently modify original evidence.
- Conceal acquisition errors or incomplete results.
- Replace original artifacts with processed derivatives.
- Remove relevant provenance or custody information.
- Represent unverified operations as successfully verified.
- Fabricate timestamps, metadata or verification results.

Derived artifacts must be distinguishable from original artifacts.

Any change affecting hashing, timestamping, manifests, evidence
identifiers or verification procedures must be explicitly
documented and independently testable.

A valid cryptographic hash must not be presented as proof of
authorship, factual accuracy or historical authenticity.

## 6. Testing and reproducibility

Contributors should provide sufficient information for an
independent reviewer to reproduce the results.

Where applicable, tests must cover:

- Normal execution.
- Invalid or incomplete input.
- Interrupted operations and recovery.
- Evidence tampering detection.
- Cryptographic verification failures.
- External service unavailability.
- Concurrent operations and data consistency.
- Regression and backward compatibility.

Performance claims must include the testing environment,
methodology and relevant benchmark results.

Synthetic or appropriately anonymized datasets should be used
for testing.

## 7. AI-assisted contributions

The responsible use of artificial intelligence in development,
documentation and testing is permitted.

Contributors must:

- Review and understand submitted code.
- Verify generated claims and technical references.
- Test AI-generated implementations.
- Disclose substantial AI assistance.
- Protect confidential source material and evidence.

AI-generated results are not exempt from technical review.

Human contributors remain responsible for their submissions.

## 8. Security and responsible disclosure

Potential vulnerabilities affecting evidence integrity,
confidentiality or system security should be reported privately
to the maintainers before public disclosure.

Reports should describe the issue, its potential impact and
the conditions required to reproduce it.

Do not publicly disclose confidential data or operational
exploit details before appropriate coordination.

## 9. Intellectual property and licensing

Contributors must have the necessary rights to submit their
contributions.

Third-party code, libraries and other materials must be
identified, and their licensing conditions must be respected.

Contributions are subject to the applicable repository license.
Submitting a contribution does not independently grant rights
over third-party evidence or personal data.

## 10. Review and acceptance

All contributions are subject to review by the project
maintainers.

Contributions may be rejected when they:

- Compromise forensic integrity.
- Introduce undocumented behavior.
- Cannot be adequately tested or reproduced.
- Create unnecessary security or privacy risks.
- Conflict with the project's technical objectives.

Technical claims must be supported by verifiable evidence,
regardless of their source.

---

IceVeritas | Digital Evidence Research

Preserve the facts today so they can speak tomorrow.
