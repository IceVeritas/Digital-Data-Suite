# Security and privacy

## Before acquisition

- Use an authorized, isolated desktop and a trusted output root with restricted permissions. Keep profiles, keys and records outside the repository. A dedicated profile persists across sessions and can hold tokens, cookies and browsing history.
- Keep the CDP port private. The controller contacts loopback and launches Chromium with `--remote-allow-origins=*`. Do not forward the debugging port or share the session with untrusted processes. Verify the selected browser and profile before proceeding.
- Treat dispatcher configuration as executable-code selection. Use simple record prefixes and avoid shared directories, symlinked paths and untrusted existing PNGs.

## Handling records

Screen regions, MHTML, notes, DNS data, URLs and logs can expose private content. Treat snapshots as untrusted active material. Review copies in an isolated environment. Restrict access to originals and store any redacted export separately. Never include a case, log, private path, certificate password or live URL list in a public issue.

Protect the PKCS#12 separately. Check the signer fingerprint and trust roots through an independent channel. The [signature report](MANIFEST_SIGNATURE.md) distinguishes identity, chain, usage, time and artifact coverage. Preserve the verification result, tool version and handover record.

## External effects

Actual navigation and DNS lookup can generate network traffic. Optional commands can contact timestamp authorities or calendars, or invoke a local Bitcoin node client. Review their settings before separate use.

## Publication boundaries

Use a local filesystem supporting advisory locks, hard links, atomic replacement and directory sync. The controller rejects ambiguous references, unexpected changes and missing originals before commit. Final identity checks reduce the interval in which a file can change unnoticed. They cannot freeze an untrusted filesystem. Keep unrelated writers out of the directory.

Signing checks structure and key policy, not the current contents of every referenced artifact. Always verify after signing. The signer attempts a nonblocking lock when the native record lock exists. On `RECORD_BUSY`, wait for the writer to finish and review the current manifest. Archive signed sets read-only. The controller detects the default signature name only. An alternate signature stored elsewhere cannot prevent later edits.

Protect an independent reference to the final Merkle root. During verification use a read-only copy and local trust material. Keep lock files intact and restrict output access. The [ingestion policy](INGESTA.md) distinguishes transfer integrity, native coverage and timestamp trust.
