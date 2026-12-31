# Interpretation and known limitations

| Question | What the record supports |
|---|---|
| Integrity | Matching SHA-256 digests support byte equality against a reference. Assess the reference and signature separately. |
| Authenticity | A verified signature links specific manifest bytes to a key. Establish who controlled the key and whether the certificate is trusted independently. |
| Provenance | IDs, filenames, DNS context and conversion records document reported relationships. Local records can be incomplete or altered. |
| Preservation | Exclusive writes and atomic manifest updates reduce accidental replacement. Long-term storage, access control, backups and periodic checks remain separate duties. |
| Chain of custody | Event times assist reconstruction. Document each handler, transfer, access and storage change independently. |
| Truth and evidentiary value | A captured representation can contain inaccurate or manipulated claims. Its meaning and evidentiary weight depend on context and corroboration. No certification, regulatory compliance or judicial admissibility is asserted. |

## Why the version remains Beta

Publication is atomic per file, not across the entire directory. Rechecking prior captures on each append increases I/O with record size. An identical byte-for-byte replacement made before verification is indistinguishable by digest alone. Conversion reports are unsigned.

- Controlled Linux validation is supplemented by the [operational PETI record](../../../../examples/real-world-peti-2026-12-29/README.md) in X11 window mode. Multiple tabs or windows, scaling, overlays, lazy loading, redirects and changing content can separate the PNG from the page snapshot. MHTML cannot guarantee replay or capture all network activity.
- DNS results reflect the resolver at query time. They establish neither a Chromium peer address nor a TLS session. Website TLS certificate collection and preservation remain pending. Host UTC depends on the system clock. No claim of eIDAS compliance or guarantee of judicial admissibility is made.
- Separate file writes can leave partial records after interruption or disk exhaustion. Conversion can finish later or remain pending. A logging failure can leave gaps. Capture errors can trigger duplicate dialogs in the current UI.
- The [v1 verification gap](MANIFEST_SIGNATURE.md) remains for historical records. V2 completeness concerns only the four declared files per capture. Neither schema establishes that every intended capture was taken. Revocation requires a [strict profile](VALIDATION.md). Signing a record cannot repair missing evidence.
- Native Wayland, Windows, other browser builds and nonlocal filesystem semantics are unvalidated.

## Portable runs

[Transfer verification](INGESTA.md) needs the entire closed run. Beta 2 ingestion still needs its external input root for physical verification. The local writer lock coordinates cooperating processes. A stable scan cannot freeze an untrusted filesystem. Repeated hashing and decoded PNG comparisons can be expensive. Incomplete conversions and unexpected destinations require investigation. CMS trust, external root protection, broader graphical coverage, TSA trust, MKV tool behavior and power loss on physical media remain separate validation tasks.
