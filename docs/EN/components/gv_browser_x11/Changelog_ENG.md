# GigaVeritas — GV Browser
## CHANGELOG

Chronological development history and record of changes to GV Browser.

---

## [1.2.0-beta] — November 23, 2026
### Area-Based Capture and Evidence Case Management

**New Features**

- Introduction of visual area selection by dragging the mouse over the page.
- Rectangular selection of the specific area to be captured.
- Cancellation of the selection using the `ESC` key.
- PNG capture limited to the selected area.
- Preservation of the complete MHTML snapshot of the page as documentary context.
- Introduction of two capture modes: full-page capture and selected-area capture.

**Evidence and Case Management**

- Introduction of individual, sequential identifiers for captures.
- Creation of independent evidence cases.
- Ability to continue working within an existing evidence case.
- Introduction of `manifest.json` to index captures within each evidence case.
- Recording of the capture type and selected-area coordinates.
- Preservation of SHA-256 hashes for PNG and MHTML artifacts.

**Technical Improvements**

- Exclusive file creation to prevent accidental overwriting.
- Atomic manifest updates.
- Chronological event logging through JSONL.
- Capture and selection handling through tasks independent of the graphical interface.
- Cleanup of the visual selector after completing or cancelling a selection.

---

## [1.1.0-beta] — November 22, 2026
### Sequential Navigation and Graphical Control

**New Features**

- Introduction of a graphical control interface based on Tkinter.
- Replacement of the console-based capture procedure with a graphical controller.
- Introduction of a configurable URL list through `config.json`.
- Sequential navigation through the URL list.
- Controls to move to the next item and return to the previous one.
- Detection of manual navigation performed directly in Chromium.
- Preservation of the position of the last selected list item.
- Ability to return to the URL list after manual navigation.
- Introduction of an operator annotation field.
- Visual indicators showing navigation and capture status.

**Technical Improvements**

- Separation of the graphical controller from the Chromium process.
- Navigation state management.
- Navigation and capture event logging in JSONL format.
- Error handling during navigation.
- Browser process and session shutdown management.

**Preserved Capture Mechanism**

- PNG capture.
- MHTML snapshot.
- SHA-256 hashes.
- JSON sidecar metadata.
- TXT evidence record.
- Delivery of files to the directory monitored by the ingestion system.

---

## [1.0.0] — November 19, 2026
### Initial Release

**Initial Features**

- Launch of Ungoogled Chromium / Chromium using an isolated browser profile.
- Communication with the browser through the Chrome DevTools Protocol (CDP).
- PNG screenshot capture.
- MHTML page snapshot.
- SHA-256 hash calculation.
- Generation of JSON metadata.
- Generation of a TXT evidence record.
- Domain IP address resolution.
- Delivery of evidence files to the directory monitored by `ingesta.py`.
- Capture control through the console.

---

## Versioning Policy

- **1.0.0:** Initial implementation of web evidence capture.
- **1.1.0-beta:** Introduction of sequential navigation, configurable URL lists and graphical control.
- **1.2.0-beta:** Introduction of area-based capture and structured evidence case management.

Beta versions represent development and validation stages preceding a future stable release.

## Traceability Notes

This changelog documents the features identified in the preserved source files for each development stage.

The presence of a feature in the source code does not, by itself, establish that all its operating conditions have been verified through runtime testing.

The dates shown correspond to the development days specified for each milestone.