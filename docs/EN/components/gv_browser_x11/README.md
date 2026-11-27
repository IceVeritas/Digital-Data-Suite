# GV Browser X11

**GigaVeritas Digital Evidence Suite - Browser Acquisition Component**

| Property | Value |
|---|---|
| Component | GV Browser X11 |
| Program version | 1.2.0-x11 |
| Implementation status | Experimental |
| Runtime | Python 3 |
| Browser engine | Chromium |
| Desktop environment | Linux X11 |
| Interface | Tkinter |
| Acquisition protocol | Chrome DevTools Protocol (CDP) |

## 1. Overview

GV Browser X11 is an experimental browser-based acquisition component of the GigaVeritas ecosystem.

It launches Chromium with a dedicated browser profile and provides a graphical interface for manual or sequential navigation and evidence capture.

The component is designed to preserve multiple representations of a web page or its visible desktop context, together with associated metadata, cryptographic hashes, and acquisition records.

The implementation uses the Chrome DevTools Protocol (CDP) to interact with Chromium and X11 desktop utilities for window-level and screen-region acquisition.

## 2. Main capabilities

### 2.1 Browser session

- Launches Chromium as a separate process.
- Uses a dedicated browser profile.
- Exposes a configurable local CDP debugging port.
- Disables Chromium first-run prompts and selected background services.
- Retrieves the active page URL, title, and document readiness state.

### 2.2 Navigation modes

GV Browser supports two navigation modes:

**Manual navigation**

The operator navigates directly through the Chromium window.

**Sequential navigation**

When enabled in `config.json`, the component loads URLs from a predefined list and provides:

- Previous and next navigation.
- Current list position.
- Return to the last selected list entry after manual navigation.
- Recording of requested URLs, final URLs, and redirects.

Sequential navigation requires a non-empty, valid URL list.

### 2.3 Evidence capture modes

The graphical interface provides four capture modes:

| Mode | Description |
|---|---|
| Full page | Captures the Chromium page through CDP, including content beyond the viewport where supported. |
| Page area | Allows the operator to select a rectangular area within the page. |
| Chromium window | Captures the Chromium window through X11, including browser decorations. |
| Desktop screen area | Allows the operator to select a region of the X11 desktop. |

The selected capture mode determines the PNG acquisition method.

A corresponding MHTML snapshot of the active Chromium page is also generated.

## 3. Evidence package structure

Each acquisition is assigned a record identifier and stored in an individual directory under the configured output directory.

The default record prefix is `fsb_doc_chr`.

Example structure:

```text
watch_dir/
└── fsb_doc_chr-0001/
    ├── fsb_doc_chr-0001-CAP-0001_full.png
    ├── fsb_doc_chr-0001-CAP-0001.mhtml
    ├── fsb_doc_chr-0001-CAP-0001.meta.json
    ├── EVIDENCE_fsb_doc_chr-0001-CAP-0001.txt
    └── manifest.json
```

The PNG filename suffix depends on the capture mode.

### 3.1 PNG image

The visual representation acquired using the selected capture mode.

### 3.2 MHTML snapshot

A page snapshot generated through the CDP `Page.captureSnapshot` command using the MHTML format.

### 3.3 JSON sidecar

The metadata file follows the schema identifier:

`iceveritas.capture_sidecar.v1`

It includes:

- Record and capture identifiers.
- Capture type and capture details.
- UTC acquisition timestamp.
- Source URL and page title.
- Resolved remote IP address, when available.
- Acquisition tool version.
- Operator annotation.
- PNG and MHTML filenames.
- SHA-256 hashes of both artifacts.

### 3.4 TXT evidence record

A human-readable acquisition record containing the principal metadata, hashes, tool version, and operator annotation.

### 3.5 Record manifest

The `manifest.json` file follows the schema identifier:

`iceveritas.record_manifest.v1`

It indexes the captures associated with an individual record.

The manifest is updated atomically. Existing evidence artifacts are not modified when a new capture is registered.

## 4. Integrity and acquisition logging

GV Browser calculates SHA-256 hashes for the PNG and MHTML artifacts.

Evidence files are created using exclusive file creation, preventing accidental overwriting of existing files.

The component also maintains a chronological JSON Lines log:

`gv_browser.log`

The log records events including:

- Session start.
- Navigation start and completion.
- Redirects.
- Navigation errors.
- Capture start and completion.
- Capture errors.

Timestamps are generated in UTC.

The logging implementation flushes written records and calls `fsync()`.

## 5. Technical architecture

The acquisition workflow is based on the following elements:

| Element | Responsibility |
|---|---|
| Python controller | Session management, navigation, capture orchestration and metadata generation. |
| Chromium | Browser rendering and page access. |
| CDP | Page information, navigation, PNG capture and MHTML snapshot generation. |
| Tkinter | Operator interface and capture controls. |
| X11 utilities | Chromium window identification and desktop-region capture. |
| SHA-256 | Integrity hashes for PNG and MHTML artifacts. |
| JSON / JSONL | Structured metadata, record indexing and chronological event logging. |

The CDP connection is implemented using a minimal WebSocket client based on Python's standard library.

## 6. Requirements

### 6.1 Software

- Python 3.
- Chromium or a compatible Chromium-based executable.
- Tkinter.
- An active X11 graphical session.
- `wmctrl` for Chromium window identification.
- ImageMagick, providing the `import` command, for X11 window and desktop-region capture.

On Linux Mint, Tkinter can be installed with:

```bash
sudo apt install python3-tk
```

The X11 utilities can be installed with:

```bash
sudo apt install wmctrl imagemagick
```

### 6.2 Capture-mode dependencies

| Capture mode | Main dependencies |
|---|---|
| Full page | Chromium and CDP |
| Page area | Chromium and CDP |
| Chromium window | X11, `wmctrl`, ImageMagick |
| Desktop screen area | X11 and ImageMagick |

The desktop-region capture mode explicitly checks that the session type is X11.

## 7. Configuration

GV Browser loads `config.json` from the same directory as the Python script.

The configuration contains a `url_list` object.

Example:

```json
{
  "url_list": {
    "enabled": true,
    "items": [
      "https://example.org/",
      "https://www.iana.org/"
    ]
  }
}
```

Configuration rules:

- `enabled` must be a Boolean.
- `items` must be a list.
- Every list item must be a non-empty HTTP or HTTPS URL.
- An enabled sequential list cannot be empty.

If sequential navigation is disabled, the browser operates in manual mode.

## 8. Execution

The component accepts the following command-line arguments:

| Argument | Required | Default | Description |
|---|---|---|---|
| `--watch-dir` | Yes | — | Output directory monitored by `ingesta.py`. |
| `--prefix` | No | `fsb_doc_chr` | Record identifier prefix. |
| `--start-index` | No | `1` | Initial sequential record number. |
| `--profile-dir` | No | `~/.local/share/GigaVeritas/BrowserProfiles/GV-Forensic` | Isolated Chromium profile directory. |
| `--port` | No | `9222` | Local CDP debugging port. |
| `--browser-bin` | No | Automatic detection | Optional Chromium executable path. |
| `--url` | No | `about:blank` | Initial browser URL. |

Example:

```bash
python3 beta_gv_browser_x11.py \
  --watch-dir "/path/to/evidence/inbox" \
  --prefix "AUD-WEB" \
  --start-index 1
```

To specify a Chromium executable explicitly:

```bash
python3 beta_gv_browser_x11.py \
  --watch-dir "/path/to/evidence/inbox" \
  --browser-bin "/usr/bin/chromium"
```

The output directory is created automatically if it does not exist.

## 9. Record management

Each capture receives a sequential capture identifier within its record.

The operator can choose whether to continue adding captures to the current record directory or create a new record.

Existing evidence filenames are not overwritten.

The component maintains the active record context during the running session.

## 10. Integration with GigaVeritas

GV Browser X11 provides an acquisition output directory intended to be monitored by `ingesta.py`.

Its evidence package contains:

- PNG visual acquisition.
- MHTML page snapshot.
- JSON acquisition metadata.
- TXT evidence record.
- JSON record manifest.

These artifacts provide structured inputs for subsequent evidence ingestion, preservation, integrity processing, and reporting stages.

The component does not itself perform the complete downstream forensic workflow.

## 11. Limitations and operational considerations

- The component is experimental and should not be treated as a fully validated forensic acquisition platform.
- X11-specific capture functions require an appropriate graphical session and external utilities.
- Browser content may vary according to session state, authentication, personalization, network conditions, and website behavior.
- The resolved remote IP is obtained through DNS resolution and is not a complete record of the network connections used by the page.
- An MHTML snapshot is not guaranteed to reproduce every dynamic behavior or external resource of the original website.
- SHA-256 hashes establish the integrity of the acquired files relative to their recorded values; they do not independently prove the authenticity of the source content or the accuracy of the acquisition time.
- The component does not provide independent trusted timestamping or third-party certification.
- The acquisition log and metadata are generated locally and remain subject to the security of the host system.

For evidentiary use, the original acquisition package should be preserved and processed through the appropriate GigaVeritas integrity and provenance mechanisms.

## 12. Security considerations

The browser uses a dedicated profile to separate its session data from the operator's normal browser profile.

The CDP debugging endpoint is configured on a local TCP port. The host must be protected against unauthorized local access to that endpoint.

Evidence directories should be stored with appropriate filesystem permissions and included in the project's preservation and backup procedures.

Operator annotations should be factual, descriptive, and distinguish direct observations from interpretations.


## 13. Development status

**GV Browser X11 1.2.0 Beta**

This component is currently in beta development.

Its current scope includes Chromium session control, manual and sequential navigation, four acquisition modes, SHA-256 artifact hashing, JSON metadata, record manifests, and UTC JSONL event logging.

Further testing and validation are required before considering the component stable or making claims about forensic reproducibility, evidentiary reliability, or suitability for specific legal proceedings.


---

**GigaVeritas Digital Evidence Suite**  
*Evidence acquisition, integrity and provenance.*
