# Operator workflow

## Prepare the session

1. Confirm authorization and scope. Use a dedicated account, a new output directory outside the checkout and a separate Chromium profile. Record the system time source, tool version and browser build separately.
2. Check [installation](INSTALLATION.md), [configuration](CONFIGURATION.md) and available storage. Existing PNGs below the selected directory can trigger conversion immediately.
3. In an authorized graphical session, adapt the example below. It launches Chromium.

```sh
giga browser --watch-dir "$HOME/records/session-01" --profile-dir "$HOME/profiles/session-01" --prefix IV --start-index 1
```

## Navigate and capture

Confirm the executable, output path and port printed at startup. Keep a single eligible tab. CDP takes the first eligible page returned by Chromium, which may differ from the visible tab. Check the URL and title after redirects. Wait for the intended content to settle.

Use Chromium directly or select `Anterior`, `Siguiente` and `Volver a la lista` for configured navigation. Write the context in `Notas/Observaciones` before each capture. Select `Mantenerse en mismo folder` to reuse the current record in this running session. The default creates another directory. Restarting does not reopen a previous record automatically.

| Control | PNG | Check before capture |
|---|---|---|
| Página completa | CDP page screenshot, requesting content beyond the viewport | Lazy loading and moving content can change coverage |
| Seleccionar área | CDP clip | Drag on the page and release, or press Escape to cancel |
| Ventana Chromium | X11 window including browser UI | Confirm the intended window and hide unrelated tabs |
| Región de pantalla | Rectangle selected with ImageMagick on the desktop | Exclude unrelated applications and notifications |

Press `CAPTURAR` and wait for completion. Each mode requests page MHTML separately. A desktop rectangle may include material absent from that snapshot. Check the actual record ID and files after each capture. Record a failed operation before retrying and keep partial results separate from complete records.

## Close and review

Check `manifest.json`, the PNG, MHTML, metadata and TXT against the [format guide](FILE_FORMATS.md). Wait for the conversion report and check its status. Use `Finalizar sesión`. If conversion was interrupted, preserve the current files and inspect pending work before reopening the same watch root. Reopening can write new derivatives.

Complete all additions before [signing](MANIFEST_SIGNATURE.md). Retain the exact manifest version with its signature and the verification report. Arrange separate preservation and transfer records. Follow [security guidance](SECURITY.md).

## Continuation and recovery

Start a separate v2 record for follow-up work on legacy v1 or signed material. Document the relationship separately. Never edit the original to upgrade it. Unknown schemas are rejected. The default `manifest.json.p7s` blocks append. With a custom signature path, isolate the record yourself.

If publication fails, stop and retain all files. Compare actual filenames with the index. Check for `capture_publication_error` and pending conversion reports. A failure near the final sync requires checking whether the entry was already committed. Do not copy orphaned files into the manifest or silently reassign numbers. See [recovery details](ARCHITECTURE.md).

Reusing a record advances the capture number only. New records skip every reserved number through the highest existing one. After the last conversion and any signing, follow [portable ingestion](INGESTA.md). Wait for a successful close before transferring the complete run.

## Operational record

The [PETI case](../../../../examples/real-world-peti-2026-12-29/README.md) is supplied for read-only inspection. Use a separate directory for acquisition and monitoring. A recorded HTTPS URL does not establish the website certificate.
