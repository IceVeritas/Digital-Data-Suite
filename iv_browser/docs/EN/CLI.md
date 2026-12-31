# Command reference

`giga` and `python -m giga` share the same dispatcher. Put `--config FILE` before the command. Backend arguments, output streams and normal return codes pass through.

```sh
giga --help
giga --version
giga status --json --module browser --module browser-signature
giga browser --help
giga sign browser-manifest --help
giga inspect browser-manifest --help
giga verify browser-manifest --help
```

| Acquisition option | Default and interpretation |
|---|---|
| `--watch-dir DIR` | Required. Output and recursive PNG watch root. Created if needed. |
| `--prefix TEXT` | `IV`. Use a simple identifier without path separators. |
| `--start-index N` | `1`. Existing record directories are skipped. |
| `--profile-dir DIR` | `~/.local/share/GigaVeritas/BrowserProfiles/GV-Forensic`. Reused across sessions unless changed. |
| `--port N` | `9222`. Choose an unused local CDP port. |
| `--browser-bin FILE` | Explicit executable, then PATH search if unavailable. Confirm the selected binary at startup. |
| `--url URL` | `about:blank`. An enabled URL list subsequently requests its first entry. |

`status` accepts repeated `--module` flags and optional `--json`. Read `components` in `giga.status.v1`. A missing backend can produce `MISSING` with exit 0. No display, imports, service availability or browser compatibility are tested by status.

| Result | Meaning |
|---|---|
| 0 | Normal completion of the requested operation. Inspection alone establishes no trust. |
| 2 | Invalid arguments/configuration, handled signing error or verification criteria unmet. Read JSON when present and stderr otherwise. |
| 127 | Dispatcher could not find or launch a configured backend or interpreter. |
| Other | Backend failure or signal termination (128 plus signal number). |

See [signature examples and the v1/v2 result matrix](MANIFEST_SIGNATURE.md) and [configuration](CONFIGURATION.md).

The dispatcher preserves the verifier’s JSON and exit status. Only a fully matching v2 record can pass. Code 2 also covers valid historical signatures with limited v1 artifact coverage.

The deprecated `giga almaz`, `almaz-manifest`, `giga tekmerion` and `tekmerion-manifest` forms forward with a warning on stderr. Use `giga browser` and `browser-manifest`. Start [Ingesta](INGESTA.md) separately with `python -m ingesta`. Check a portable run with `python -m ingesta --verify-run DIR`.

`python -m ingesta --watch_dir DIR --output_dir ROOT --resume-run RUN_ID --tsa-url ""` resumes monitoring only the specified open run. Add `--once` for one final pass. Use `--verify-run DIR` separately for a closed run. [Recovery](INGESTA.md).
