# Configuration

## Navigation

The controller reads [config.json](../../../../iv_browser/config.json) beside the running script. A regular installation uses the installed copy. Use an editable install to work with the checkout. Restart after changes.

```json
{
  "url_list": {
    "enabled": false,
    "items": []
  }
}
```

Manual mode starts with `--url` or `about:blank`. For sequential use, set `enabled` to the Boolean `true` and supply one or more HTTP or HTTPS URLs with a host, for example `["https://example.org/"]`. Startup then requests the first entry. Items are validated even when disabled. Malformed JSON, a missing file or invalid values can stop startup. Keep case URLs and credentials outside public configuration.

## Dispatcher

`giga --config FILE` selects a separate JSON document. The option takes precedence over `GIGA_CONFIG`. Omit both for the bundled scripts and current Python interpreter. This example assumes a file in the checkout root.

```json
{
  "runtimes": {"browser": ".venv/bin/python"},
  "paths": {
    "browser_script": "iv_browser/iv_browser.py",
    "browser_manifest_signer": "iv_browser/manifest_signing.py"
  }
}
```

`GIGA_BROWSER_PYTHON` overrides the selected interpreter for both commands. Relative paths resolve from the configuration file's directory, or the working directory for an environment override without a file. Interpreter symlinks are preserved. A dispatcher configuration selects executable code. Accept it only from a trusted source.

The event log uses `~/.local/state/iv_browser/iv_browser.log`. Navigation settings do not control logging. See [CLI defaults](CLI.md) and [credential handling](MANIFEST_SIGNATURE.md).

Use `GIGA_BROWSER_PYTHON` and the Browser configuration keys. Migrate old interpreter overrides explicitly. Ingesta has its own flags. Use disjoint `--watch_dir` and `--output_dir` paths. TSA is disabled unless `--tsa-url` receives a URL.

## Migrating from GV Browser, GV Almaz and GV Tekmerion

Use `from iv_browser import iv_browser, manifest_signing`. The standalone package uses `python -m iv_browser`. The legacy `gv_browser` module is absent. Keep `giga browser` and `browser-manifest`. Legacy CLI names and configuration keys warn on stderr. Current keys take precedence. Interpreter overrides are checked in order of priority, `GIGA_BROWSER_PYTHON`, `GIGA_ALMAZ_PYTHON`, then `GIGA_TEKMERION_PYTHON`.

Remove paths to previous bundled scripts to use the installed defaults. Known old relative defaults redirect with a warning. Review custom paths manually, especially absolute references to another checkout, which may be rejected. Each relative script and runtime uses the JSON file's directory independently. Keep the existing Chromium profile and old logs in place. The change only affects future output. Preserve historical tool names and the schema `iceveritas.almaz.ingesta.v1`.
