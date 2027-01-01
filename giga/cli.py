# Copyright (C) 2026 Atanas Atanasov (IceVeritas)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""CLI for IV Browser and its detached manifest signatures."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Sequence


from iv_browser import DESCRIPTION, FULL_NAME, NAME, PROGRAM_VERSION

BROWSER_DIR = Path(__file__).resolve().parent.parent / "iv_browser"
LEGACY = ("almaz", "tekmerion")
STATUS_MODULES = ("browser", "browser-signature")

HELP = f"""{PROGRAM_VERSION} — {FULL_NAME} — {DESCRIPTION}
Usage: giga --version
       giga [--config FILE] <command> [arguments]

  browser                     Adquisición con Chromium y X11
  sign browser-manifest       Firma CMS separada sobre los bytes del manifiesto
  inspect browser-manifest    Inspección del firmante o del certificado PKCS#12
  verify browser-manifest     Verificación de firma y archivos (v1 limitada, v2 completa si coinciden)
  status                      Comprobación local de rutas e intérprete

Añade --help al comando completo para consultar sus opciones.
GIGA_BROWSER_PYTHON selecciona el intérprete. Almaz y Tekmerion son alias obsoletos.
Ingesta se inicia por separado con python -m ingesta. Consulta python -m ingesta --help.
"""

STATUS_HELP = """Usage: giga status [--json] [--module NAME ...]
Módulos: browser, browser-signature. Solo comprueba rutas y permisos locales.
"""


class ConfigError(ValueError):
    """Raised when dispatcher configuration is malformed."""


def _deprecated(old: str, new: str) -> None:
    print(f"Deprecated: {old} -> {new}", file=sys.stderr)


def _read_config(config_path: str | None) -> tuple[dict[str, Any], Path | None]:
    selected = config_path or os.environ.get("GIGA_CONFIG")
    if not selected:
        return {}, None
    config_file = Path(selected).expanduser().resolve()
    base_dir = config_file.parent
    try:
        data = json.loads(config_file.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"cannot read config {config_file}: {exc}") from exc
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid JSON in config {config_file}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError("config root must be a JSON object")
    for section in ("runtimes", "paths"):
        value = data.get(section, {})
        if not isinstance(value, dict):
            raise ConfigError(f"config field {section!r} must be an object")
    for section, suffixes in (("runtimes", ("",)), ("paths", ("_script", "_manifest_signer"))):
        values = data.get(section, {})
        for old in LEGACY:
            for suffix in suffixes:
                alias, current = old + suffix, "browser" + suffix
                if alias in values:
                    _deprecated(f"{section}.{alias}", f"{section}.{current}")
                    values.setdefault(current, values[alias])
    # Recognize the documented project-relative defaults, without guessing
    # how to rewrite an operator's custom absolute backend path.
    paths = data.get("paths", {})
    for old in (*LEGACY, "browser"):
        script = "beta_gv_browser_x11.py" if old == "browser" else f"gv_{old}.py"
        for key, name in (("browser_script", script), ("browser_manifest_signer", "manifest_signing.py")):
            value = paths.get(key)
            if not isinstance(value, str):
                continue
            backend_path = Path(value)
            legacy_paths = {Path(f"gv_{old}") / name}
            if old == "browser" and key == "browser_script":
                legacy_paths.add(Path("gv_browser/gv_browser.py"))
            if backend_path in legacy_paths or any(backend_path == BROWSER_DIR.parent / p for p in legacy_paths):
                _deprecated(value, f"bundled {key}")
                paths.pop(key)
            elif any(backend_path.parts[-2:] == p.parts for p in legacy_paths):
                raise ConfigError(f"legacy backend {value}: remove {key} or select IV Browser explicitly")
            elif backend_path.name == "beta_gv_browser_x11.py":
                raise ConfigError(f"obsolete X11 controller {value}: remove {key}")
    return data, base_dir


def _configured_path(
    config: dict[str, Any],
    section: str,
    key: str,
    default: Path,
    base: Path | None,
) -> Path:
    value = config.get(section, {}).get(key)
    if value is None or value == "":
        return default
    if not isinstance(value, str):
        raise ConfigError(f"config field {section}.{key} must be a path string")
    path = Path(value).expanduser()
    if not path.is_absolute() and base is not None:
        path = base / path
    # Keep symlink paths intact. Python virtualenvs commonly expose `bin/python`
    # as a symlink, and resolving it can make Python ignore that environment.
    return Path(os.path.abspath(path))


def _runtime(config: dict[str, Any], base: Path | None) -> Path:
    override = os.environ.get("GIGA_BROWSER_PYTHON")
    for old in LEGACY:
        name = f"GIGA_{old.upper()}_PYTHON"
        if os.environ.get(name):
            _deprecated(name, "GIGA_BROWSER_PYTHON")
            override = override or os.environ[name]
    if override:
        config = {"runtimes": {"browser": override}}
    return _configured_path(config, "runtimes", "browser", Path(sys.executable), base)


def _backend_paths(config: dict[str, Any], base: Path | None) -> dict[str, Path]:
    return {
        "browser": _configured_path(
            config, "paths", "browser_script", BROWSER_DIR / "iv_browser.py", base
        ),
        "browser-signature": _configured_path(
            config, "paths", "browser_manifest_signer", BROWSER_DIR / "manifest_signing.py", base
        ),
    }


def _launch(
    name: str,
    args: Sequence[str],
    config: dict[str, Any],
    base: Path | None,
    *,
    injected: Sequence[str] = (),
) -> int:
    backends = _backend_paths(config, base)
    script = backends[name]
    python = _runtime(config, base)
    if not script.is_file():
        print(f"giga: backend script not found for {name}: {script}", file=sys.stderr)
        return 127
    if not python.is_file() or not os.access(python, os.X_OK):
        print(
            f"giga: interpreter for {name} is unavailable or not executable: {python}",
            file=sys.stderr,
        )
        return 127
    try:
        command = [str(python), str(script), *injected, *args]
        completed = subprocess.run(command, check=False)
    except OSError as exc:
        print(f"giga: could not start {name} backend: {exc}", file=sys.stderr)
        return 127
    if completed.returncode < 0:
        return 128 + (-completed.returncode)
    return completed.returncode


def _status_components(
    config: dict[str, Any], base: Path | None, names: Sequence[str] | None = None
) -> dict[str, dict[str, str]]:
    paths = _backend_paths(config, base)
    runtime = _runtime(config, base)
    results: dict[str, dict[str, str]] = {}
    selected_names = STATUS_MODULES if names is None else tuple(dict.fromkeys(names))
    for name in selected_names:
        backend = paths[name]
        runtime_ok = runtime.is_file() and os.access(runtime, os.X_OK)
        backend_ok = backend.is_file()
        results[name] = {
            "status": "READY" if runtime_ok and backend_ok else "MISSING",
            "runtime": str(runtime),
            "runtime_status": "available" if runtime_ok else "unavailable",
            "backend": str(backend),
            "backend_status": "available" if backend_ok else "unavailable",
            "scope": "local path and executable checks only",
        }
    return results


def _status(args: Sequence[str], config: dict[str, Any], base: Path | None) -> int:
    modules: list[str] = []
    as_json = False
    i = 0
    while i < len(args):
        token = args[i]
        if token in {"-h", "--help"}:
            print(STATUS_HELP, end="")
            return 0
        if token == "--json":
            as_json = True
            i += 1
            continue
        if token == "--module":
            if i + 1 >= len(args):
                print("giga status: --module requires a name", file=sys.stderr)
                return 2
            module = args[i + 1]
            for old in LEGACY:
                if module in (old, old + "-signature"):
                    current = "browser" + module[len(old):]
                    _deprecated(module, current)
                    module = current
            modules.append(module)
            i += 2
            continue
        print(f"giga status: unknown option {token!r}", file=sys.stderr)
        return 2

    if modules:
        unknown = [module for module in modules if module not in STATUS_MODULES]
        if unknown:
            print(f"giga status: unknown module(s): {', '.join(unknown)}", file=sys.stderr)
            return 2
    selected = _status_components(config, base, modules or None)
    report = {
        "schema": "giga.status.v1",
        "scope": "independent local configuration checks; no service probes",
        "components": selected,
    }
    if as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(f"{NAME} — comprobaciones locales de rutas e intérprete")
        for name, item in selected.items():
            print(
                f"{name:14} {item['status']:9} "
                f"runtime={item['runtime_status']} backend={item['backend_status']}"
            )
            if item["status"] != "READY":
                print(f"  runtime: {item['runtime']}")
                print(f"  backend: {item['backend']}")
    return 0


def _extract_config(tokens: list[str]) -> tuple[str | None, list[str]]:
    selected: str | None = None
    remaining = list(tokens)
    while remaining and remaining[0] == "--config":
        if len(remaining) < 2:
            raise ConfigError("--config requires a file path")
        selected = remaining[1]
        del remaining[:2]
    if remaining and remaining[0].startswith("--config="):
        selected = remaining.pop(0).split("=", 1)[1]
    return selected, remaining


def main(argv: Sequence[str] | None = None) -> int:
    tokens = list(sys.argv[1:] if argv is None else argv)
    if tokens == ["--version"]:
        print(HELP.splitlines()[0])
        return 0
    if not tokens or tokens[0] in {"-h", "--help"}:
        print(HELP, end="")
        return 0
    try:
        config_file, tokens = _extract_config(tokens)
        if not tokens or tokens[0] in {"-h", "--help"}:
            print(HELP, end="")
            return 0
        config, base = _read_config(config_file)
        command, rest = tokens[0], tokens[1:]
        if command in LEGACY:
            _deprecated("giga " + command, "giga browser")
            command = "browser"
        if command == "browser":
            return _launch(command, rest, config, base)
        if command == "status":
            return _status(rest, config, base)
        if command in {"sign", "inspect", "verify"}:
            if not rest or rest[0] in {"-h", "--help"}:
                print(f"Usage: giga {command} browser-manifest [options]")
                print(f"giga {command} browser-manifest --help")
                return 0
            if rest[0] in {old + "-manifest" for old in LEGACY}:
                _deprecated(rest[0], "browser-manifest")
                rest[0] = "browser-manifest"
            if rest[0] != "browser-manifest":
                print(f"giga {command}: unknown operation {rest[0]!r}", file=sys.stderr)
                return 2
            return _launch("browser-signature", rest[1:], config, base, injected=(command,))
        print(f"giga: unknown command {command!r}\n\n{HELP}", file=sys.stderr)
    except ConfigError as exc:
        print(f"giga: {exc}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
