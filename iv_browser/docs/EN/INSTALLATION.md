# Installation

The acquisition target is **Linux with an active X11 desktop**. Use Python 3.10 or later with venv and Tkinter, Chromium or a compatible build, and a writable local filesystem supporting hard links, file locks, atomic rename and directory sync. Window capture uses `wmctrl` and ImageMagick's `import`. Desktop selection uses `import` and checks `XDG_SESSION_TYPE=x11`. Neither Wayland nor Windows is validated. Signing and inspection do not start a graphical session.

From the checkout root, with the system prerequisites already installed, create an isolated environment.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
giga --version
giga status --json
python -c "import tkinter, dns.resolver, PIL, reportlab, watchdog, cryptography, asn1crypto, pyhanko_certvalidator"
command -v wmctrl
command -v import
```

Expect `1.4.0 Beta 3` and two `READY` entries. These entries cover paths only. Check Chromium separately with `command -v chromium` or supply `--browser-bin`. On Debian-family systems the relevant desktop packages commonly include `python3-tk`, `python3-venv`, `wmctrl` and `imagemagick`. Chromium packaging varies by distribution.

Choose one installation style per environment. For local configuration edits use `python -m pip install -e .` instead of the regular install. For source execution, install `python -m pip install -r requirements.txt` and run `python -m giga` from the root. The [dependency list](../../../../requirements.txt) supplies package metadata through [pyproject.toml](../../../../pyproject.toml).

For optional timestamp requests using pyHanko and requests, install `python -m pip install '.[suite]'`. This extra adds dependencies without adding acquisition commands. Package installation may contact a package index. For offline installation, pre-stage compatible wheels including build dependencies and use `--no-index --find-links ./wheels` with pip.

Next read [configuration](CONFIGURATION.md), then [the operator workflow](USER_GUIDE.md).

Check `python -m ingesta --help` and `python -m merkle_tree verify --help` in the installed environment. Portable PNG verification works offline with the base dependencies. Optional TSA requests require the suite extra.

## IV Browser · isolated installation

Install `iv-browser` 1.4.0b3 in a new environment. The earlier GigaVeritas dispatcher also installs `giga`. Never mix both distributions in one environment. Run the checks below outside the source tree. Both scripts must point to the installed `iv_browser` package. For source work, use the project's interpreter with `python -m giga` at its root.

```sh
command -v giga
python -c 'import sys, giga.cli, iv_browser; print(sys.executable, giga.cli.__file__, iv_browser.__file__)'
giga status --json
python -m iv_browser --help
```

## Distribution check

Run `sha256sum -c SHA256SUMS` at the GitHub distribution root before installation. The PETI case ships with the repository and stays outside the Python wheel. The optional `ots info` command belongs to OpenTimestamps Client. Acquisition and inventory verification do not require it.
