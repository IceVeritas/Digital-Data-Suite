
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
================================================================================
GigaVeritas Digital Evidence Framework — GV Browser X11 (1.2.0-x11-beta)
================================================================================

Proyecto       : GigaVeritas-Digital-Evidence-Framework
Ecosistema     : GigaVeritas / IceVeritas
Autor          : Atanas Atanasov
Módulo         : beta_gv_browser_x11.py
Versión        : 1.2.0-x11-beta
Plataforma     : Linux X11
Interfaz       : Tkinter
Motor          : Chromium
Protocolo      : Chrome DevTools Protocol (CDP)

Descripción:
    Componente experimental de adquisición de información web mediante
    Chromium, diseñado para la captura y preservación de representaciones
    visuales y documentales de páginas web y su contexto de navegación.

    Proporciona navegación manual y secuencial mediante una lista configurable
    en config.json, gestión de sesiones de navegador con perfil aislado y
    controles gráficos para la adquisición de información.

    Incorpora cuatro modalidades de captura:
        - Captura de página completa.
        - Selección de área dentro de la página.
        - Captura de la ventana de Chromium.
        - Captura de una región de la pantalla X11.

    Genera paquetes de adquisición que incluyen:
        - Imagen PNG.
        - Snapshot MHTML.
        - Metadatos JSON (sidecar).
        - Acta descriptiva TXT.
        - Manifiesto individual manifest.json.

    Calcula huellas criptográficas SHA-256 de los archivos PNG y MHTML.
    Incorpora registro cronológico de eventos mediante JSONL, con marcas
    temporales UTC, escritura exclusiva de archivos y actualización
    atómica del manifiesto.

    Los paquetes generados se entregan al directorio de salida destinado
    a su posterior procesamiento mediante el sistema de ingesta.

Alcance y limitaciones metodológicas:
    Este componente realiza funciones de adquisición y documentación
    técnica en un entorno experimental Linux X11.

    No constituye por sí solo un sistema integral de preservación forense,
    ni acredita de manera independiente la autenticidad, autoría o
    procedencia original del contenido adquirido.

    Las huellas SHA-256 permiten comprobar la integridad binaria de los
    archivos respecto de sus valores registrados. No demuestran por sí
    mismas la veracidad del contenido, la autenticidad de su origen ni
    la exactitud independiente del momento de adquisición.

    Los snapshots MHTML no garantizan la reproducción íntegra de todos
    los recursos externos, contenidos dinámicos o comportamientos
    interactivos de la página original.

    La adquisición de ventanas y regiones del escritorio depende de
    una sesión gráfica X11 y de las herramientas externas correspondientes.

Nota sobre el estado del componente:
    GV Browser X11 1.2.0 se considera una implementación experimental.
    Su integración y validación dentro de GigaVeritas Digital Data Suite
    requieren pruebas adicionales en los entornos de ejecución previstos.

    El componente no depende de storage.py.

================================================================================
"""

import argparse
import base64
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
import urllib.request

from datetime import datetime, timezone
from pathlib import Path


PROGRAM_VERSION = "GV Browser Beta 1.2.0-x11"

BASE_DIR = Path(__file__).resolve().parent
CONFIG_FILE = BASE_DIR / "config.json"
LOG_FILE = BASE_DIR / "gv_browser.log"

CANDIDATE_BINARIES = [
    "/mnt/Python_Gigi/runtime/playwright/chromium-1255/chrome-linux64/chrome",
    r"D:\OSINT\Tools\ungoogled-chromium\chrome.exe",
    r"C:\Program Files\Chromium\Application\chrome.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    "/usr/bin/ungoogled-chromium",
    "/usr/bin/chromium",
    "/usr/bin/google-chrome",
]

NAVIGATION_TIMEOUT = 30
POLL_INTERVAL = 0.5


# ============================================================
# UTILIDADES GENERALES
# ============================================================

def utc_now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_now_compact():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def log_event(event, **details):
    """Añade un evento al registro JSONL, sin sobrescribir el historial."""

    entry = {
        "timestamp_utc": utc_now_iso(),
        "event": event,
        **details,
    }

    try:
        with LOG_FILE.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
    except OSError as exc:
        print(f"[LOG ERROR] {exc}")


def find_browser_binary(custom_path=None):
    candidates = []

    if custom_path:
        candidates.append(custom_path)

    candidates.extend(CANDIDATE_BINARIES)

    for candidate in candidates:
        path = Path(candidate).expanduser()

        if path.is_file() and os.access(path, os.X_OK):
            return str(path.resolve())

    for command in ("ungoogled-chromium", "chromium", "chrome"):
        found = shutil.which(command)

        if found:
            return str(Path(found).resolve())

    raise FileNotFoundError(
        "No se encontró Chromium. "
        "Indica la ruta mediante --browser-bin."
    )


# ============================================================
# CONFIGURACIÓN
# ============================================================

def load_configuration():
    """
    Carga config.json desde el directorio del script.

    Si url_list.enabled es false, se desactiva la navegación
    secuencial y el navegador funciona en modo manual.
    """

    if not CONFIG_FILE.exists():
        raise FileNotFoundError(
            f"No existe el archivo de configuración: {CONFIG_FILE}"
        )

    try:
        with CONFIG_FILE.open("r", encoding="utf-8") as fh:
            config = json.load(fh)

    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError(
            f"No se puede leer config.json: {exc}"
        ) from exc

    if not isinstance(config, dict):
        raise ValueError("La configuración debe ser un objeto JSON.")

    url_config = config.get("url_list", {})

    if not isinstance(url_config, dict):
        raise ValueError("url_list debe ser un objeto JSON.")

    enabled = url_config.get("enabled", False)

    if not isinstance(enabled, bool):
        raise ValueError("url_list.enabled debe ser true o false.")

    items = url_config.get("items", [])

    if not isinstance(items, list):
        raise ValueError("url_list.items debe ser una lista.")

    if enabled and not items:
        raise ValueError(
            "La navegación secuencial está activada, "
            "pero la lista de URLs está vacía."
        )

    validated_urls = []

    for index, item in enumerate(items, start=1):

        if not isinstance(item, str):
            raise ValueError(
                f"El elemento {index} de la lista no es una cadena."
            )

        url = item.strip()

        if not url:
            raise ValueError(
                f"El elemento {index} de la lista está vacío."
            )

        parsed = urllib.parse.urlparse(url)

        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(
                f"URL no válida en la posición {index}: {url}"
            )

        validated_urls.append(url)

    return {
        "enabled": enabled,
        "items": validated_urls,
    }


# ============================================================
# CHROMIUM / CDP
# ============================================================

def get_active_tab_cdp(port):
    """Obtiene la primera pestaña web disponible en el endpoint CDP."""

    url = f"http://127.0.0.1:{port}/json"

    request = urllib.request.Request(
        url,
        headers={"User-Agent": "GigaVeritas-Browser/1.1"},
    )

    with urllib.request.urlopen(request, timeout=5) as response:
        targets = json.loads(response.read().decode("utf-8"))

    pages = [
        target for target in targets
        if target.get("type") == "page"
        and not target.get("url", "").startswith(
            ("devtools://", "chrome://", "edge://")
        )
    ]

    if not pages:
        raise RuntimeError("No hay ninguna pestaña web disponible.")

    return pages[0]


def cdp_ws_call(ws_url, method, params=None):
    """
    Cliente WebSocket RFC 6455 mínimo para comandos CDP.
    Utiliza exclusivamente la biblioteca estándar.
    """

    parsed = urllib.parse.urlparse(ws_url)

    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 9222
    path = parsed.path or "/"

    sock = socket.create_connection((host, port), timeout=15)
    sock.settimeout(15)

    try:
        key = base64.b64encode(os.urandom(16)).decode("ascii")

        handshake = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")

        sock.sendall(handshake)

        response_header = b""

        while b"\r\n\r\n" not in response_header:
            chunk = sock.recv(4096)

            if not chunk:
                raise ConnectionError(
                    "Conexión cerrada durante handshake CDP."
                )

            response_header += chunk

            if len(response_header) > 65536:
                raise ConnectionError("Handshake CDP demasiado grande.")

        if b" 101 " not in response_header.split(b"\r\n", 1)[0]:
            raise ConnectionError("Handshake WebSocket rechazado.")

        # Enviar comando CDP
        payload = json.dumps({
            "id": 1,
            "method": method,
            "params": params or {},
        }).encode("utf-8")

        mask_key = os.urandom(4)

        masked_payload = bytes(
            byte ^ mask_key[index % 4]
            for index, byte in enumerate(payload)
        )

        frame = bytearray([0x81])
        length = len(masked_payload)

        if length < 126:
            frame.append(0x80 | length)

        elif length < 65536:
            frame.append(0x80 | 126)
            frame.extend(length.to_bytes(2, "big"))

        else:
            frame.append(0x80 | 127)
            frame.extend(length.to_bytes(8, "big"))

        frame.extend(mask_key)
        frame.extend(masked_payload)

        sock.sendall(frame)

        def recv_exact(size):
            result = bytearray()

            while len(result) < size:
                part = sock.recv(size - len(result))

                if not part:
                    raise EOFError("Fin de trama WebSocket inesperado.")

                result.extend(part)

            return bytes(result)

        while True:
            header = recv_exact(2)

            opcode = header[0] & 0x0F
            payload_length = header[1] & 0x7F

            if payload_length == 126:
                payload_length = int.from_bytes(recv_exact(2), "big")

            elif payload_length == 127:
                payload_length = int.from_bytes(recv_exact(8), "big")

            # Limitar tamaño de respuesta.
            if payload_length > 100_000_000:
                raise RuntimeError("Respuesta CDP demasiado grande.")

            data = recv_exact(payload_length)

            if opcode == 0x08:
                raise ConnectionError("CDP cerró la conexión.")

            if opcode == 0x09:
                continue

            if opcode != 0x01:
                continue

            message = json.loads(data.decode("utf-8"))

            if message.get("id") == 1:

                if "error" in message:
                    raise RuntimeError(
                        f"Error CDP {method}: {message['error']}"
                    )

                return message.get("result", {})

    finally:
        sock.close()


def get_page_info(port):
    """Obtiene URL y título actuales directamente del documento."""

    tab = get_active_tab_cdp(port)

    result = cdp_ws_call(
        tab["webSocketDebuggerUrl"],
        "Runtime.evaluate",
        {
            "expression": (
                "JSON.stringify({"
                "url: location.href,"
                "title: document.title,"
                "ready: document.readyState"
                "})"
            ),
            "returnByValue": True,
        },
    )

    value = result.get("result", {}).get("value")

    if not value:
        raise RuntimeError("No se pudieron obtener los datos de la página.")

    return json.loads(value)


def navigate_to_url(port, url, timeout=NAVIGATION_TIMEOUT):
    """
    Navega en la pestaña existente.

    Espera a que el documento termine de cargar.
    Si se produce una redirección, devuelve la URL final.
    """

    tab = get_active_tab_cdp(port)
    ws_url = tab["webSocketDebuggerUrl"]

    cdp_ws_call(ws_url, "Page.enable")

    response = cdp_ws_call(
        ws_url,
        "Page.navigate",
        {"url": url},
    )

    if response.get("errorText"):
        raise RuntimeError(response["errorText"])

    start = time.monotonic()
    last_info = None

    while time.monotonic() - start < timeout:

        time.sleep(POLL_INTERVAL)

        try:
            info = get_page_info(port)
            last_info = info

            if info.get("ready") == "complete":
                return info

        except Exception:
            continue

    if last_info:
        raise TimeoutError(
            f"Tiempo de espera agotado. URL observada: "
            f"{last_info.get('url', 'desconocida')}"
        )

    raise TimeoutError("La página no terminó de cargar.")

def write_file_exclusive(file_path, data):
    """
    Escribe un archivo sin permitir sobrescrituras.
    Si el nombre ya existe, la operación falla.
    """
    file_path = Path(file_path)
    file_path.parent.mkdir(parents=True, exist_ok=True)

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL

    fd = os.open(str(file_path), flags, 0o600)

    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
    except Exception:
        try:
            file_path.unlink(missing_ok=True)
        except Exception:
            pass
        raise


def create_or_reuse_record_folder(
    watch_dir,
    prefix,
    start_index,
    record_context=None,
    keep_same_folder=False,
):
    """
    Crea un expediente nuevo o reutiliza el expediente activo.

    Cada expediente corresponde a una carpeta independiente
    dentro de watch_dir.
    """
    watch_dir = Path(watch_dir).resolve()
    watch_dir.mkdir(parents=True, exist_ok=True)

    # Reutilización explícita del expediente activo.
    if keep_same_folder and record_context:
        record_id = record_context.get("record_id")
        folder_value = record_context.get("folder")

        if record_id and folder_value:
            record_folder = Path(folder_value).resolve()

            # El expediente debe ser una carpeta directa de watch_dir.
            if (
                record_folder.parent == watch_dir
                and record_folder.is_dir()
                and record_folder.name == record_id
                and record_id.startswith(f"{prefix}-")
            ):
                return record_id, record_folder

    # Crear un expediente nuevo sin sobrescribir carpetas existentes.
    number = start_index

    while True:
        record_id = f"{prefix}-{number:04d}"
        record_folder = watch_dir / record_id

        try:
            record_folder.mkdir()
            return record_id, record_folder

        except FileExistsError:
            number += 1


def update_manifest(record_folder, record_id, capture_entry):
    """
    Actualiza el índice manifest.json del expediente.

    Los archivos de evidencia no se modifican.
    El manifiesto se reemplaza atómicamente.
    """
    record_folder = Path(record_folder)
    manifest_path = record_folder / "manifest.json"

    if manifest_path.exists():
        with manifest_path.open("r", encoding="utf-8") as file:
            manifest = json.load(file)

        if manifest.get("record_id") != record_id:
            raise ValueError(
                "El record_id del manifiesto no coincide "
                "con el expediente."
            )

        if not isinstance(manifest.get("captures"), list):
            raise ValueError(
                "Estructura de manifest.json no válida."
            )

    else:
        manifest = {
            "schema": "iceveritas.record_manifest.v1",
            "record_id": record_id,
            "created_utc": utc_now_iso(),
            "captures": [],
        }

    existing_ids = {
        item.get("capture_id")
        for item in manifest["captures"]
    }

    if capture_entry["capture_id"] in existing_ids:
        raise FileExistsError(
            "La captura ya está registrada en el manifiesto."
        )

    manifest["captures"].append(capture_entry)
    manifest["updated_utc"] = utc_now_iso()

    temp_path = record_folder / (
        f".manifest-{os.getpid()}-{time.time_ns()}.tmp"
    )

    try:
        with temp_path.open("x", encoding="utf-8") as file:
            json.dump(
                manifest,
                file,
                indent=2,
                ensure_ascii=False,
            )
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())

        os.replace(temp_path, manifest_path)

    finally:
        if temp_path.exists():
            temp_path.unlink()



# ============================================================
# CAPTURA DE VENTANA / ESCRITORIO (X11)
# ============================================================

def parse_png_dimensions(png_bytes):
    """Lee ancho y alto desde la cabecera IHDR de un PNG."""
    if len(png_bytes) < 24 or png_bytes[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("La captura no contiene un PNG válido.")
    return {
        "width": int.from_bytes(png_bytes[12:16], "big"),
        "height": int.from_bytes(png_bytes[16:20], "big"),
    }


def _process_cmdline(pid):
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode(
            "utf-8", errors="replace"
        )
    except OSError:
        return ""


def find_chromium_x11_window(port, browser_pid=None):
    """
    Localiza la ventana X11 del Chromium asociado al puerto CDP.
    No utiliza títulos ni IDs de ventana fijos.
    """
    if not shutil.which("wmctrl"):
        raise RuntimeError("No se encuentra wmctrl; no se puede localizar la ventana X11.")
    if not shutil.which("import"):
        raise RuntimeError("No se encuentra ImageMagick 'import'.")

    result = subprocess.run(
        ["wmctrl", "-lpG"],
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )

    candidates = []
    for line in result.stdout.splitlines():
        parts = line.split(None, 7)
        if len(parts) < 8:
            continue
        window_id, desktop, pid_text, x, y, width, height, title = parts
        try:
            pid = int(pid_text)
            geometry = {
                "x": int(x), "y": int(y),
                "width": int(width), "height": int(height),
            }
        except ValueError:
            continue

        cmdline = _process_cmdline(pid)
        if f"--remote-debugging-port={port}" in cmdline:
            candidates.append((window_id, pid, title, geometry, cmdline))

    if not candidates and browser_pid:
        # Respaldo: ventanas cuyo PID sea el proceso lanzado o un descendiente.
        descendants = {browser_pid}
        changed = True
        while changed:
            changed = False
            for proc_dir in Path("/proc").glob("[0-9]*"):
                try:
                    status = (proc_dir / "status").read_text(errors="ignore")
                    ppid_match = re.search(r"^PPid:\s+(\d+)", status, re.M)
                    if ppid_match and int(ppid_match.group(1)) in descendants:
                        child_pid = int(proc_dir.name)
                        if child_pid not in descendants:
                            descendants.add(child_pid)
                            changed = True
                except (OSError, ValueError):
                    continue

        for line in result.stdout.splitlines():
            parts = line.split(None, 7)
            if len(parts) < 8:
                continue
            window_id, desktop, pid_text, x, y, width, height, title = parts
            try:
                pid = int(pid_text)
                geometry = {
                    "x": int(x), "y": int(y),
                    "width": int(width), "height": int(height),
                }
            except ValueError:
                continue
            if pid in descendants:
                candidates.append(
                    (window_id, pid, title, geometry, _process_cmdline(pid))
                )

    if not candidates:
        raise RuntimeError(
            "No se pudo identificar la ventana X11 del Chromium de GV Browser. "
            "Comprueba que Chromium siga abierto y que wmctrl -lpG muestre su ventana."
        )

    # Si hay varias ventanas del mismo proceso, preferir la de mayor superficie.
    candidates.sort(
        key=lambda item: item[3]["width"] * item[3]["height"],
        reverse=True,
    )
    window_id, pid, title, geometry, _ = candidates[0]
    return {
        "window_id": window_id,
        "window_pid": pid,
        "window_title": title,
        "geometry": geometry,
        "display": os.environ.get("DISPLAY"),
        "session_type": os.environ.get("XDG_SESSION_TYPE"),
    }


def capture_x11_window(port, browser_pid=None, timeout=30):
    """Captura la ventana Chromium completa, incluida su decoración."""
    window = find_chromium_x11_window(port, browser_pid)
    import_bin = shutil.which("import")
    temp_path = None
    try:
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tmp:
            temp_path = Path(tmp.name)
        subprocess.run(
            [import_bin, "-window", window["window_id"], str(temp_path)],
            check=True,
            capture_output=True,
            timeout=timeout,
        )
        png_bytes = temp_path.read_bytes()
        dimensions = parse_png_dimensions(png_bytes)
        details = {
            "capture_source": "x11_window",
            "window_id": window["window_id"],
            "window_pid": window["window_pid"],
            "window_title": window["window_title"],
            "window_geometry": window["geometry"],
            "image_dimensions": dimensions,
            "display": window["display"],
            "session_type": window["session_type"],
        }
        return png_bytes, details
    finally:
        if temp_path and temp_path.exists():
            temp_path.unlink()


def capture_x11_screen_area(timeout=180):
    """
    Abre el selector interactivo de ImageMagick sobre el escritorio X11.
    El usuario arrastra un rectángulo; Escape cancela.
    """
    import_bin = shutil.which("import")
    if not import_bin:
        raise RuntimeError("No se encuentra ImageMagick 'import'.")
    if os.environ.get("XDG_SESSION_TYPE", "").lower() != "x11":
        raise RuntimeError("La captura de región completa requiere una sesión X11.")

    temp_path = None
    try:
        import tempfile
        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as tmp:
            temp_path = Path(tmp.name)

        print("\n[SCREEN AREA] Selecciona con el ratón una región del escritorio.")
        print("[SCREEN AREA] Pulsa ESC para cancelar.")
        completed = subprocess.run(
            [import_bin, str(temp_path)],
            capture_output=True,
            timeout=timeout,
        )

        if completed.returncode != 0 or not temp_path.exists() or temp_path.stat().st_size == 0:
            raise RuntimeError(
                "La selección de pantalla fue cancelada o ImageMagick no generó la captura."
            )

        png_bytes = temp_path.read_bytes()
        dimensions = parse_png_dimensions(png_bytes)
        details = {
            "capture_source": "x11_screen_area",
            "image_dimensions": dimensions,
            "display": os.environ.get("DISPLAY"),
            "session_type": os.environ.get("XDG_SESSION_TYPE"),
            "selection_method": "ImageMagick import interactive region selection",
        }
        return png_bytes, details
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError("Se agotó el tiempo para seleccionar la región de pantalla.") from exc
    finally:
        if temp_path and temp_path.exists():
            temp_path.unlink()


# ============================================================
# CAPTURA FORENSE
# ============================================================

def resolve_domain_ip(page_url):
    try:
        hostname = urllib.parse.urlparse(page_url).hostname

        if not hostname:
            return None

        return socket.gethostbyname(hostname)

    except Exception:
        return None

def capture_evidence_to_watch_dir(
    port,
    watch_dir,
    prefix,
    counter,
    full_page=True,
    operator_note="",
    record_context=None,
    keep_same_folder=False,
    capture_area=None,
    capture_type_override=None,
    external_png_bytes=None,
    capture_details=None,
):
    tab = get_active_tab_cdp(port)
    ws_url = tab["webSocketDebuggerUrl"]

    page_info = get_page_info(port)

    page_url = page_info["url"]
    page_title = page_info["title"]

    timestamp_iso = utc_now_iso()

    remote_ip = resolve_domain_ip(page_url)

    # Crear expediente o reutilizar el activo.
    record_id, record_folder = create_or_reuse_record_folder(
        watch_dir=watch_dir,
        prefix=prefix,
        start_index=counter,
        record_context=record_context,
        keep_same_folder=keep_same_folder,
    )

    # Determinar el siguiente número de captura.
    existing_numbers = []

    for item in record_folder.glob(f"{record_id}-CAP-*"):
        parts = item.name.split("-CAP-")

        if len(parts) == 2:
            number = parts[1].split("_")[0].split(".")[0]

            if number.isdigit():
                existing_numbers.append(int(number))

    capture_number = max(existing_numbers, default=0) + 1

    capture_id = (
        f"{record_id}-CAP-{capture_number:04d}"
    )

    # 1. Captura PNG.
    capture_type = capture_type_override or (
        "area" if capture_area else "full_page"
    )

    if external_png_bytes is not None:
        png_bytes = external_png_bytes
    else:
        if capture_area:
            x = float(capture_area["x"])
            y = float(capture_area["y"])
            width = float(capture_area["width"])
            height = float(capture_area["height"])

            if x < 0 or y < 0 or width <= 0 or height <= 0:
                raise ValueError("Coordenadas del área de captura no válidas.")

            screenshot_params = {
                "format": "png",
                "fromSurface": True,
                "captureBeyondViewport": False,
                "clip": {
                    "x": x,
                    "y": y,
                    "width": width,
                    "height": height,
                    "scale": 1,
                },
            }

        else:
            screenshot_params = {
                "format": "png",
                "fromSurface": True,
                "captureBeyondViewport": full_page,
            }

        screenshot = cdp_ws_call(
            ws_url,
            "Page.captureScreenshot",
            screenshot_params,
        )
        png_bytes = base64.b64decode(screenshot["data"])

    png_sha256 = hashlib.sha256(png_bytes).hexdigest()

    # 2. Snapshot MHTML completo.
    snapshot = cdp_ws_call(
        ws_url,
        "Page.captureSnapshot",
        {"format": "mhtml"},
    )

    mhtml_bytes = snapshot["data"].encode("utf-8")
    mhtml_sha256 = hashlib.sha256(mhtml_bytes).hexdigest()

    # 3. Nombres únicos de los archivos.
    png_suffix = {
        "area": "area",
        "full_page": "full",
        "window": "window",
        "screen_area": "screen_area",
    }.get(capture_type, capture_type)
    png_final = record_folder / f"{capture_id}_{png_suffix}.png"
    mhtml_final = record_folder / f"{capture_id}.mhtml"
    metadata_final = record_folder / f"{capture_id}.meta.json"
    txt_final = record_folder / f"EVIDENCE_{capture_id}.txt"

    # 4. Guardar evidencias sin sobrescribir.
    write_file_exclusive(png_final, png_bytes)
    write_file_exclusive(mhtml_final, mhtml_bytes)

    # 5. Sidecar JSON.
    metadata = {
        "schema": "iceveritas.capture_sidecar.v1",
        "record_id": record_id,
        "capture_id": capture_id,
        "capture_type": capture_type,
        "capture_area": capture_area,
        "capture_details": capture_details or {},
        "capture_utc": timestamp_iso,
        "source_url": page_url,
        "page_title": page_title,
        "resolved_remote_ip": remote_ip,
        "acquisition_tool": PROGRAM_VERSION,
        "operator_note": operator_note.strip(),
        "artifacts": {
            "png_file": png_final.name,
            "png_sha256": png_sha256,
            "mhtml_file": mhtml_final.name,
            "mhtml_sha256": mhtml_sha256,
        },
    }

    write_file_exclusive(
        metadata_final,
        (
            json.dumps(
                metadata,
                indent=2,
                ensure_ascii=False,
            ) + "\n"
        ).encode("utf-8"),
    )

    # 6. Acta TXT.
    txt_lines = [
        f"RECORD_ID: {record_id}",
        f"CAPTURE_ID: {capture_id}",
        f"CAPTURE_TYPE: {capture_type}",
        f"CAPTURE_UTC: {timestamp_iso}",
        f"SOURCE_URL: {page_url}",
        f"PAGE_TITLE: {page_title}",
        f"REMOTE_IP: {remote_ip or 'N/A'}",
        f"PNG_SHA256: {png_sha256}",
        f"MHTML_SHA256: {mhtml_sha256}",
        f"TOOL: {PROGRAM_VERSION}",
        "",
        "Notas/Observaciones:",
        operator_note.strip() or "(Sin anotación)",
    ]

    write_file_exclusive(
        txt_final,
        ("\n".join(txt_lines) + "\n").encode("utf-8"),
    )

    # 7. Registrar la captura en el manifest.
    capture_entry = {
        "capture_id": capture_id,
        "capture_type": capture_type,
        "capture_area": capture_area,
        "capture_details": capture_details or {},
        "capture_utc": timestamp_iso,
        "source_url": page_url,
        "page_title": page_title,
        "metadata_file": metadata_final.name,
        "png_file": png_final.name,
        "png_sha256": png_sha256,
        "mhtml_file": mhtml_final.name,
        "mhtml_sha256": mhtml_sha256,
    }

    update_manifest(
        record_folder,
        record_id,
        capture_entry,
    )

    print(f"\n[CAPTURED] {capture_id}")
    print(f"  Expediente : {record_id}")
    print(f"  URL        : {page_url}")
    print(f"  Título     : {page_title}")
    print(f"  IP Remota  : {remote_ip}")
    print(f"  PNG SHA256 : {png_sha256}")
    print(f"  Destino    : {record_folder}")

    return {
        "record_id": record_id,
        "capture_id": capture_id,
        "record_folder": str(record_folder),
        "url": page_url,
        "title": page_title,
        "png_sha256": png_sha256,
        "mhtml_sha256": mhtml_sha256,
    }

def select_capture_area(port, timeout=120):
    """
    Permite seleccionar visualmente un área de la página Chromium.

    El usuario dibuja un rectángulo arrastrando el ratón.
    Devuelve las coordenadas en CSS pixels del viewport.

    Retorna:
        {
            "x": float,
            "y": float,
            "width": float,
            "height": float
        }

    Retorna None si el usuario cancela.
    """

    tab = get_active_tab_cdp(port)
    ws_url = tab["webSocketDebuggerUrl"]

    selection_script = r"""
    (() => {

        // Evitar selectores duplicados.
     // Limpiar cualquier selector anterior.
const previousOverlay = document.getElementById(
    "__gv_capture_overlay"
);

if (previousOverlay) {
    previousOverlay.remove();
}

// Inicializar una nueva selección.
window.__gvCaptureSelection = {
    status: "pending"
};
        const overlay = document.createElement("div");

        overlay.id = "__gv_capture_overlay";

        Object.assign(overlay.style, {
            position: "fixed",
            inset: "0",
            width: "100vw",
            height: "100vh",
            zIndex: "2147483647",
            cursor: "crosshair",
            background: "rgba(0, 0, 0, 0.12)",
            userSelect: "none",
            touchAction: "none"
        });

        const rectangle = document.createElement("div");

        Object.assign(rectangle.style, {
            position: "fixed",
            display: "none",
            border: "2px solid #00a8ff",
            background: "rgba(0, 168, 255, 0.12)",
            pointerEvents: "none",
            boxSizing: "border-box"
        });

        overlay.appendChild(rectangle);
        document.documentElement.appendChild(overlay);

        let startX = 0;
        let startY = 0;
        let dragging = false;

        function cleanup() {
            overlay.remove();

            document.removeEventListener(
                "keydown",
                handleKey,
                true
            );
        }

        function handleKey(event) {
            if (event.key === "Escape") {
                event.preventDefault();
                event.stopPropagation();

                cleanup();

                window.__gvCaptureSelection = {
                    status: "cancelled"
                };
            }
        }

        document.addEventListener(
            "keydown",
            handleKey,
            true
        );

        overlay.addEventListener(
            "pointerdown",
            event => {

                if (event.button !== 0) return;

                event.preventDefault();

                startX = event.clientX;
                startY = event.clientY;

                dragging = true;

                rectangle.style.display = "block";
                rectangle.style.left = startX + "px";
                rectangle.style.top = startY + "px";
                rectangle.style.width = "0px";
                rectangle.style.height = "0px";

                overlay.setPointerCapture(event.pointerId);
            }
        );

        overlay.addEventListener(
            "pointermove",
            event => {

                if (!dragging) return;

                const currentX = event.clientX;
                const currentY = event.clientY;

                const left = Math.min(startX, currentX);
                const top = Math.min(startY, currentY);

                const width = Math.abs(currentX - startX);
                const height = Math.abs(currentY - startY);

                rectangle.style.left = left + "px";
                rectangle.style.top = top + "px";
                rectangle.style.width = width + "px";
                rectangle.style.height = height + "px";
            }
        );

        overlay.addEventListener(
            "pointerup",
            event => {

                if (!dragging) return;

                dragging = false;

                const endX = event.clientX;
                const endY = event.clientY;

                const x = Math.min(startX, endX);
                const y = Math.min(startY, endY);

                const width = Math.abs(endX - startX);
                const height = Math.abs(endY - startY);

                cleanup();

                if (width < 2 || height < 2) {

                    window.__gvCaptureSelection = {
                        status: "invalid"
                    };

                    return;
                }

                window.__gvCaptureSelection = {
                    status: "completed",
                    area: {
                        x: x,
                        y: y,
                        width: width,
                        height: height
                    }
                };
            }
        );

        return "READY";

    })();
    """

    # Activar el selector en Chromium.
    result = cdp_ws_call(
        ws_url,
        "Runtime.evaluate",
        {
            "expression": selection_script,
            "returnByValue": True
        }
    )

    value = result.get("result", {}).get("value")

    if value != "READY":
        raise RuntimeError(
            f"No se pudo activar el selector: {value}"
        )

    print("\n[AREA] Selector activado.")
    print("[AREA] Arrastra el ratón sobre la página.")
    print("[AREA] Pulsa ESC para cancelar.")

    start_time = time.monotonic()

    try:

        while time.monotonic() - start_time < timeout:

            result = cdp_ws_call(
                ws_url,
                "Runtime.evaluate",
                {
                    "expression": (
                        "JSON.stringify("
                        "window.__gvCaptureSelection || null"
                        ")"
                    ),
                    "returnByValue": True
                }
            )

            value = result.get("result", {}).get("value")

            if not value:
                raise RuntimeError(
                    "No se pudo obtener el resultado de selección."
                )

            selection = json.loads(value)

            if selection is None:
                raise RuntimeError(
                    "El estado del selector desapareció."
                )

            status = selection.get("status")

            if status == "completed":

                area = selection["area"]

                print("\n[AREA] Selección completada.")
                print(
                    f"  X      : {area['x']}"
                )
                print(
                    f"  Y      : {area['y']}"
                )
                print(
                    f"  Ancho  : {area['width']}"
                )
                print(
                    f"  Alto   : {area['height']}"
                )

                return area

            if status == "cancelled":
                print("\n[AREA] Selección cancelada.")
                return None

            if status == "invalid":
                print("\n[AREA] Selección demasiado pequeña.")
                return None

            time.sleep(POLL_INTERVAL)

        raise TimeoutError(
            "Tiempo agotado esperando la selección del área."
        )

    finally:

        # Eliminar cualquier selector que siga activo.
        try:
            cdp_ws_call(
                ws_url,
                "Runtime.evaluate",
                {
                    "expression": """
                    (() => {
                        const overlay = document.getElementById(
                            "__gv_capture_overlay"
                        );

                        if (overlay) overlay.remove();

                        document.removeEventListener(
                            "keydown",
                            window.__gvCaptureKeyHandler,
                            true
                        );

                        return true;
                    })();
                    """
                }
            )
        except Exception:
            pass


# ============================================================
# INTERFAZ
# ============================================================

def main():
    parser = argparse.ArgumentParser(
        description="GigaVeritas Experimental Forensic Browser"
    )

    parser.add_argument(
        "--watch-dir",
        required=True,
        help="Carpeta monitorizada por ingesta.py",
    )

    parser.add_argument(
        "--prefix",
        default="fsb_doc_chr",
        help="Prefijo de expediente",
    )

    parser.add_argument(
        "--start-index",
        type=int,
        default=1,
        help="Número inicial correlativo",
    )

    parser.add_argument(
        "--profile-dir",
        default=str(
            Path.home()
            / ".local/share/GigaVeritas/BrowserProfiles/GV-Forensic"
        ),
        help="Perfil aislado de Chromium",
    )

    parser.add_argument(
        "--port",
        type=int,
        default=9222,
        help="Puerto CDP local",
    )

    parser.add_argument(
        "--browser-bin",
        default=None,
        help="Ruta opcional al ejecutable Chromium",
    )

    parser.add_argument(
        "--url",
        default="about:blank",
        help="URL inicial",
    )

    args = parser.parse_args()

    browser_bin = find_browser_binary(args.browser_bin)

    config = load_configuration()

    url_list_enabled = config["enabled"]
    url_items = config["items"]

    watch_dir = Path(args.watch_dir).resolve()
    watch_dir.mkdir(parents=True, exist_ok=True)

    profile_dir = Path(args.profile_dir).expanduser().resolve()
    profile_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        browser_bin,
        f"--user-data-dir={profile_dir}",
        f"--remote-debugging-port={args.port}",
        "--remote-allow-origins=*",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-sync",
        args.url,
    ]

    print(f"[*] Chromium: {browser_bin}")
    print(f"[*] Perfil: {profile_dir}")
    print(f"[*] Puerto CDP: {args.port}")
    print(f"[*] Carpeta de entrega: {watch_dir}")
    print(f"[*] Lista secuencial: {'ACTIVA' if url_list_enabled else 'INACTIVA'}")

    log_event(
        "session_start",
        version=PROGRAM_VERSION,
        profile=str(profile_dir),
        watch_dir=str(watch_dir),
        url_list_enabled=url_list_enabled,
        url_count=len(url_items),
    )

    proc = subprocess.Popen(cmd)

    counter = args.start_index

    # Esperar disponibilidad de CDP
    cdp_ready = False

    for _ in range(40):
        if proc.poll() is not None:
            raise RuntimeError("Chromium terminó durante el arranque.")

        try:
            get_active_tab_cdp(args.port)
            cdp_ready = True
            break

        except Exception:
            time.sleep(0.5)

    if not cdp_ready:
        proc.terminate()
        raise RuntimeError("No se pudo conectar con Chromium mediante CDP.")

    # Tkinter
    try:
        import tkinter as tk
        from tkinter import messagebox

    except Exception as exc:
        proc.terminate()

        raise RuntimeError(
            "No se pudo iniciar Tkinter. "
            "En Linux Mint instala python3-tk."
        ) from exc

    root = tk.Tk()

    root.title("GV Browser Beta x11")
    root.geometry("590x700")
    root.minsize(520, 640)

    root.attributes("-topmost", True)
    root.configure(padx=14, pady=12)

    # Estado de navegación
    list_index = 0
    list_mode = False
    expected_url = None
    navigation_busy = False
    last_seen_url = None
    closing = False
    record_context = None
    keep_same_folder_var = tk.BooleanVar(value=False)
    capture_mode_var = tk.StringVar(value="full_page")

    # --------------------------------------------------------
    # CABECERA
    # --------------------------------------------------------

    tk.Label(
        root,
        text="GIGAVERITAS",
        font=("Sans", 14, "bold"),
    ).pack(anchor="w")

    tk.Label(
        root,
        text="GV Browser · Beta 1.2.0 X11",
        font=("Sans", 9),
    ).pack(anchor="w", pady=(0, 8))

    mode_var = tk.StringVar(
        value="Modo secuencial" if url_list_enabled else "Modo manual"
    )

    tk.Label(
        root,
        textvariable=mode_var,
        font=("Sans", 9, "bold"),
    ).pack(anchor="w", pady=(0, 5))

    position_var = tk.StringVar(value="Lista no activa")

    tk.Label(
        root,
        textvariable=position_var,
        font=("Sans", 10, "bold"),
    ).pack(anchor="w")

    # --------------------------------------------------------
    # INFORMACIÓN DE PÁGINA
    # --------------------------------------------------------

    title_var = tk.StringVar(value="Esperando página...")
    url_var = tk.StringVar(value="")

    tk.Label(
        root,
        textvariable=title_var,
        anchor="w",
        justify="left",
        wraplength=430,
        font=("Sans", 10, "bold"),
    ).pack(fill="x", pady=(8, 3))

    tk.Label(
        root,
        textvariable=url_var,
        anchor="w",
        justify="left",
        wraplength=430,
        font=("Sans", 8),
    ).pack(fill="x", pady=(0, 8))

    # --------------------------------------------------------
    # NAVEGACIÓN
    # --------------------------------------------------------

    navigation_frame = tk.Frame(root)
    navigation_frame.pack(fill="x", pady=(0, 8))

    def update_position():
        if not url_list_enabled:
            position_var.set("Lista secuencial desactivada")
            return

        if list_mode:
            position_var.set(
                f"{list_index + 1:02d} / {len(url_items):02d}"
            )
        else:
            position_var.set(
                f"Modo manual · último elemento: "
                f"{list_index + 1:02d} / {len(url_items):02d}"
            )

    def update_navigation_buttons():
        if not url_list_enabled:
            previous_button.config(state="disabled")
            next_button.config(state="disabled")
            return

        state = "normal" if list_mode and not navigation_busy else "disabled"

        previous_button.config(state=state)
        next_button.config(state=state)

        return_button.config(
            state="normal"
            if not list_mode and not navigation_busy
            else "disabled"
        )

    def show_loading(url):
        title_var.set("Cargando página...")
        url_var.set(url)

    def perform_navigation(index, reason="list_navigation"):
        nonlocal list_index
        nonlocal list_mode
        nonlocal expected_url
        nonlocal navigation_busy
        nonlocal last_seen_url

        if not url_list_enabled:
            return

        if index < 0 or index >= len(url_items):
            return

        if navigation_busy:
            return

        requested_url = url_items[index]

        navigation_busy = True
        list_mode = True
        list_index = index
        expected_url = requested_url

        mode_var.set("Modo secuencial")
        update_position()
        update_navigation_buttons()

        show_loading(requested_url)

        log_event(
            "navigation_start",
            reason=reason,
            list_index=index,
            requested_url=requested_url,
        )

        status_var.set("Cargando página...")

        def worker():
            try:
                info = navigate_to_url(args.port, requested_url)

                result = {
                    "ok": True,
                    "info": info,
                }

            except Exception as exc:
                result = {
                    "ok": False,
                    "error": str(exc),
                }

            def finish():
                nonlocal navigation_busy
                nonlocal expected_url
                nonlocal last_seen_url

                navigation_busy = False

                if result["ok"]:
                    info = result["info"]

                    final_url = info["url"]
                    final_title = info["title"]

                    last_seen_url = final_url
                    expected_url = final_url

                    title_var.set(final_title or "(Sin título)")
                    url_var.set(final_url)

                    status_var.set("Página cargada")

                    log_event(
                        "navigation_complete",
                        requested_url=requested_url,
                        final_url=final_url,
                        page_title=final_title,
                        redirected=(final_url != requested_url),
                        list_index=index,
                    )

                    if final_url != requested_url:
                        log_event(
                            "redirect",
                            requested_url=requested_url,
                            final_url=final_url,
                        )

                else:
                    title_var.set("Error de navegación")
                    url_var.set("")

                    status_var.set(result["error"])

                    log_event(
                        "navigation_error",
                        requested_url=requested_url,
                        error=result["error"],
                    )

                update_position()
                update_navigation_buttons()

            if not closing:
                root.after(0, finish)

        import threading

        threading.Thread(
            target=worker,
            daemon=True,
        ).start()

    def go_previous():
        if list_mode and list_index > 0:
            perform_navigation(list_index - 1, "previous")

    def go_next():
        if list_mode and list_index < len(url_items) - 1:
            perform_navigation(list_index + 1, "next")

    def return_to_list():
        if url_list_enabled and not list_mode:
            perform_navigation(list_index, "return_to_list")

    previous_button = tk.Button(
        navigation_frame,
        text="◀ Anterior",
        command=go_previous,
    )

    previous_button.pack(
        side="left",
        expand=True,
        fill="x",
        padx=(0, 4),
    )

    next_button = tk.Button(
        navigation_frame,
        text="Siguiente ▶",
        command=go_next,
    )

    next_button.pack(
        side="left",
        expand=True,
        fill="x",
        padx=(4, 0),
    )

    return_button = tk.Button(
        root,
        text="Volver a la lista",
        command=return_to_list,
    )

    return_button.pack(fill="x", pady=(0, 8))

    # --------------------------------------------------------
    # ANOTACIÓN Y CAPTURA
    # --------------------------------------------------------

    tk.Label(
        root,
        text="Notas/Observaciones",
        font=("Sans", 10, "bold"),
    ).pack(anchor="w")

    note_box = tk.Text(
        root,
        height=4,
        wrap="word",
        font=("Sans", 10),
    )

    note_box.pack(fill="both", expand=True, pady=(5, 8))
    tk.Checkbutton(
    root,
    text="Mantenerse en mismo folder",
    variable=keep_same_folder_var,
    ).pack(anchor="w", pady=(0, 8))
    status_var = tk.StringVar(value="Navegador iniciado · listo")

    tk.Label(
        root,
        textvariable=status_var,
        anchor="w",
        justify="left",
        wraplength=430,
        font=("Sans", 9),
    ).pack(fill="x", pady=(0, 8))

    # --------------------------------------------------------
    # CAPTURA
    # --------------------------------------------------------
    # --------------------------------------------------------
    # MODALIDAD DE CAPTURA
    # --------------------------------------------------------

    capture_mode_frame = tk.LabelFrame(
        root,
        text="Modalidad de captura",
        padx=8,
        pady=5,
    )

    capture_mode_frame.pack(fill="x", pady=(0, 8))

    tk.Radiobutton(
        capture_mode_frame,
        text="Página completa",
        variable=capture_mode_var,
        value="full_page",
    ).pack(anchor="w")

    tk.Radiobutton(
        capture_mode_frame,
        text="Seleccionar área",
        variable=capture_mode_var,
        value="area",
    ).pack(anchor="w")
    tk.Radiobutton(
        capture_mode_frame,
        text="Ventana Chromium (incluye barra del navegador)",
        variable=capture_mode_var,
        value="window",
    ).pack(anchor="w")

    tk.Radiobutton(
        capture_mode_frame,
        text="Región de pantalla (escritorio completo)",
        variable=capture_mode_var,
        value="screen_area",
    ).pack(anchor="w")
    def do_capture():
        nonlocal counter, record_context
        keep_same_folder = keep_same_folder_var.get()
        current_record_context = record_context
        selected_capture_mode = capture_mode_var.get()

        if selected_capture_mode in ("area", "window", "screen_area"):
            root.attributes("-topmost", False)
        if selected_capture_mode == "screen_area":
            # Retirar el panel del escritorio para no incluirlo en la selección.
            root.iconify()

        if proc.poll() is not None:
            status_var.set("El navegador ya no está activo")
            capture_button.config(state="disabled")
            return

        note = note_box.get("1.0", "end-1c").strip()

        capture_button.config(state="disabled")
        previous_button.config(state="disabled")
        next_button.config(state="disabled")
        return_button.config(state="disabled")
        close_button.config(state="disabled")

        record_id = f"{args.prefix}-{counter:04d}"

        status_var.set(f"Capturando {record_id}...")

        log_event(
            "capture_start",
            record_id=record_id,
        )
        

        def worker():
            try:
                capture_area = None
                external_png_bytes = None
                capture_details = None
                capture_type_override = None

                if selected_capture_mode == "area":
                    capture_area = select_capture_area(args.port)

                    if capture_area is None:
                        outcome = {
                            "ok": False,
                            "cancelled": True,
                        }
                    else:
                        result = capture_evidence_to_watch_dir(
                            port=args.port,
                            watch_dir=watch_dir,
                            prefix=args.prefix,
                            counter=counter,
                            full_page=False,
                            operator_note=note,
                            record_context=current_record_context,
                            keep_same_folder=keep_same_folder,
                            capture_area=capture_area,
                        )
                        outcome = {"ok": True, "result": result}

                elif selected_capture_mode == "window":
                    external_png_bytes, capture_details = capture_x11_window(
                        args.port, proc.pid
                    )
                    capture_type_override = "window"
                    result = capture_evidence_to_watch_dir(
                        port=args.port,
                        watch_dir=watch_dir,
                        prefix=args.prefix,
                        counter=counter,
                        full_page=False,
                        operator_note=note,
                        record_context=current_record_context,
                        keep_same_folder=keep_same_folder,
                        capture_type_override=capture_type_override,
                        external_png_bytes=external_png_bytes,
                        capture_details=capture_details,
                    )
                    outcome = {"ok": True, "result": result}

                elif selected_capture_mode == "screen_area":
                    external_png_bytes, capture_details = capture_x11_screen_area()
                    capture_type_override = "screen_area"
                    result = capture_evidence_to_watch_dir(
                        port=args.port,
                        watch_dir=watch_dir,
                        prefix=args.prefix,
                        counter=counter,
                        full_page=False,
                        operator_note=note,
                        record_context=current_record_context,
                        keep_same_folder=keep_same_folder,
                        capture_type_override=capture_type_override,
                        external_png_bytes=external_png_bytes,
                        capture_details=capture_details,
                    )
                    outcome = {"ok": True, "result": result}

                else:
                    result = capture_evidence_to_watch_dir(
                        port=args.port,
                        watch_dir=watch_dir,
                        prefix=args.prefix,
                        counter=counter,
                        full_page=True,
                        operator_note=note,
                        record_context=current_record_context,
                        keep_same_folder=keep_same_folder,
                        capture_area=None,
                    )
                    outcome = {"ok": True, "result": result}

            except Exception as exc:
                outcome = {
                    "ok": False,
                    "cancelled": False,
                    "error": str(exc),
                }

            def finish():
                nonlocal counter, record_context

                if outcome["ok"]:
                    captured = outcome["result"]

                    record_context = {
                        "record_id": captured["record_id"],
                        "folder": captured["record_folder"],
                    }

                    log_event(
                        "capture_complete",
                        record_id=captured["record_id"],
                        source_url=captured["url"],
                        png_sha256=captured["png_sha256"],
                        mhtml_sha256=captured["mhtml_sha256"],
                    )

                    counter += 1

                    status_var.set(
                        f"Captura guardada: {captured['record_id']}"
                    )

                    note_box.delete("1.0", "end")

                
                elif outcome.get("cancelled"):
                    status_var.set("Selección de área cancelada")

                else:
                    log_event(
                        "capture_error",
                        record_id=record_id,
                        error=outcome["error"],
                    )

                    status_var.set(
                        f"Error de captura: {outcome['error']}"
                    )

                    messagebox.showerror(
                        "GigaVeritas · Error de captura",
                        outcome["error"],
                        parent=root,
                    )


                    status_var.set(
                        f"Error de captura: {outcome['error']}"
                    )

                    messagebox.showerror(
                        "GigaVeritas · Error de captura",
                        outcome["error"],
                        parent=root,
                    )

                if selected_capture_mode in ("area", "window", "screen_area"):
                    if selected_capture_mode == "screen_area":
                        root.deiconify()
                    root.attributes("-topmost", True)

                if not closing and proc.poll() is None:
                    capture_button.config(state="normal")
                    close_button.config(state="normal")
                    update_navigation_buttons()

            if not closing:
                root.after(0, finish)


        import threading

        threading.Thread(
            target=worker,
            daemon=True,
        ).start()

    capture_button = tk.Button(
        root,
        text="CAPTURAR",
        command=do_capture,
        font=("Sans", 11, "bold"),
        height=2,
        bg="#245b43",
        fg="white",
        activebackground="#317653",
        activeforeground="white",
        relief="flat",
    )

    capture_button.pack(fill="x", pady=(0, 7))

    # --------------------------------------------------------
    # FINALIZACIÓN
    # --------------------------------------------------------

    def finish_session():
        nonlocal closing

        if closing:
            return

        if messagebox.askyesno(
            "Finalizar sesión",
            "¿Cerrar el controlador y finalizar el navegador forense?",
            parent=root,
        ):
            closing = True

            log_event("session_end")

            root.destroy()

    close_button = tk.Button(
        root,
        text="Finalizar sesión",
        command=finish_session,
    )

    close_button.pack(fill="x")

    # --------------------------------------------------------
    # DETECCIÓN DE NAVEGACIÓN MANUAL
    # --------------------------------------------------------

    def monitor_page():
        """
        Detecta cambios de URL realizados fuera de los controles
        secuenciales: enlaces, navegación del navegador, atrás,
        adelante o entrada manual de URL.

        No modifica la página ni interfiere en la navegación.
        """

        nonlocal last_seen_url
        nonlocal list_mode

        if closing:
            return

        if proc.poll() is not None:
            status_var.set("El navegador se ha cerrado")
            capture_button.config(state="disabled")
            previous_button.config(state="disabled")
            next_button.config(state="disabled")
            return_button.config(state="disabled")
            close_button.config(state="disabled")
            return

        if not navigation_busy:

            try:
                info = get_page_info(args.port)

                current_url = info.get("url", "")
                current_title = info.get("title", "")

                if current_url and current_url != last_seen_url:

                    if last_seen_url is not None:

                        if list_mode:
                            list_mode = False

                            mode_var.set("Modo manual")

                            log_event(
                                "manual_navigation_detected",
                                previous_url=last_seen_url,
                                current_url=current_url,
                                preserved_list_index=list_index,
                            )

                        status_var.set("Navegación manual detectada")

                    last_seen_url = current_url

                    title_var.set(current_title or "(Sin título)")
                    url_var.set(current_url)

                    update_position()
                    update_navigation_buttons()

            except Exception:
                pass

        root.after(1000, monitor_page)

    # --------------------------------------------------------
    # INICIO
    # --------------------------------------------------------

    root.protocol("WM_DELETE_WINDOW", finish_session)

    update_position()
    update_navigation_buttons()

    if url_list_enabled:
        perform_navigation(0, "session_start")

    else:
        try:
            info = get_page_info(args.port)

            last_seen_url = info["url"]

            title_var.set(info["title"] or "(Sin título)")
            url_var.set(info["url"])

        except Exception:
            pass

    root.after(1000, monitor_page)

    try:
        root.mainloop()

    finally:
        closing = True

        if proc.poll() is None:
            proc.terminate()

            try:
                proc.wait(timeout=5)

            except subprocess.TimeoutExpired:
                proc.kill()

        log_event("browser_process_closed")

    return 0


if __name__ == "__main__":
    sys.exit(main())
