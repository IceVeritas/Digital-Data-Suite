# Copyright (C) 2026 Atanas Atanasov (IceVeritas)
# SPDX-License-Identifier: AGPL-3.0-or-later
"""PNG to PDF conversion with atomic, no-clobber publication."""
from __future__ import annotations

import hashlib
import io
import os
from iv_browser.manifest_signing import _read_stable_file
from pathlib import Path
from uuid import uuid4

from PIL import Image
from reportlab.lib.utils import ImageReader
from reportlab.pdfgen import canvas


def png_to_pdf(png_path: str | Path, pdf_path: str | Path | None = None,
               *, expected_sha256: str | None = None, before_publish=None) -> Path:
    source = Path(png_path).expanduser().resolve(strict=True)
    if not source.is_file() or source.suffix.lower() != ".png":
        raise ValueError("El archivo de entrada debe ser un PNG existente.")
    destination = source.with_suffix(".pdf") if pdf_path is None else Path(pdf_path).expanduser().absolute()
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        raise FileExistsError(destination)

    temporary = destination.with_name(f".{destination.stem}.{uuid4().hex}.tmp.pdf")
    try:
        raw, _ = _read_stable_file(source)
        digest = hashlib.sha256(raw).hexdigest()
        if expected_sha256 is not None and digest != expected_sha256:
            raise ValueError("PNG modificado antes de la conversión")
        with Image.open(io.BytesIO(raw)) as original:
            original.load()
            if original.format != "PNG":
                raise ValueError("El archivo no contiene un PNG válido.")
            image = original.convert("RGB")
            try:
                width, height = image.size
                pdf = canvas.Canvas(str(temporary), pagesize=(width, height))
                pdf.drawImage(ImageReader(image), 0, 0, width=width, height=height)
                pdf.save()
            finally:
                image.close()

        if not temporary.is_file() or temporary.stat().st_size == 0:
            raise RuntimeError("El PDF temporal está vacío o no existe.")
        with temporary.open("r+b") as stream:
            if stream.read(5) != b"%PDF-":
                raise RuntimeError("El resultado no tiene una cabecera PDF válida.")
            os.fsync(stream.fileno())
        if digest != hashlib.sha256(_read_stable_file(source)[0]).hexdigest():
            raise ValueError("PNG modificado durante la conversión")
        if before_publish is not None:
            before_publish(temporary)
        # A same-directory hard link publishes a complete file and atomically
        # fails when another process has already created the destination.
        try:
            os.link(temporary, destination)
        except FileExistsError:
            raise FileExistsError(destination) from None
        return destination
    finally:
        temporary.unlink(missing_ok=True)
