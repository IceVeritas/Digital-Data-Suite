# SPDX-License-Identifier: AGPL-3.0-or-later
import argparse
import csv
import hashlib
import io
import sys
from datetime import datetime, timezone
from pathlib import Path

import forensic_core as fc
import eml_documental as ed
__version__ = "1.0.0"

def parse_fecha_utc(date_str):
    date = ed.date_info(date_str)
    if not date["utc"]:
        return None, ""
    dt = datetime.fromisoformat(date["utc"].replace("Z", "+00:00"))
    return dt, dt.strftime("%d/%m/%Y %H:%M:%S")


def inventory(directory: Path):
    root = fc.eml_directory(directory)
    dest = root / "Consultas_Iniciales_borrador.csv"
    archivos = []
    for item in fc.iter_files_audited(root, root):
        if item["status"] != "OK":
            raise fc.ForensicPathError("Entrada no admisible en el inventario.")
        if item["path"].suffix.lower() == ".eml":
            archivos.append(item["path"])
    archivos.sort()

    filas = []
    for ruta in archivos:
        with fc.eml_reader(ruta, root) as f:
            raw = f.read()
        digest = hashlib.sha256(raw)
        doc = ed.headers(raw)
        del raw
        date = doc["date"]
        dt_utc, fecha_utc = parse_fecha_utc(date["literal"])
        signals = ed.relationship_input(doc)
        kind, basis = ed.classify(signals["subject"], signals["parents"], signals["references"])

        def joined(key):
            return " | ".join(ed.values(doc, key))

        filas.append((
            dt_utc or datetime.max.replace(tzinfo=timezone.utc),
            {
                "Referencia": "",
                "Tipo": kind, "Criterio": basis,
                "Fecha_UTC": fecha_utc,
                "Fecha_Raw": " | ".join(e["literal"] for e in doc["headers"] if e["name"] == "date"),
                "Fecha_interpretada": date["interpreted"], "Zona": date["zone"],
                "Desplazamiento": date["offset"], "Fecha_estado": date["status"],
                "Ruta_EML": ruta.relative_to(root.parent).as_posix(),
                "Para_To": joined("to"), "From": joined("from"), "Sender": joined("sender"),
                "Reply-To": joined("reply-to"), "Cc": joined("cc"), "Bcc": joined("bcc"),
                "Asunto": joined("subject"), "Message-ID": joined("message-id"),
                "In-Reply-To": joined("in-reply-to"), "References": joined("references"),
                "Perfil": ed.EXTRACTION,
                "SHA256": digest.hexdigest(),
            },
        ))

    filas.sort(key=lambda x: (x[0], x[1]["Ruta_EML"]))

    campos = [
        "Referencia", "Tipo", "Fecha_UTC", "Fecha_Raw",
        "Ruta_EML", "Para_To", "Asunto", "SHA256", "From", "Sender", "Reply-To", "Cc", "Bcc",
        "Message-ID", "In-Reply-To", "References", "Fecha_interpretada", "Zona",
        "Desplazamiento", "Fecha_estado", "Criterio", "Perfil",
    ]
    with io.StringIO(newline="") as f:
        writer = csv.DictWriter(f, fieldnames=campos, delimiter=";")
        writer.writeheader()
        for _, fila in filas:
            writer.writerow(fila)
        fc.eml_output(dest, f.getvalue().encode("utf-8-sig"), root=root)

    print(f"[PRIVADO] Encontrados {len(filas)} archivos .eml -> {dest}")

def main():
    parser = argparse.ArgumentParser(
        description="Inventario exclusivo bajo la raíz EML autorizada."
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"IceVeritas EML Inventory {__version__}"
    )
    parser.add_argument(
        "--input",
        type=Path,
        required=True,
        help="Carpeta autorizada de EML y borrador."
    )
    args = parser.parse_args()
    try:
        inventory(args.input)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())