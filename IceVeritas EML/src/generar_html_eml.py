#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
generar_html_eml.py — Genera informes HTML autocontenidos (sin CDN) a partir
de los resultados de preservación EML de IceVeritas.

Uso (modo público):
    python generar_html_eml.py public \
        --merkle 02_publico/eml_merkle_publico.json \
        --csv 02_publico/eml_manifiesto_publico.csv \
        --output informe_publico.html

Uso (modo privado):
    python generar_html_eml.py private \
        --manifest 01_privado/eml_manifest_privado.json \
        --merkle 02_publico/eml_merkle_publico.json \
        --csv 02_publico/eml_manifiesto_publico.csv \
        --output informe_privado.html

En modo público, --csv es opcional.
En modo privado, --merkle y --csv son opcionales: si se indican, se
comprueba la trazabilidad cruzada (SHA-256, run_id, merkle_root y
parejas de referencia y SHA-256 EML). Un fallo interrumpe la salida.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import hmac
import html
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

import forensic_core as fc
import eml_documental as ed
import preservar_eml as preservation

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def safe_json_for_script(data: Any) -> str:
    return (
        json.dumps(data, ensure_ascii=False)
        .replace("</", "<\\/")
        .replace("<!--", "<\\!--")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_public_html(merkle_bytes: bytes, csv_bytes: bytes | None) -> str:
    """La plantilla solo recibe la proyección autorizada de los bytes comprobados."""
    merkle_data = preservation.strict_json(merkle_bytes)
    rows = preservation.validate_public(merkle_data, csv_bytes)
    csv_map = {r["ref"]: {k: r[k] for k in preservation.PUBLIC_FIELDS} for r in rows}
    merkle_file_sha256 = hashlib.sha256(merkle_bytes).hexdigest()
    csv_status = {
        "provided": csv_bytes is not None,
        "match": csv_bytes is not None,
        "actual_sha256": hashlib.sha256(csv_bytes).hexdigest() if csv_bytes is not None else "",
    }
    schema = str(merkle_data.get("schema", ""))
    run_id = str(merkle_data.get("run_id", ""))
    generated_utc = str(merkle_data.get("generated_utc", ""))
    hash_algorithm = str(merkle_data.get("hash_algorithm", ""))
    expected_csv_sha = str(merkle_data.get("public_manifest_csv_sha256", ""))
    merkle_root = str(merkle_data.get("merkle_root", ""))
    leaf_count = int(merkle_data.get("leaf_count", 0))
    tree_depth = int(merkle_data.get("tree_depth", 0))
    note = str(merkle_data.get("note", ""))
    raw_entries = merkle_data.get("entries", [])

    enriched_entries = []
    proofs_ok = 0
    eml_count = 0
    manifest_count = 0

    for entry in raw_entries:
        ref = str(entry.get("ref", ""))
        role = str(entry.get("role", ""))
        sha = str(entry.get("sha256", ""))
        leaf_index = int(entry.get("leaf_index", -1))
        leaf_hash = str(entry.get("leaf_hash", ""))
        proof = entry.get("merkle_proof", [])

        ok = preservation.verify_single_proof(sha, proof, merkle_root)
        if not ok:
            raise ValueError("Prueba Merkle incorrecta.")
        proofs_ok += 1
        if role == "EML":
            eml_count += 1
        elif role == "MANIFEST_CSV":
            manifest_count += 1

        extra = csv_map.get(ref, {})
        enriched_entries.append(
            {
                "ref": ref,
                "role": role,
                "sha256": sha,
                "leaf_index": leaf_index,
                "leaf_hash": leaf_hash,
                "proof_ok": ok,
                "proof": proof,
                "extra": extra,
            }
        )

    all_proofs_ok = (len(raw_entries) > 0) and (proofs_ok == len(raw_entries))
    payload_json = safe_json_for_script(enriched_entries)

    if csv_status["provided"]:
        if csv_status["match"]:
            csv_badge = '<span class="badge ok">CSV SHA-256 verificado</span>'
        else:
            csv_badge = '<span class="badge err">CSV SHA-256 NO coincide</span>'
        csv_detail = html.escape(csv_status["actual_sha256"])
    else:
        csv_badge = '<span class="badge neutral">CSV no adjuntado</span>'
        csv_detail = "No se proporcionó --csv al generar este HTML."

    merkle_badge = (
        f'<span class="badge ok">Pruebas Merkle OK ({proofs_ok}/{len(raw_entries)})</span>'
        if all_proofs_ok
        else f'<span class="badge err">Pruebas Merkle con fallos ({proofs_ok}/{len(raw_entries)})</span>'
    )

    extra_cols_present = bool(csv_map)
    extra_th = "<th>Metadatos CSV</th>" if extra_cols_present else ""

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Informe público Merkle — {html.escape(run_id)}</title>
  <style>
    :root {{
      --bg: #f6f7f9;
      --card: #ffffff;
      --text: #1c2430;
      --muted: #5c6778;
      --border: #dfe4ec;
      --accent: #1d4ed8;
      --ok-bg: #e7f6ec;
      --ok-tx: #146c38;
      --err-bg: #fdecec;
      --err-tx: #9f1d1d;
      --neu-bg: #eef1f5;
      --neu-tx: #475467;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.45;
    }}
    .wrap {{ max-width: 1200px; margin: 0 auto; padding: 24px 18px 48px; }}
    header {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 20px 22px;
      margin-bottom: 16px;
    }}
    .title-row {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      margin-bottom: 12px;
    }}
    h1 {{ font-size: 1.35rem; margin: 0; }}
    .badges {{ display: flex; flex-wrap: wrap; gap: 8px; }}
    .badge {{
      display: inline-block;
      font-size: 0.78rem;
      font-weight: 600;
      padding: 4px 10px;
      border-radius: 999px;
    }}
    .badge.ok {{ background: var(--ok-bg); color: var(--ok-tx); }}
    .badge.err {{ background: var(--err-bg); color: var(--err-tx); }}
    .badge.neutral {{ background: var(--neu-bg); color: var(--neu-tx); }}
    .meta-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 10px 18px;
      font-size: 0.86rem;
    }}
    .meta-item label {{
      display: block;
      font-size: 0.73rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
      margin-bottom: 2px;
    }}
    .mono {{ font-family: var(--mono); word-break: break-all; font-size: 0.8rem; }}
    .note {{
      margin-top: 14px;
      padding: 10px 12px;
      background: #f0f4ff;
      border-left: 3px solid var(--accent);
      font-size: 0.85rem;
      border-radius: 4px;
    }}
    .stats {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 12px;
      margin-bottom: 16px;
    }}
    .stat {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px 14px;
    }}
    .stat .val {{ font-size: 1.3rem; font-weight: 700; }}
    .stat .lbl {{ font-size: 0.78rem; color: var(--muted); }}
    .panel {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
      overflow: hidden;
    }}
    .toolbar {{
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
      padding: 14px 16px;
      border-bottom: 1px solid var(--border);
    }}
    .toolbar input, .toolbar select {{
      font-size: 0.9rem;
      padding: 7px 10px;
      border: 1px solid var(--border);
      border-radius: 6px;
      background: #fff;
    }}
    .toolbar input {{ flex: 1; min-width: 220px; }}
    .count {{ font-size: 0.82rem; color: var(--muted); margin-left: auto; }}
    .table-wrap {{ overflow-x: auto; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.85rem; }}
    th, td {{
      padding: 9px 12px;
      border-bottom: 1px solid var(--border);
      text-align: left;
      vertical-align: top;
    }}
    th {{ background: #f9fafb; font-size: 0.75rem; text-transform: uppercase; color: var(--muted); }}
    tr.proof-row td {{ background: #f8fafc; padding: 12px 16px; }}
    button.btn {{
      font-size: 0.78rem;
      padding: 4px 8px;
      border: 1px solid var(--border);
      background: #fff;
      border-radius: 5px;
      cursor: pointer;
    }}
    button.btn:hover {{ background: #f1f5f9; }}
    .proof-list {{ margin: 6px 0 0; padding-left: 18px; }}
    .proof-list li {{ margin-bottom: 4px; font-family: var(--mono); font-size: 0.78rem; word-break: break-all; }}
    .role-tag {{
      font-size: 0.72rem;
      font-weight: 600;
      padding: 2px 7px;
      border-radius: 4px;
      background: var(--neu-bg);
      color: var(--neu-tx);
    }}
    .role-tag.MANIFEST_CSV {{ background: #e8f0fe; color: #1d4ed8; }}
    footer {{
      margin-top: 18px;
      font-size: 0.78rem;
      color: var(--muted);
      text-align: center;
    }}
    @media print {{
      .toolbar button, .btn {{ display: none !important; }}
      body {{ background: #fff; }}
    }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div class="title-row">
        <h1>Informe público de integridad Merkle</h1>
        <div class="badges">
          {merkle_badge}
          {csv_badge}
        </div>
      </div>
      <div class="meta-grid">
        <div class="meta-item"><label>Esquema</label><span class="mono">{html.escape(schema)}</span></div>
        <div class="meta-item"><label>Run ID</label><span class="mono">{html.escape(run_id)}</span></div>
        <div class="meta-item"><label>Generado (UTC)</label><span class="mono">{html.escape(generated_utc)}</span></div>
        <div class="meta-item"><label>Algoritmo</label><span>{html.escape(hash_algorithm)}</span></div>
        <div class="meta-item"><label>Raíz Merkle</label><span class="mono">{html.escape(merkle_root)}</span></div>
        <div class="meta-item"><label>SHA-256 JSON de Merkle</label><span class="mono">{html.escape(merkle_file_sha256)}</span></div>
        <div class="meta-item"><label>SHA-256 CSV declarado</label><span class="mono">{html.escape(expected_csv_sha)}</span></div>
        <div class="meta-item"><label>SHA-256 CSV comprobado</label><span class="mono">{csv_detail}</span></div>
      </div>
      {f'<div class="note">{html.escape(note)}</div>' if note else ''}
    </header>

    <section class="stats">
      <div class="stat"><div class="val">{leaf_count}</div><div class="lbl">Hojas totales</div></div>
      <div class="stat"><div class="val">{eml_count}</div><div class="lbl">Entradas EML</div></div>
      <div class="stat"><div class="val">{manifest_count}</div><div class="lbl">Manifiesto CSV</div></div>
      <div class="stat"><div class="val">{tree_depth}</div><div class="lbl">Profundidad del árbol</div></div>
    </section>

    <section class="panel">
      <div class="toolbar">
        <input id="q" type="search" placeholder="Filtrar por ref, SHA-256 o leaf hash...">
        <select id="roleFilter">
          <option value="ALL">Todos los roles</option>
          <option value="EML">Solo EML</option>
          <option value="MANIFEST_CSV">Solo MANIFEST_CSV</option>
        </select>
        <button class="btn" id="btnPrint" type="button">Imprimir / PDF</button>
        <span class="count" id="rowCount"></span>
      </div>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>#</th>
              <th>Ref</th>
              <th>Rol</th>
              <th>SHA-256</th>
              <th>Leaf hash</th>
              <th>Prueba</th>
              {extra_th}
            </tr>
          </thead>
          <tbody id="tbody"></tbody>
        </table>
      </div>
    </section>

    <footer>
      Vista de presentación estática generada desde el JSON público. Para acreditar existencia anterior a una fecha se requiere anclaje temporal externo (RFC 3161 y/o OpenTimestamps) sobre el JSON o su raíz Merkle.
    </footer>
  </div>

  <script>
    const ENTRIES = {payload_json};
    const HAS_CSV = {"true" if extra_cols_present else "false"};
    const tbody = document.getElementById("tbody");
    const qInput = document.getElementById("q");
    const roleFilter = document.getElementById("roleFilter");
    const rowCount = document.getElementById("rowCount");
    const expanded = new Set();

    document.getElementById("btnPrint").addEventListener("click", () => window.print());

    function shortHash(h) {{
      return h.length > 20 ? h.slice(0, 12) + "…" + h.slice(-8) : h;
    }}

    function el(tag, attrs = {{}}, children = []) {{
      const node = document.createElement(tag);
      for (const [k, v] of Object.entries(attrs)) {{
        if (k === "text") node.textContent = v;
        else if (k === "class") node.className = v;
        else node.setAttribute(k, v);
      }}
      for (const c of children) node.appendChild(c);
      return node;
    }}

    function copyText(text, btn) {{
      if (navigator.clipboard && navigator.clipboard.writeText) {{
        navigator.clipboard.writeText(text).then(() => {{
          const old = btn.textContent;
          btn.textContent = "Copiado";
          setTimeout(() => btn.textContent = old, 1200);
        }});
      }}
    }}

    function render() {{
      const q = qInput.value.trim().toLowerCase();
      const role = roleFilter.value;
      const filtered = ENTRIES.filter(e => {{
        if (role !== "ALL" && e.role !== role) return false;
        if (!q) return true;
        return (
          e.ref.toLowerCase().includes(q) ||
          e.sha256.toLowerCase().includes(q) ||
          e.leaf_hash.toLowerCase().includes(q)
        );
      }});

      rowCount.textContent = `${{filtered.length}} de ${{ENTRIES.length}} entradas`;
      tbody.innerHTML = "";

      for (const e of filtered) {{
        const tr = document.createElement("tr");
        tr.appendChild(el("td", {{ text: String(e.leaf_index) }}));
        tr.appendChild(el("td", {{ class: "mono", text: e.ref }}));

        const tdRole = document.createElement("td");
        tdRole.appendChild(el("span", {{ class: "role-tag " + e.role, text: e.role }}));
        tr.appendChild(tdRole);

        const tdSha = document.createElement("td");
        tdSha.appendChild(el("span", {{ class: "mono", title: e.sha256, text: shortHash(e.sha256) }}));
        const btnCopySha = el("button", {{ class: "btn", type: "button", text: "Copiar" }});
        btnCopySha.style.marginLeft = "6px";
        btnCopySha.addEventListener("click", () => copyText(e.sha256, btnCopySha));
        tdSha.appendChild(btnCopySha);
        tr.appendChild(tdSha);

        tr.appendChild(el("td", {{ class: "mono", title: e.leaf_hash, text: shortHash(e.leaf_hash) }}));

        const tdProof = document.createElement("td");
        const statusBadge = el("span", {{
          class: "badge " + (e.proof_ok ? "ok" : "err"),
          text: e.proof_ok ? "OK" : "FALLO"
        }});
        const toggleBtn = el("button", {{
          class: "btn",
          type: "button",
          text: expanded.has(e.leaf_index) ? "Ocultar" : `Ver (${{e.proof.length}})`
        }});
        toggleBtn.style.marginLeft = "6px";
        toggleBtn.addEventListener("click", () => {{
          if (expanded.has(e.leaf_index)) expanded.delete(e.leaf_index);
          else expanded.add(e.leaf_index);
          render();
        }});
        tdProof.appendChild(statusBadge);
        tdProof.appendChild(toggleBtn);
        tr.appendChild(tdProof);

        if (HAS_CSV) {{
          const parts = Object.entries(e.extra || {{}})
            .filter(([k]) => !["ref", "Referencia", "sha256"].includes(k))
            .map(([k, v]) => `${{k}}: ${{v}}`);
          tr.appendChild(el("td", {{ text: parts.join(" | ") || "—" }}));
        }}

        tbody.appendChild(tr);

        if (expanded.has(e.leaf_index)) {{
          const ptr = el("tr", {{ class: "proof-row" }});
          const ptd = el("td", {{ colspan: HAS_CSV ? "7" : "6" }});
          ptd.appendChild(el("strong", {{ text: `Detalle completo — ${{e.ref}} (índice ${{e.leaf_index}})` }}));
          ptd.appendChild(el("div", {{ class: "mono", text: "SHA-256: " + e.sha256 }}));
          ptd.appendChild(el("div", {{ class: "mono", text: "Leaf hash: " + e.leaf_hash }}));
          const ol = el("ol", {{ class: "proof-list" }});
          for (const step of e.proof) {{
            ol.appendChild(el("li", {{ text: `[${{step.position}}] ${{step.hash}}` }}));
          }}
          ptd.appendChild(ol);
          ptr.appendChild(ptd);
          tbody.appendChild(ptr);
        }}
      }}
    }}

    qInput.addEventListener("input", render);
    roleFilter.addEventListener("change", render);
    render();
  </script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Modo privado
# ---------------------------------------------------------------------------

def _pick_first(
    obj: dict[str, Any],
    keys: tuple[str, ...],
    consumed: set[str] | None = None,
    default: Any = None,
    allow_empty: bool = False,
) -> Any:
    for key in keys:
        if key in obj:
            val = obj[key]
            if val is None:
                continue
            if not allow_empty and isinstance(val, str) and not val.strip():
                continue
            if consumed is not None:
                consumed.add(key)
            return val
    return default


def _as_str(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, str):
        return val.strip()
    if isinstance(val, list):
        parts = [_as_str(x) for x in val]
        return ", ".join(p for p in parts if p)
    if isinstance(val, (int, float, bool)):
        return str(val)
    return json.dumps(val, ensure_ascii=False)


def _as_str_list(val: Any) -> list[str]:
    if val is None:
        return []
    if isinstance(val, list):
        out: list[str] = []
        for item in val:
            s = _as_str(item)
            if s:
                out.append(s)
        return out
    s = _as_str(val)
    return [s] if s else []


def _as_int_or_none(val: Any) -> int | None:
    if val is None or isinstance(val, bool) or val == "":
        return None
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _normalize_msg_id(raw_id: str) -> str:
    return raw_id.strip().strip("<>").strip().lower()


def _extract_private_records(manifest_data: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    candidate_keys = (
        "entries",
        "records",
        "emails",
        "messages",
        "mensajes",
        "archivos",
        "items",
        "files",
        "eml_entries",
    )
    for key in candidate_keys:
        val = manifest_data.get(key)
        if isinstance(val, list) and all(isinstance(x, dict) for x in val):
            return key, val
    keys_str = ", ".join(sorted(manifest_data.keys())) or "(vacío)"
    raise ValueError(
        f"No se encontró la lista de registros EML en el JSON privado. "
        f"Claves de primer nivel: {keys_str}"
    )


def _normalize_attachment(att: Any) -> dict[str, Any]:
    if isinstance(att, str):
        name = att.strip()
        is_smime = name.lower().endswith((".p7s", ".p7m"))
        return {
            "filename": name,
            "content_type": "",
            "size_bytes": None,
            "sha256": "",
            "is_smime": is_smime,
            "extra": {},
        }
    if not isinstance(att, dict):
        return {
            "filename": _as_str(att),
            "content_type": "",
            "size_bytes": None,
            "sha256": "",
            "is_smime": False,
            "extra": {},
        }

    used: set[str] = set()
    filename = _as_str(
        _pick_first(att, ("filename", "nombre", "name", "archivo"), used, default="")
    )
    content_type = _as_str(
        _pick_first(att, ("content_type", "mime_type", "tipo_mime", "ctype", "type"), used, default="")
    )
    size_bytes = _as_int_or_none(
        _pick_first(att, ("size_bytes", "tamano_bytes", "tamaño_bytes", "bytes", "size", "length"), used)
    )
    sha256 = _as_str(
        _pick_first(att, ("sha256", "hash_sha256", "digest"), used, default="")
    )
    extra = {
        k: v
        for k, v in att.items()
        if k not in used and v not in (None, "", [], {})
    }
    low_ct = content_type.lower()
    low_fn = filename.lower()
    is_smime = (
        "pkcs7-signature" in low_ct
        or "pkcs7-mime" in low_ct
        or low_fn.endswith((".p7s", ".p7m"))
    )
    return {
        "filename": filename or "(sin nombre)",
        "content_type": content_type,
        "size_bytes": size_bytes,
        "sha256": sha256,
        "is_smime": is_smime,
        "extra": extra,
    }


def _normalize_private_entry(raw: dict[str, Any], idx: int) -> dict[str, Any]:
    used: set[str] = set()
    ref = _as_str(
        _pick_first(raw, ("ref", "Referencia", "referencia", "id"), used, default=f"EML-{idx + 1:04d}")
    )
    sha256 = _as_str(
        _pick_first(raw, ("sha256", "eml_sha256", "file_sha256"), used, default="")
    ).lower()
    size_bytes = _as_int_or_none(
        _pick_first(raw, ("size_bytes", "tamano_bytes", "tamaño_bytes", "bytes", "size", "file_size"), used)
    )
    rel_path = _as_str(
        _pick_first(
            raw,
            (
                "ruta_relativa",
                "ruta_relativa_origen",
                "rel_path",
                "relative_path",
                "path_rel",
                "source_rel_path",
                "origen_relativo",
                "ruta",
                "path",
                "archivo",
                "filename",
            ),
            used,
            default="",
        )
    )
    tipo_sugerido = _as_str(
        _pick_first(raw, ("tipo_sugerido", "tipo", "role", "category", "categoria"), used, default="SIN_CLASIFICAR")
    )
    fecha_utc = _as_str(
        _pick_first(raw, ("fecha_utc", "date_utc", "fecha_header_utc", "fecha", "date"), used, default="")
    )
    remitente = _as_str(
        _pick_first(raw, ("remitente", "from_hdr", "from_raw", "from", "de", "sender"), used, default="")
    )
    destinatario = _as_str(
        _pick_first(raw, ("destinatario", "destinatarios", "to_hdr","to_raw", "to", "para", "recipients"), used, default="")
    )
    cc = _as_str(_pick_first(raw, ("cc_raw", "cc_hdr","cc", "CC"), used, default=""))
    asunto = _as_str(_pick_first(raw, ("asunto", "subject", "Subject"), used, default=""))
    message_id = _as_str(
        _pick_first(raw, ("message_id", "Message-ID", "msg_id"), used, default="")
    )
    thread_key = _as_str(
        _pick_first(raw, ("thread_key", "thread_id", "hilo"), used, default="")
    )
    in_reply_to = _as_str(
        _pick_first(raw, ("in_reply_to", "In-Reply-To"), used, default="")
    )
    references = _as_str_list(
        _pick_first(raw, ("references", "References"), used, default=[])
    )

    references = [token for field in references for token in ed.identifiers(field)]
    inicio_mbox_raw = _pick_first(
        raw,
        ("inicio_mbox_from", "mbox_from_prefix", "has_mbox_from", "mbox_from"),
        used,
        default=None,
        allow_empty=True,
    )
    inicio_mbox_from, inicio_mbox_note = ed.boolean(inicio_mbox_raw)

    received_count = _as_int_or_none(
        _pick_first(raw, ("received_count", "received_hops", "saltos_received"), used)
    )
    dkim_dominios = _as_str_list(
        _pick_first(raw, ("dkim_dominios", "dkim_domains", "dkim"), used, default=[])
    )
    dkim_dominios = [v.strip() for d in dkim_dominios for v in d.split(";") if v.strip()]
    spf_raw = _as_str(
        _pick_first(raw, ("spf_raw", "spf", "received_spf"), used, default="")
    )
    auth_results_raw = _as_str(
        _pick_first(
            raw,
            ("auth_results_raw", "auth_results", "authentication_results"),
            used,
            default="",
        )
    )

    raw_adj = _pick_first(
        raw,
        ("adjuntos_detalle", "attachments_detail", "attachments", "adjuntos"),
        used,
        default=[],
    )
    adjuntos: list[dict[str, Any]] = []
    if isinstance(raw_adj, list):
        adjuntos = [_normalize_attachment(a) for a in raw_adj]
    elif raw_adj:
        adjuntos = [_normalize_attachment(raw_adj)]

    warnings_raw = _pick_first(
        raw,
        (
            "avisos_parseo",
            "parse_warnings",
            "warnings",
            "avisos",
            "errores_parseo",
            "parse_errors",
            "defects",
        ),
        used,
        default=[],
    )
    parse_warnings = _as_str_list(warnings_raw)
    if inicio_mbox_note in {"DESCONOCIDO", "INVALIDO"}:
        parse_warnings.append("mbox " + inicio_mbox_note)

    # Conservamos cualquier campo adicional no mapeado explícitamente
    extra_fields = {
        k: v
        for k, v in raw.items()
        if k not in used and v not in (None, "", [], {})
    }

    has_auth = bool(dkim_dominios or spf_raw or auth_results_raw)
    has_smime = any(a["is_smime"] for a in adjuntos)

    return {
        "index": idx,
        "ref": ref,
        "sha256": sha256,
        "size_bytes": size_bytes,
        "rel_path": rel_path,
        "tipo_sugerido": tipo_sugerido,
        "fecha_utc": fecha_utc,
        "remitente": remitente,
        "destinatario": destinatario,
        "cc": cc,
        "asunto": asunto,
        "message_id": message_id,
        "message_id_norm": _normalize_msg_id(message_id),
        "thread_key": thread_key,
        "in_reply_to": in_reply_to,
        "references": references,
        "inicio_mbox_from": inicio_mbox_from,
        "inicio_mbox_note": inicio_mbox_note,
        "received_count": received_count,
        "dkim_dominios": dkim_dominios,
        "spf_raw": spf_raw,
        "auth_results_raw": auth_results_raw,
        "has_auth": has_auth,
        "adjuntos": adjuntos,
        "has_smime": has_smime,
        "parse_warnings": parse_warnings,
        "extra_fields": extra_fields,
        # Se completan después del agrupamiento
        "dup_sha_peers": [],
        "dup_msgid_peers": [],
    }


def _build_private_cross_checks(
    manifest_data: dict[str, Any],
    records: list[dict[str, Any]],
    merkle_bytes: bytes | None,
    csv_bytes: bytes | None,
) -> dict[str, Any]:
    declared_csv_sha = _as_str(manifest_data.get("public_manifest_csv_sha256")).lower()
    declared_merkle_sha = _as_str(manifest_data.get("merkle_bundle_sha256")).lower()
    declared_merkle_root = _as_str(manifest_data.get("merkle_root")).lower()
    declared_run_id = _as_str(manifest_data.get("run_id"))

    checks: dict[str, Any] = {
        "csv": {
            "provided": False,
            "match": None,
            "actual_sha256": "",
            "declared_sha256": declared_csv_sha,
        },
        "merkle": {
            "provided": False,
            "file_sha_match": None,
            "actual_sha256": "",
            "declared_sha256": declared_merkle_sha,
            "run_id_match": None,
            "merkle_run_id": "",
            "root_match": None,
            "merkle_root_actual": "",
            "csv_sha_match_between_jsons": None,
            "merkle_csv_sha": "",
            "eml_hashes_in_private_not_merkle": [],
            "eml_hashes_in_merkle_not_private": [],
        },
    }

    if csv_bytes is not None:
        actual_csv_sha = hashlib.sha256(csv_bytes).hexdigest()
        match = (
            hmac.compare_digest(actual_csv_sha, declared_csv_sha)
            if HEX64_RE.fullmatch(declared_csv_sha)
            else False
        )
        checks["csv"].update(
            {
                "provided": True,
                "match": match,
                "actual_sha256": actual_csv_sha,
            }
        )

    if merkle_bytes is not None:
        actual_merkle_sha = hashlib.sha256(merkle_bytes).hexdigest()
        merkle_data = preservation.strict_json(merkle_bytes)
        m_run_id = _as_str(merkle_data.get("run_id"))
        m_root = _as_str(merkle_data.get("merkle_root")).lower()
        m_csv_sha = _as_str(merkle_data.get("public_manifest_csv_sha256")).lower()

        priv_hashes = {r["sha256"].lower() for r in records if HEX64_RE.fullmatch(r["sha256"].lower())}
        merkle_eml_hashes = {
            _as_str(e.get("sha256")).lower()
            for e in merkle_data.get("entries", [])
            if isinstance(e, dict) and e.get("role") == "EML" and HEX64_RE.fullmatch(_as_str(e.get("sha256")).lower())
        }

        checks["merkle"].update(
            {
                "provided": True,
                "actual_sha256": actual_merkle_sha,
                "file_sha_match": (
                    hmac.compare_digest(actual_merkle_sha, declared_merkle_sha)
                    if HEX64_RE.fullmatch(declared_merkle_sha)
                    else False
                ),
                "run_id_match": (declared_run_id == m_run_id) if (declared_run_id and m_run_id) else None,
                "merkle_run_id": m_run_id,
                "root_match": (
                    hmac.compare_digest(m_root, declared_merkle_root)
                    if (HEX64_RE.fullmatch(m_root) and HEX64_RE.fullmatch(declared_merkle_root))
                    else None
                ),
                "merkle_root_actual": m_root,
                "csv_sha_match_between_jsons": (
                    hmac.compare_digest(m_csv_sha, declared_csv_sha)
                    if (HEX64_RE.fullmatch(m_csv_sha) and HEX64_RE.fullmatch(declared_csv_sha))
                    else None
                ),
                "merkle_csv_sha": m_csv_sha,
                "eml_hashes_in_private_not_merkle": sorted(priv_hashes - merkle_eml_hashes),
                "eml_hashes_in_merkle_not_private": sorted(merkle_eml_hashes - priv_hashes),
            }
        )

    return checks


def _private_records(manifest, rows):
    docs = manifest.get("documentation")
    if docs is None:
        links = ed.relationships(rows, {r["ref"]: ed.legacy(r) for r in rows})
    result = []
    for i, row in enumerate(rows):
        r = _normalize_private_entry(row, i)
        doc = docs[row["ref"]] if docs is not None else None
        rel = doc["relations"] if doc else links[row["ref"]]
        r.update(documental=doc, relations=rel, thread_key=rel["thread"], tipo_sugerido=rel["kind"],
                 references=[x["token"] for x in rel["links"] if x["header"] == "References"],
                 bcc="", sender="", reply_to="", legacy_parts=[])
        if doc:
            for field, key in (("from", "remitente"), ("to", "destinatario"), ("cc", "cc"),
                               ("bcc", "bcc"), ("sender", "sender"), ("reply-to", "reply_to"),
                               ("subject", "asunto"), ("message-id", "message_id"),
                               ("in-reply-to", "in_reply_to"), ("received-spf", "spf_raw"),
                               ("authentication-results", "auth_results_raw")):
                r[key] = " | ".join(ed.values(doc, field))
            r["fecha_utc"] = doc["date"]["utc"]
            r["received_count"] = len(ed.values(doc, "received"))
            r["adjuntos"] = [_normalize_attachment(p) for p in doc["parts"]
                             if p["kind"] in {"documento", "mensaje_eml"}]
            r["has_smime"] = any(p["kind"] in {"firma_pkcs7", "estructura_smime"} for p in doc["parts"])
            r["parse_warnings"].extend(doc["issues"])
            r["has_auth"] = bool(ed.values(doc, "dkim-signature") or r["spf_raw"] or r["auth_results_raw"])
        else:
            r["legacy_parts"] = r["adjuntos"]
            r["adjuntos"] = [p for p in r["legacy_parts"] if not p["is_smime"]
                             and p["extra"].get("disposition") != "inline"]
        if rel["cycle"]:
            r["parse_warnings"].append("Ciclo de referencias")
        if rel["ambiguous"]:
            r["parse_warnings"].append("Relación o identidad ambigua")
        result.append(r)
    return result


def _private_json(value):
    return json.dumps(value, ensure_ascii=True).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


PRIVATE_JS = r"""
    function appendDocument(td, r) {
      function section(title) {
        const panel = el("details");
        panel.appendChild(el("summary", {text: title}));
        td.appendChild(panel);
        return panel;
      }
      function line(parent, label, value) {
        parent.appendChild(el("strong", {text: label}));
        parent.appendChild(el("pre", {text: String(value ?? "—") || "—"}));
      }
      const rel = r.relations;
      const links = section("Relaciones declaradas y agrupación inferida");
      line(links, "Criterio de clasificación", rel.basis);
      line(links, "Grupo inferido", rel.thread);
      line(links, "Copias idénticas", rel.exact_copies.join(", "));
      line(links, "Mismo Message-ID con otro contenido", rel.same_id_other_content.join(", "));
      for (const x of rel.links)
        line(links, x.header + " · " + x.status, [x.token, ...x.targets].join(" · "));
      if (rel.cycle || rel.ambiguous)
        line(links, "Revisión", [rel.cycle && "Ciclo", rel.ambiguous && "Ambigüedad"].filter(Boolean).join(" · "));
      const d = r.documental;
      if (!d) {
        line(td, "Perfil histórico", "Cobertura limitada a los campos preservados en v1.");
        if (r.legacy_parts.length) line(section("Partes históricas"), "Inventario v1", JSON.stringify(r.legacy_parts, null, 2));
        return;
      }
      const date = d.date;
      line(td, "Date · " + date.status + " · Literal | Interpretada | Zona | Desplazamiento | UTC", [date.literal, date.interpreted, date.zone, date.offset, date.utc].map(x => x || "—").join("  |  "));
      const headers = section("Cabeceras en orden de origen (" + d.headers.length + ")");
      for (const h of d.headers) {
        line(headers, h.position + " · " + h.name + " · Literal", h.literal);
        line(headers, "Interpretado", h.interpreted);
        line(headers, "Normalizado", h.normalized);
        if (h.addresses) line(headers, "Direcciones", h.addresses.map(a => [a.display, a.address, a.normalized].join(" · ")).join("\n"));
        if (h.date) line(headers, "Fecha derivada", [h.date.status,h.date.interpreted,h.date.offset,h.date.utc].join(" · "));
        if (h.defects.length) line(headers, "Incidencias", h.defects.join(", "));
      }
      const mime = section("Estructura MIME (" + d.parts.length + ") · Extracción " + d.status);
      for (const p of d.parts) {
        line(mime, [p.path, p.kind, p.filename, p.content_type].filter(Boolean).join(" · "),
             ["Disposición " + (p.disposition || "—"), "Content-ID " + (p.content_id || "—"),
              "Transferencia " + (p.transfer || "—"), "Charset " + (p.charset || "—"), p.smime_type,
              p.size_bytes == null ? "" : p.size_bytes + " bytes",
              p.sha256 && "SHA-256 " + p.sha256, ...p.issues].filter(Boolean).join("\n"));
      }
    }
"""


def render_private_html(
    manifest_data: dict[str, Any],
    manifest_file_sha256: str,
    records_key: str,
    cross_checks: dict[str, Any],
) -> str:
    schema = _as_str(manifest_data.get("schema"))
    run_id = _as_str(manifest_data.get("run_id"))
    generated_utc = _as_str(
        _pick_first(manifest_data, ("generated_utc", "created_utc", "timestamp_utc", "generado_utc"), default="")
    )
    source_root = _as_str(
        _pick_first(manifest_data, ("source_root", "origen_raiz", "root_dir"), default="")
    )
    public_csv_sha = _as_str(manifest_data.get("public_manifest_csv_sha256"))
    merkle_bundle_sha = _as_str(manifest_data.get("merkle_bundle_sha256"))
    merkle_root = _as_str(manifest_data.get("merkle_root"))
    note = _as_str(
        _pick_first(manifest_data, ("note", "nota", "notas", "observaciones"), default="")
    )
    security_events_raw = manifest_data.get("security_events")
    security_events = security_events_raw if isinstance(security_events_raw, list) else (
        [security_events_raw] if security_events_raw else []
    )

    _, raw_records = _extract_private_records(manifest_data)
    records = _private_records(manifest_data, raw_records)

    # Duplicados exactos por SHA-256
    by_sha: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in records:
        if r["sha256"]:
            by_sha[r["sha256"].lower()].append(r)

    exact_dup_groups: list[dict[str, Any]] = []
    for sha, grp in sorted(by_sha.items(), key=lambda kv: (-len(kv[1]), kv[1][0]["ref"])):
        if len(grp) >= 2:
            refs = [x["ref"] for x in grp]
            for x in grp:
                x["dup_sha_peers"] = [rf for rf in refs if rf != x["ref"]]
            exact_dup_groups.append(
                {
                    "sha256": sha,
                    "count": len(grp),
                    "items": [
                        {
                            "ref": x["ref"],
                            "rel_path": x["rel_path"],
                            "size_bytes": x["size_bytes"],
                            "destinatario": x["destinatario"],
                            "asunto": x["asunto"],
                        }
                        for x in grp
                    ],
                }
            )

    # Duplicados lógicos por Message-ID con distinto SHA-256
    by_msgid: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in records:
        for key in dict.fromkeys(map(ed.id_key, r["relations"]["message_ids"])):
            by_msgid[key].append(r)

    logical_dup_groups: list[dict[str, Any]] = []
    for key, grp in sorted(by_msgid.items(), key=lambda kv: (-len(kv[1]), kv[1][0]["ref"])):
        distinct_shas = {x["sha256"].lower() for x in grp if x["sha256"]}
        if len(grp) >= 2 and len(distinct_shas) >= 2:
            for x in grp:
                x["dup_msgid_peers"] = x["relations"]["same_id_other_content"]
            logical_dup_groups.append(
                {
                    "message_id": "<" + key + ">",
                    "thread_key": grp[0]["thread_key"],
                    "distinct_sha_count": len(distinct_shas),
                    "items": [
                        {
                            "ref": x["ref"],
                            "rel_path": x["rel_path"],
                            "size_bytes": x["size_bytes"],
                            "sha256": x["sha256"],
                            "destinatario": x["destinatario"],
                        }
                        for x in grp
                    ],
                }
            )

    # Estadísticas globales
    total_eml = len(records)
    unique_sha_count = len(by_sha)
    extra_exact_copies = sum(g["count"] - 1 for g in exact_dup_groups)
    logical_dup_group_count = len(logical_dup_groups)
    reply_count = sum(
        1
        for r in records
        if r["tipo_sugerido"] in {"RESPUESTA_DECLARADA", "POSIBLE_RESPUESTA"}
    )
    thread_keys = {r["thread_key"] for r in records if r["thread_key"]}
    thread_count = len(thread_keys)
    warning_records = [
        r for r in records if r["parse_warnings"] or r["inicio_mbox_from"]
    ]
    attachment_msg_count = sum(1 for r in records if r["adjuntos"])
    smime_msg_count = sum(1 for r in records if r["has_smime"])
    tipos_disponibles = sorted({r["tipo_sugerido"] for r in records if r["tipo_sugerido"]})

    # Metadatos de primer nivel adicionales (sin duplicar los principales)
    known_top_keys = {
        "schema",
        "run_id",
        "generated_utc",
        "created_utc",
        "timestamp_utc",
        "generado_utc",
        "source_root",
        "origen_raiz",
        "root_dir",
        "public_manifest_csv_sha256",
        "merkle_bundle_sha256",
        "merkle_root",
        "security_events",
        "note",
        "nota",
        "notas",
        "observaciones",
        "documentation", "profiles", records_key,
    }
    extra_top = {
        k: v for k, v in manifest_data.items() if k not in known_top_keys and v not in (None, "", [], {})
    }

    # Badges de cabecera
    if security_events:
        sec_badge = f'<span class="badge err">Eventos de seguridad: {len(security_events)}</span>'
    else:
        sec_badge = '<span class="badge ok">Eventos de seguridad: 0</span>'

    m_chk = cross_checks["merkle"]
    if m_chk["provided"]:
        all_m_ok = (
            m_chk["file_sha_match"] is True
            and (m_chk["run_id_match"] in (True, None))
            and (m_chk["root_match"] in (True, None))
            and (m_chk["csv_sha_match_between_jsons"] in (True, None))
            and not m_chk["eml_hashes_in_private_not_merkle"]
            and not m_chk["eml_hashes_in_merkle_not_private"]
        )
        if all_m_ok:
            merkle_badge = '<span class="badge ok">Cruce Merkle verificado</span>'
        else:
            merkle_badge = '<span class="badge err">Cruce Merkle con discrepancias</span>'
        merkle_actual_line = html.escape(m_chk["actual_sha256"])
    else:
        merkle_badge = '<span class="badge neutral">Merkle no adjuntado</span>'
        merkle_actual_line = "No se proporcionó --merkle al generar este HTML."

    c_chk = cross_checks["csv"]
    if c_chk["provided"]:
        if c_chk["match"]:
            csv_badge = '<span class="badge ok">CSV SHA-256 verificado</span>'
        else:
            csv_badge = '<span class="badge err">CSV SHA-256 NO coincide</span>'
        csv_actual_line = html.escape(c_chk["actual_sha256"])
    else:
        csv_badge = '<span class="badge neutral">CSV no adjuntado</span>'
        csv_actual_line = "No se proporcionó --csv al generar este HTML."

    payload_json = _private_json(
        {
            "records": records,
            "exact_dup_groups": exact_dup_groups,
            "logical_dup_groups": logical_dup_groups,
            "security_events": security_events,
            "cross_checks": cross_checks,
            "tipos": tipos_disponibles,
        }
    )

    extra_top_html = ""
    if extra_top:
        extra_top_pretty = html.escape(json.dumps(extra_top, ensure_ascii=False, indent=2))
        extra_top_html = f"""
      <details class="top-extra">
        <summary>Otros metadatos de cabecera del manifiesto privado ({len(extra_top)} claves)</summary>
        <pre>{extra_top_pretty}</pre>
      </details>"""

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="robots" content="noindex, nofollow">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline';">
  <title>Informe privado EML — {html.escape(run_id)}</title>
  <style>
    :root {{
      --bg: #f6f7f9;
      --card: #ffffff;
      --text: #1c2430;
      --muted: #5c6778;
      --border: #dfe4ec;
      --accent: #1d4ed8;
      --ok-bg: #e7f6ec;
      --ok-tx: #146c38;
      --warn-bg: #fff4e5;
      --warn-tx: #9a4a00;
      --warn-bd: #f5b971;
      --err-bg: #fdecec;
      --err-tx: #9f1d1d;
      --err-bd: #eba4a4;
      --neu-bg: #eef1f5;
      --neu-tx: #475467;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.45;
    }}
    .wrap {{ max-width: 1320px; margin: 0 auto; padding: 20px 18px 48px; }}
    .private-banner {{
      background: #7f1d1d;
      color: #ffffff;
      border-radius: 10px;
      padding: 12px 16px;
      margin-bottom: 14px;
      font-size: 0.9rem;
      font-weight: 600;
      letter-spacing: 0.01em;
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
    }}
    .private-banner span.sub {{
      font-weight: 400;
      font-size: 0.82rem;
      opacity: 0.92;
    }}
    header, .panel, .stat {{
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 10px;
    }}
    header {{
      padding: 18px 22px;
      margin-bottom: 16px;
    }}
    .title-row {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 12px;
      margin-bottom: 12px;
    }}
    h1 {{ font-size: 1.35rem; margin: 0; }}
    h2 {{ font-size: 1.02rem; margin: 0 0 10px; }}
    h3 {{ font-size: 0.9rem; margin: 12px 0 6px; }}
    .badges {{ display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }}
    .badge {{
      display: inline-block;
      font-size: 0.75rem;
      font-weight: 600;
      padding: 3px 9px;
      border-radius: 999px;
      white-space: nowrap;
    }}
    .badge.ok {{ background: var(--ok-bg); color: var(--ok-tx); }}
    .badge.warn {{ background: var(--warn-bg); color: var(--warn-tx); }}
    .badge.err {{ background: var(--err-bg); color: var(--err-tx); }}
    .badge.neutral {{ background: var(--neu-bg); color: var(--neu-tx); }}
    .badge.priv {{ background: #fee2e2; color: #7f1d1d; border: 1px solid var(--err-bd); }}
    .tag {{
      display: inline-block;
      font-size: 0.69rem;
      font-weight: 600;
      padding: 2px 6px;
      border-radius: 4px;
      margin: 2px 3px 0 0;
      background: var(--neu-bg);
      color: var(--neu-tx);
      white-space: nowrap;
    }}
    .tag.reply {{ background: #e8f0fe; color: #1d4ed8; }}
    .tag.dup {{ background: var(--warn-bg); color: var(--warn-tx); }}
    .tag.logical {{ background: #f3e8ff; color: #6b21a8; }}
    .tag.warn {{ background: var(--err-bg); color: var(--err-tx); }}
    .tag.smime {{ background: #e7f6ec; color: #146c38; }}
    .meta-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 10px 18px;
      font-size: 0.85rem;
    }}
    .meta-item label {{
      display: block;
      font-size: 0.72rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--muted);
      margin-bottom: 2px;
    }}
    .mono {{ font-family: var(--mono); word-break: break-all; font-size: 0.78rem; }}
    .small {{ font-size: 0.78rem; color: var(--muted); }}
    .note {{
      margin-top: 12px;
      padding: 10px 12px;
      background: #f0f4ff;
      border-left: 3px solid var(--accent);
      font-size: 0.84rem;
      border-radius: 4px;
    }}
    .top-extra {{
      margin-top: 12px;
      border-top: 1px solid var(--border);
      padding-top: 10px;
      font-size: 0.82rem;
    }}
    .top-extra summary {{ cursor: pointer; color: var(--muted); font-weight: 600; }}
    pre {{
      margin: 6px 0 0;
      padding: 10px 12px;
      background: #f4f6f9;
      border: 1px solid var(--border);
      border-radius: 6px;
      font-family: var(--mono);
      font-size: 0.76rem;
      overflow-x: auto;
      white-space: pre-wrap;
      word-break: break-word;
    }}
    .stats {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
      gap: 10px;
      margin-bottom: 16px;
    }}
    .stat {{ padding: 12px 14px; }}
    .stat .val {{ font-size: 1.28rem; font-weight: 700; }}
    .stat .lbl {{ font-size: 0.76rem; color: var(--muted); }}
    .panel {{ margin-bottom: 16px; overflow: hidden; }}
    .panel-pad {{ padding: 16px 18px; }}
    .anomalies-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(310px, 1fr));
      gap: 12px;
    }}
    .anom-box {{
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px 14px;
      background: #fbfcfd;
    }}
    .anom-box.warn {{ border-color: var(--warn-bd); background: #fffaf2; }}
    .anom-box.err {{ border-color: var(--err-bd); background: #fff5f5; }}
    .anom-box ul {{ margin: 6px 0 0; padding-left: 18px; font-size: 0.82rem; }}
    .anom-box li {{ margin-bottom: 6px; }}
    .toolbar {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
      padding: 12px 16px;
      border-bottom: 1px solid var(--border);
      background: #fafbfc;
    }}
    .toolbar input, .toolbar select {{
      font-size: 0.86rem;
      padding: 6px 10px;
      border: 1px solid var(--border);
      border-radius: 6px;
      background: #fff;
    }}
    .toolbar input {{ flex: 1; min-width: 240px; }}
    .segmented {{
      display: inline-flex;
      border: 1px solid var(--border);
      border-radius: 6px;
      overflow: hidden;
    }}
    .segmented button {{
      border: 0;
      background: #fff;
      padding: 6px 11px;
      font-size: 0.82rem;
      font-weight: 600;
      cursor: pointer;
      color: var(--muted);
    }}
    .segmented button.active {{
      background: var(--accent);
      color: #fff;
    }}
    .count {{ font-size: 0.8rem; color: var(--muted); margin-left: auto; }}
    .table-wrap {{ overflow-x: auto; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.82rem; }}
    th, td {{
      padding: 8px 10px;
      border-bottom: 1px solid var(--border);
      text-align: left;
      vertical-align: top;
    }}
    th {{
      background: #f9fafb;
      font-size: 0.72rem;
      text-transform: uppercase;
      letter-spacing: 0.03em;
      color: var(--muted);
      white-space: nowrap;
    }}
    tr.detail-row td {{ background: #f8fafc; padding: 14px 18px; }}
    .detail-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
      gap: 8px 16px;
      margin-bottom: 10px;
      font-size: 0.8rem;
    }}
    .detail-grid .k {{ font-size: 0.7rem; text-transform: uppercase; color: var(--muted); display: block; }}
    button.btn {{
      font-size: 0.75rem;
      padding: 3px 8px;
      border: 1px solid var(--border);
      background: #fff;
      border-radius: 5px;
      cursor: pointer;
    }}
    button.btn:hover {{ background: #f1f5f9; }}
    .thread-list {{ padding: 14px 16px; display: flex; flex-direction: column; gap: 12px; }}
    .thread-card {{
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow: hidden;
    }}
    .thread-head {{
      background: #f8fafc;
      padding: 10px 14px;
      border-bottom: 1px solid var(--border);
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 8px;
    }}
    .thread-msg {{
      padding: 10px 14px;
      border-bottom: 1px solid var(--border);
      font-size: 0.82rem;
    }}
    .thread-msg:last-child {{ border-bottom: 0; }}
    .thread-msg.is-reply {{ background: #f7faff; border-left: 3px solid var(--accent); }}
    .hidden {{ display: none !important; }}
    footer {{
      margin-top: 18px;
      font-size: 0.78rem;
      color: var(--muted);
      text-align: center;
    }}
    @media print {{
      .toolbar, .btn, .segmented {{ display: none !important; }}
      body {{ background: #fff; }}
      .private-banner {{
        background: #fff;
        color: #7f1d1d;
        border: 2px solid #7f1d1d;
      }}
      .panel {{ overflow: visible; }}
    }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="private-banner">
      <div>{ed.VIEW} · {ed.EXTRACTION if "documentation" in manifest_data else "v1 histórico"}</div>
      <div>Date no acredita el tiempo. Indicios S/MIME sin validar. Los grupos se infieren de identificadores y copias.</div>
      <div>USO PRIVADO — CONTIENE DATOS PERSONALES Y CABECERAS SELECCIONADAS</div>
      <span class="sub">No publicar ni incluir este archivo en el paquete público</span>
    </div>

    <header>
      <div class="title-row">
        <h1>Informe privado de preservación EML</h1>
        <div class="badges">
          <span class="badge priv">USO PRIVADO</span>
          {sec_badge}
          {merkle_badge}
          {csv_badge}
        </div>
      </div>
      <div class="meta-grid">
        <div class="meta-item"><label>Esquema</label><span class="mono">{html.escape(schema or "—")}</span></div>
        <div class="meta-item"><label>Run ID</label><span class="mono">{html.escape(run_id or "—")}</span></div>
        <div class="meta-item"><label>Generado (UTC)</label><span class="mono">{html.escape(generated_utc or "—")}</span></div>
        <div class="meta-item"><label>Origen (source_root)</label><span class="mono">{html.escape(source_root or "—")}</span></div>
        <div class="meta-item"><label>SHA-256 JSON privado</label><span class="mono">{html.escape(manifest_file_sha256)}</span></div>
        <div class="meta-item"><label>Raíz Merkle declarada</label><span class="mono">{html.escape(merkle_root or "—")}</span></div>
        <div class="meta-item"><label>SHA-256 Merkle declarado</label><span class="mono">{html.escape(merkle_bundle_sha or "—")}</span></div>
        <div class="meta-item"><label>SHA-256 Merkle comprobado</label><span class="mono">{merkle_actual_line}</span></div>
        <div class="meta-item"><label>SHA-256 CSV declarado</label><span class="mono">{html.escape(public_csv_sha or "—")}</span></div>
        <div class="meta-item"><label>SHA-256 CSV comprobado</label><span class="mono">{csv_actual_line}</span></div>
      </div>
      {f'<div class="note">{html.escape(note)}</div>' if note else ''}
      {extra_top_html}
    </header>

    <section class="stats">
      <div class="stat"><div class="val">{total_eml}</div><div class="lbl">EML totales</div></div>
      <div class="stat"><div class="val">{unique_sha_count}</div><div class="lbl">SHA-256 únicos</div></div>
      <div class="stat"><div class="val">{extra_exact_copies} <span class="small">({len(exact_dup_groups)} grupos)</span></div><div class="lbl">Copias duplicadas SHA-256</div></div>
      <div class="stat"><div class="val">{logical_dup_group_count}</div><div class="lbl">Grupos duplicado lógico (Msg-ID)</div></div>
      <div class="stat"><div class="val">{reply_count}</div><div class="lbl">Respuestas declaradas o posibles</div></div>
      <div class="stat"><div class="val">{thread_count}</div><div class="lbl">Grupos inferidos, incluidos aislados</div></div>
      <div class="stat"><div class="val">{smime_msg_count}</div><div class="lbl">Indicios S/MIME</div></div>
      <div class="stat"><div class="val">{attachment_msg_count}</div><div class="lbl">Con documento o EML adjunto</div></div>
      <div class="stat"><div class="val">{sum(r["inicio_mbox_from"] is True for r in records)}</div><div class="lbl">Inicio mbox confirmado</div></div>
      <div class="stat"><div class="val">{sum(bool(r["bcc"]) for r in records) if "documentation" in manifest_data else "—"}</div><div class="lbl">Con Bcc informado</div></div>
      <div class="stat"><div class="val">{sum(r["tipo_sugerido"] == "POSIBLE_REENVIO" for r in records)}</div><div class="lbl">Posibles reenvíos</div></div>
      <div class="stat"><div class="val">{sum(d["status"] == "PARCIAL" for d in manifest_data["documentation"].values()) if "documentation" in manifest_data else "—"}</div><div class="lbl">Extracción parcial</div></div>
      <div class="stat"><div class="val">{len(warning_records)}</div><div class="lbl">Con avisos / mbox From</div></div>
    </section>

    <section class="panel panel-pad">
      <h2>Anomalías, duplicados e integridad lógica</h2>
      <div id="anomaliesContainer" class="anomalies-grid"></div>
    </section>

    <section class="panel">
      <div class="toolbar">
        <div class="segmented" role="tablist" aria-label="Modo de vista">
          <button type="button" id="tabTable" class="active">Tabla detallada</button>
          <button type="button" id="tabThreads">Vista por hilos</button>
        </div>
        <input id="q" type="search" placeholder="Filtrar por ref, remitente, destinatario, asunto, SHA-256, Message-ID, hilo, ruta, DKIM/SPF o adjunto...">
        <select id="tipoFilter">
          <option value="ALL">Todos los tipos</option>
        </select>
        <select id="flagFilter">
          <option value="ALL">Todos los registros</option>
          <option value="DUP_SHA">Duplicados exactos (SHA-256)</option>
          <option value="DUP_MSGID">Duplicados lógicos (Message-ID)</option>
          <option value="AUTH">Con DKIM / SPF / Auth-Results</option>
          <option value="ATTACH">Con adjuntos</option>
          <option value="SMIME">Indicios S/MIME sin validar</option>
          <option value="WARN">Con avisos de parseo o mbox From</option>
        </select>
        <button class="btn" id="btnPrint" type="button">Imprimir / PDF</button>
        <span class="count" id="rowCount"></span>
      </div>

      <div id="tableView" class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Ref</th>
              <th>Fecha (UTC)</th>
              <th>Tipo</th>
              <th>Remitente / Destinatario</th>
              <th>Asunto y marcas</th>
              <th>Auth / Saltos</th>
              <th>Origen</th>
              <th>Detalle</th>
            </tr>
          </thead>
          <tbody id="tbody"></tbody>
        </table>
      </div>

      <div id="threadsView" class="thread-list hidden"></div>
    </section>

    <footer>
      Vista estática autocontenida de uso privado generada desde <code>eml_manifest_privado.json</code>. Contiene datos personales y cabeceras técnicas completas; consérvese fuera del paquete público.
    </footer>
  </div>

  <script>
    const DATA = {payload_json};
    const RECORDS = DATA.records;
    let activeView = "table";
    const expanded = new Set();

    const tbody = document.getElementById("tbody");
    const tableView = document.getElementById("tableView");
    const threadsView = document.getElementById("threadsView");
    const qInput = document.getElementById("q");
    const tipoFilter = document.getElementById("tipoFilter");
    const flagFilter = document.getElementById("flagFilter");
    const rowCount = document.getElementById("rowCount");
    const tabTable = document.getElementById("tabTable");
    const tabThreads = document.getElementById("tabThreads");

    for (const t of DATA.tipos) {{
      const opt = document.createElement("option");
      opt.value = t;
      opt.textContent = t;
      tipoFilter.appendChild(opt);
    }}

    document.getElementById("btnPrint").addEventListener("click", () => window.print());
    tabTable.addEventListener("click", () => {{
      activeView = "table";
      tabTable.classList.add("active");
      tabThreads.classList.remove("active");
      tableView.classList.remove("hidden");
      threadsView.classList.add("hidden");
      render();
    }});
    tabThreads.addEventListener("click", () => {{
      activeView = "threads";
      tabThreads.classList.add("active");
      tabTable.classList.remove("active");
      threadsView.classList.remove("hidden");
      tableView.classList.add("hidden");
      render();
    }});

    function el(tag, attrs = {{}}, children = []) {{
      const node = document.createElement(tag);
      for (const [k, v] of Object.entries(attrs)) {{
        if (k === "text") node.textContent = v;
        else if (k === "class") node.className = v;
        else node.setAttribute(k, v);
      }}
      for (const c of children) {{
        if (c !== null && c !== undefined) node.appendChild(c);
      }}
      return node;
    }}

    function shortHash(h) {{
      return h && h.length > 20 ? h.slice(0, 12) + "…" + h.slice(-8) : (h || "—");
    }}

    function fmtBytes(n) {{
      if (n === null || n === undefined) return "—";
      return `${{Number(n).toLocaleString("es-ES")}} B`;
    }}

    function copyText(text, btn) {{
      const done = () => {{
        const old = btn.textContent;
        btn.textContent = "Copiado";
        setTimeout(() => btn.textContent = old, 1200);
      }};
      if (navigator.clipboard && navigator.clipboard.writeText) {{
        navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
      }} else {{
        fallbackCopy(text, done);
      }}
    }}

    function fallbackCopy(text, cb) {{
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try {{ document.execCommand("copy"); cb(); }} finally {{ document.body.removeChild(ta); }}
    }}

    function renderAnomalies() {{
      const box = document.getElementById("anomaliesContainer");
      box.textContent = "";

      // 1. Eventos de seguridad y trazabilidad cruzada
      const secErr = DATA.security_events.length > 0;
      const mChk = DATA.cross_checks.merkle;
      const cChk = DATA.cross_checks.csv;
      const crossIssues = [];
      if (mChk.provided) {{
        if (mChk.file_sha_match === false) crossIssues.push("merkle_bundle_sha256 NO coincide con el JSON --merkle.");
        if (mChk.run_id_match === false) crossIssues.push(`run_id distinto (Merkle: ${{mChk.merkle_run_id}}).`);
        if (mChk.root_match === false) crossIssues.push(`merkle_root distinto (Merkle: ${{mChk.merkle_root_actual}}).`);
        if (mChk.csv_sha_match_between_jsons === false) crossIssues.push("public_manifest_csv_sha256 difiere entre manifiesto privado y Merkle.");
        if (mChk.eml_hashes_in_private_not_merkle.length > 0) crossIssues.push(`${{mChk.eml_hashes_in_private_not_merkle.length}} hash(es) EML presentes en privado pero ausentes en Merkle.`);
        if (mChk.eml_hashes_in_merkle_not_private.length > 0) crossIssues.push(`${{mChk.eml_hashes_in_merkle_not_private.length}} hash(es) EML presentes en Merkle pero ausentes en privado.`);
      }}
      if (cChk.provided && cChk.match === false) {{
        crossIssues.push("El SHA-256 de --csv NO coincide con public_manifest_csv_sha256.");
      }}
      const secCard = el("div", {{ class: "anom-box" + ((secErr || crossIssues.length > 0) ? " err" : "") }});
      secCard.appendChild(el("h3", {{ text: "Eventos de seguridad y cruce con paquete público" }}));
      if (!secErr && crossIssues.length === 0) {{
        secCard.appendChild(el("div", {{ class: "small", text: "Sin eventos de seguridad (security_events: [])." }}));
        if (mChk.provided || cChk.provided) {{
          secCard.appendChild(el("div", {{ class: "small", text: "Todas las comprobaciones cruzadas ejecutadas coinciden." }}));
        }} else {{
          secCard.appendChild(el("div", {{ class: "small", text: "Tip: usa --merkle y --csv para verificar trazabilidad cruzada en este informe." }}));
        }}
      }} else {{
        const ul = el("ul");
        for (const ev of DATA.security_events) {{
          ul.appendChild(el("li", {{ class: "mono", text: typeof ev === "string" ? ev : JSON.stringify(ev) }}));
        }}
        for (const ci of crossIssues) {{
          ul.appendChild(el("li", {{ text: ci }}));
        }}
        secCard.appendChild(ul);
      }}
      box.appendChild(secCard);

      // 2. Duplicados exactos por SHA-256
      const dupCard = el("div", {{ class: "anom-box" + (DATA.exact_dup_groups.length > 0 ? " warn" : "") }});
      dupCard.appendChild(el("h3", {{ text: `Duplicados exactos por SHA-256 (${{DATA.exact_dup_groups.length}} grupos)` }}));
      if (DATA.exact_dup_groups.length === 0) {{
        dupCard.appendChild(el("div", {{ class: "small", text: "No hay archivos EML con el mismo SHA-256." }}));
      }} else {{
        const ul = el("ul");
        for (const g of DATA.exact_dup_groups) {{
          const li = el("li");
          li.appendChild(el("strong", {{ class: "mono", text: shortHash(g.sha256) }}));
          li.appendChild(el("span", {{ text: ` (${{g.count}} copias): ` + g.items.map(i => `${{i.ref}} [${{i.rel_path || "—"}}]`).join(" · ") }}));
          ul.appendChild(li);
        }}
        dupCard.appendChild(ul);
      }}
      box.appendChild(dupCard);

      // 3. Duplicados lógicos por Message-ID (distinto SHA-256)
      const logCard = el("div", {{ class: "anom-box" + (DATA.logical_dup_groups.length > 0 ? " warn" : "") }});
      logCard.appendChild(el("h3", {{ text: `Posibles duplicados lógicos por Message-ID (${{DATA.logical_dup_groups.length}} grupos)` }}));
      if (DATA.logical_dup_groups.length === 0) {{
        logCard.appendChild(el("div", {{ class: "small", text: "No hay Message-ID repetidos con distinto SHA-256." }}));
      }} else {{
        const ul = el("ul");
        for (const g of DATA.logical_dup_groups) {{
          const li = el("li");
          li.appendChild(el("div", {{ class: "mono", text: `${{g.message_id}}` }}));
          const desc = g.items.map(i => `${{i.ref}} (${{fmtBytes(i.size_bytes)}}, ${{i.rel_path || "—"}}, sha ${{i.sha256 ? i.sha256.slice(0, 8) : "—"}})`).join(" vs ");
          li.appendChild(el("div", {{ class: "small", text: `Hilo: ${{g.thread_key || "—"}} — ${{desc}}` }}));
          ul.appendChild(li);
        }}
        logCard.appendChild(ul);
      }}
      box.appendChild(logCard);

      // 4. Avisos de parseo e inicio_mbox_from
      const warned = RECORDS.filter(r => r.parse_warnings.length > 0 || r.inicio_mbox_from);
      const warnCard = el("div", {{ class: "anom-box" + (warned.length > 0 ? " warn" : "") }});
      warnCard.appendChild(el("h3", {{ text: `Avisos de parseo / inicio mbox From (${{warned.length}})` }}));
      if (warned.length === 0) {{
        warnCard.appendChild(el("div", {{ class: "small", text: "Ningún archivo presenta avisos de parseo ni cabecera inicial tipo mbox From." }}));
      }} else {{
        const ul = el("ul");
        for (const r of warned) {{
          const notes = [];
          if (r.inicio_mbox_from) notes.push("inicio_mbox_from" + (r.inicio_mbox_note ? `: ${{r.inicio_mbox_note}}` : ""));
          for (const w of r.parse_warnings) notes.push(w);
          ul.appendChild(el("li", {{ text: `${{r.ref}} (${{r.rel_path || "—"}}): ${{notes.join(" | ")}}` }}));
        }}
        warnCard.appendChild(ul);
      }}
      box.appendChild(warnCard);
    }}

    function matchesSearch(r, q) {{
      if (!q) return true;
      const attText = r.adjuntos.map(a => `${{a.filename}} ${{a.content_type}} ${{a.sha256}}`).join(" ");
      const haystack = [
        r.ref, r.sha256, r.rel_path, r.tipo_sugerido, r.fecha_utc,
        r.remitente, r.destinatario, r.cc, r.bcc, r.sender, r.reply_to, r.asunto,
        r.documental?.headers.map(h => h.normalized).join(" "),
        r.documental?.parts.map(p => [p.filename,p.content_id,p.sha256,p.kind].join(" ")).join(" "),
        r.message_id, r.thread_key, r.in_reply_to, r.references.join(" "),
        r.dkim_dominios.join(" "), r.spf_raw, r.auth_results_raw,
        r.parse_warnings.join(" "), attText
      ].join(" ").toLowerCase();
      return haystack.includes(q);
    }}

    function getFiltered() {{
      const q = qInput.value.trim().toLowerCase();
      const tipo = tipoFilter.value;
      const flag = flagFilter.value;
      return RECORDS.filter(r => {{
        if (tipo !== "ALL" && r.tipo_sugerido !== tipo) return false;
        if (flag === "DUP_SHA" && r.dup_sha_peers.length === 0) return false;
        if (flag === "DUP_MSGID" && r.dup_msgid_peers.length === 0) return false;
        if (flag === "AUTH" && !r.has_auth) return false;
        if (flag === "ATTACH" && r.adjuntos.length === 0) return false;
        if (flag === "SMIME" && !r.has_smime) return false;
        if (flag === "WARN" && !(r.parse_warnings.length > 0 || r.inicio_mbox_from)) return false;
        return matchesSearch(r, q);
      }});
    }}

    function appendTags(parent, r) {{
      if (r.dup_sha_peers.length > 0) parent.appendChild(el("span", {{ class: "tag dup", text: `DUP SHA (${{r.dup_sha_peers.join(", ")}})` }}));
      if (r.dup_msgid_peers.length > 0) parent.appendChild(el("span", {{ class: "tag logical", text: `DUP MSG-ID (${{r.dup_msgid_peers.join(", ")}})` }}));
      if (r.inicio_mbox_from) parent.appendChild(el("span", {{ class: "tag warn", text: "MBOX FROM" }}));
      if (r.parse_warnings.length > 0) parent.appendChild(el("span", {{ class: "tag warn", text: `AVISO (${{r.parse_warnings.length}})` }}));
      if (r.adjuntos.length > 0) parent.appendChild(el("span", {{ class: "tag", text: `Adj: ${{r.adjuntos.length}}` }}));
      if (r.has_smime) parent.appendChild(el("span", {{ class: "tag smime", text: "S/MIME" }}));
    }}

    function kvItem(label, val, mono = false, withCopy = false) {{
      const wrap = el("div");
      wrap.appendChild(el("span", {{ class: "k", text: label }}));
      const row = el("div");
      row.appendChild(el("span", {{ class: mono ? "mono" : "", text: val || "—" }}));
      if (withCopy && val) {{
        const btn = el("button", {{ class: "btn", type: "button", text: "Copiar" }});
        btn.style.marginLeft = "6px";
        btn.addEventListener("click", () => copyText(val, btn));
        row.appendChild(btn);
      }}
      wrap.appendChild(row);
      return wrap;
    }}

    {PRIVATE_JS}
    function buildDetailCell(r, colspan) {{
      const td = el("td", {{ colspan: String(colspan) }});
      td.appendChild(el("strong", {{ text: `Detalle completo — ${{r.ref}} (${{r.rel_path || "sin ruta"}})` }}));

      const grid = el("div", {{ class: "detail-grid" }});
      grid.style.marginTop = "8px";
      grid.appendChild(kvItem("SHA-256 EML", r.sha256, true, true));
      grid.appendChild(kvItem("Tamaño", fmtBytes(r.size_bytes), true));
      grid.appendChild(kvItem("Ruta relativa", r.rel_path, true));
      grid.appendChild(kvItem("Tipo sugerido", r.tipo_sugerido));
      grid.appendChild(kvItem("Fecha (UTC)", r.fecha_utc, true));
      grid.appendChild(kvItem("Remitente (From)", r.remitente));
      grid.appendChild(kvItem("Destinatario (To)", r.destinatario));
      grid.appendChild(kvItem("CC", r.cc));
      grid.appendChild(kvItem("Bcc", r.bcc));
      grid.appendChild(kvItem("Sender", r.sender));
      grid.appendChild(kvItem("Reply-To", r.reply_to));
      grid.appendChild(kvItem("Asunto (Subject)", r.asunto));
      grid.appendChild(kvItem("Message-ID", r.message_id, true));
      grid.appendChild(kvItem("Thread key", r.thread_key, true));
      grid.appendChild(kvItem("In-Reply-To", r.in_reply_to, true));
      grid.appendChild(kvItem("References", r.references.join(" "), true));
      grid.appendChild(kvItem("inicio_mbox_from", r.inicio_mbox_note, true));
      grid.appendChild(kvItem("Saltos Received", r.received_count !== null ? String(r.received_count) : "—", true));
      grid.appendChild(kvItem("Dominios DKIM", r.dkim_dominios.join(", "), true));
      td.appendChild(grid);
      appendDocument(td, r);

      if (r.spf_raw) {{
        td.appendChild(el("div", {{ class: "small", text: "SPF (spf_raw):" }}));
        td.appendChild(el("pre", {{ text: r.spf_raw }}));
      }}
      if (r.auth_results_raw) {{
        td.appendChild(el("div", {{ class: "small", text: "Authentication-Results (auth_results_raw):" }}));
        td.appendChild(el("pre", {{ text: r.auth_results_raw }}));
      }}

      if (r.adjuntos.length > 0) {{
        td.appendChild(el("h3", {{ text: `Adjuntos (${{r.adjuntos.length}})` }}));
        const at = el("table");
        const thead = el("thead");
        thead.appendChild(el("tr", {{}}, [
          el("th", {{ text: "Nombre" }}),
          el("th", {{ text: "MIME / Content-Type" }}),
          el("th", {{ text: "Tamaño" }}),
          el("th", {{ text: "SHA-256" }}),
        ]));
        at.appendChild(thead);
        const ab = el("tbody");
        for (const a of r.adjuntos) {{
          const shaTd = el("td");
          shaTd.appendChild(el("span", {{ class: "mono", text: a.sha256 || "—" }}));
          if (a.sha256) {{
            const cbtn = el("button", {{ class: "btn", type: "button", text: "Copiar" }});
            cbtn.style.marginLeft = "6px";
            cbtn.addEventListener("click", () => copyText(a.sha256, cbtn));
            shaTd.appendChild(cbtn);
          }}
          ab.appendChild(el("tr", {{}}, [
            el("td", {{ text: a.filename }}),
            el("td", {{ class: "mono", text: a.content_type || "—" }}),
            el("td", {{ class: "mono", text: fmtBytes(a.size_bytes) }}),
            shaTd,
          ]));
        }}
        at.appendChild(ab);
        td.appendChild(at);
      }}

      if (r.parse_warnings.length > 0) {{
        td.appendChild(el("h3", {{ text: "Avisos de parseo" }}));
        const ul = el("ul");
        for (const w of r.parse_warnings) ul.appendChild(el("li", {{ class: "mono", text: w }}));
        td.appendChild(ul);
      }}

      if (r.extra_fields && Object.keys(r.extra_fields).length > 0) {{
        const det = el("details");
        det.style.marginTop = "10px";
        det.appendChild(el("summary", {{ class: "small", text: `Campos de compatibilidad v1 (${{Object.keys(r.extra_fields).length}})` }}));
        det.appendChild(el("pre", {{ text: JSON.stringify(r.extra_fields, null, 2) }}));
        td.appendChild(det);
      }}

      return td;
    }}

    function renderTable(filtered) {{
      tbody.textContent = "";
      if (filtered.length === 0) {{
        const tr = el("tr");
        tr.appendChild(el("td", {{ colspan: "8", class: "small", text: "Ningún registro coincide con el filtro actual." }}));
        tbody.appendChild(tr);
        return;
      }}

      for (const r of filtered) {{
        const tr = el("tr");
        const refTd = el("td");
        refTd.appendChild(el("div", {{ class: "mono", text: r.ref }}));
        refTd.appendChild(el("div", {{ class: "small mono", title: r.sha256, text: r.sha256 ? r.sha256.slice(0, 10) + "…" : "—" }}));
        tr.appendChild(refTd);

        tr.appendChild(el("td", {{ class: "mono", text: r.fecha_utc || "—" }}));

        const tipoTd = el("td");
        const tipoClass = ["RESPUESTA_DECLARADA","POSIBLE_RESPUESTA"].includes(r.tipo_sugerido) ? "tag reply" : "tag";
        tipoTd.appendChild(el("span", {{ class: tipoClass, text: r.tipo_sugerido }}));
        tr.appendChild(tipoTd);

        const addrTd = el("td");
        addrTd.appendChild(el("div", {{}}, [el("strong", {{ text: "De: " }}), document.createTextNode(r.remitente || "—")]));
        addrTd.appendChild(el("div", {{}}, [el("strong", {{ text: "Para: " }}), document.createTextNode(r.destinatario || "—")]));
        if (r.cc) addrTd.appendChild(el("div", {{ class: "small", text: "CC: " + r.cc }}));
        if (r.bcc) addrTd.appendChild(el("div", {{ class: "small", text: "Bcc · " + r.bcc }}));
        tr.appendChild(addrTd);

        const subjTd = el("td");
        subjTd.appendChild(el("div", {{ text: r.asunto || "(sin asunto)" }}));
        const tagsWrap = el("div");
        appendTags(tagsWrap, r);
        if (tagsWrap.childNodes.length > 0) subjTd.appendChild(tagsWrap);
        tr.appendChild(subjTd);

        const authTd = el("td");
        const parts = [];
        if (r.received_count !== null) parts.push(`Received: ${{r.received_count}}`);
        if (r.dkim_dominios.length > 0) parts.push(`DKIM: ${{r.dkim_dominios.join(", ")}}`);
        if (r.spf_raw) parts.push("SPF: sí");
        if (r.auth_results_raw) parts.push("Auth-Results: sí");
        authTd.appendChild(el("div", {{ class: "small mono", text: parts.join(" · ") || "—" }}));
        tr.appendChild(authTd);

        const pathTd = el("td");
        pathTd.appendChild(el("div", {{ class: "mono", text: r.rel_path || "—" }}));
        if (r.size_bytes !== null) pathTd.appendChild(el("div", {{ class: "small mono", text: fmtBytes(r.size_bytes) }}));
        tr.appendChild(pathTd);

        const btnTd = el("td");
        const isOpen = expanded.has(r.index);
        const btn = el("button", {{ class: "btn", type: "button", text: isOpen ? "Ocultar" : "Ver" }});
        btn.addEventListener("click", () => {{
          if (expanded.has(r.index)) expanded.delete(r.index);
          else expanded.add(r.index);
          render();
        }});
        btnTd.appendChild(btn);
        tr.appendChild(btnTd);

        tbody.appendChild(tr);

        if (isOpen) {{
          const dtr = el("tr", {{ class: "detail-row" }});
          dtr.appendChild(buildDetailCell(r, 8));
          tbody.appendChild(dtr);
        }}
      }}
    }}

    function renderThreads(filtered) {{
      threadsView.textContent = "";
      if (filtered.length === 0) {{
        threadsView.appendChild(el("div", {{ class: "small", text: "Ningún hilo coincide con el filtro actual." }}));
        return;
      }}

      const groups = new Map();
      for (const r of filtered) {{
        const key = r.thread_key || (r.message_id_norm ? `msgid:${{r.message_id_norm}}` : `sin-hilo:${{r.ref}}`);
        if (!groups.has(key)) groups.set(key, []);
        groups.get(key).push(r);
      }}

      const ordered = Array.from(groups.entries()).sort((a, b) => {{
        if (b[1].length !== a[1].length) return b[1].length - a[1].length;
        const da = a[1].map(x => x.fecha_utc).sort().slice(-1)[0] || "";
        const db = b[1].map(x => x.fecha_utc).sort().slice(-1)[0] || "";
        return db.localeCompare(da);
      }});

      for (const [key, items] of ordered) {{
        items.sort((x, y) => (x.fecha_utc || "").localeCompare(y.fecha_utc || "") || x.ref.localeCompare(y.ref));
        const card = el("div", {{ class: "thread-card" }});
        const head = el("div", {{ class: "thread-head" }});
        const left = el("div");
        left.appendChild(el("strong", {{ text: items[0].asunto || "(sin asunto)" }}));
        left.appendChild(el("div", {{ class: "small mono", text: `thread_key: ${{key}}` }}));
        const right = el("div", {{ class: "badges" }});
        right.appendChild(el("span", {{ class: "badge neutral", text: `${{items.length}} mensaje(s)` }}));
        if (items.some(x => ["RESPUESTA_DECLARADA","POSIBLE_RESPUESTA"].includes(x.tipo_sugerido))) {{
          right.appendChild(el("span", {{ class: "badge ok", text: "Con respuesta" }}));
        }}
        head.appendChild(left);
        head.appendChild(right);
        card.appendChild(head);

        for (const r of items) {{
          const isReply = ["RESPUESTA_DECLARADA","POSIBLE_RESPUESTA"].includes(r.tipo_sugerido);
          const msg = el("div", {{ class: "thread-msg" + (isReply ? " is-reply" : "") }});
          const top = el("div");
          top.appendChild(el("span", {{ class: "mono", text: r.ref }}));
          top.appendChild(document.createTextNode(" · "));
          top.appendChild(el("span", {{ class: "mono small", text: r.fecha_utc || "sin fecha" }}));
          top.appendChild(document.createTextNode(" · "));
          top.appendChild(el("span", {{ class: isReply ? "tag reply" : "tag", text: r.tipo_sugerido }}));
          top.appendChild(document.createTextNode(" · "));
          top.appendChild(el("span", {{ class: "small mono", text: r.rel_path || "—" }}));
          msg.appendChild(top);

          const addr = el("div", {{ class: "small" }});
          addr.textContent = `De: ${{r.remitente || "—"}}  →  Para: ${{r.destinatario || "—"}}${{r.cc ? "  |  CC: " + r.cc : ""}}`;
          msg.appendChild(addr);

          if (r.in_reply_to || r.references.length > 0) {{
            const refs = el("div", {{ class: "small mono" }});
            refs.textContent = `${{r.in_reply_to ? "In-Reply-To: " + r.in_reply_to + "  " : ""}}${{r.references.length > 0 ? "References: " + r.references.length + " ref(s)" : ""}}`;
            msg.appendChild(refs);
          }}

          const tags = el("div");
          appendTags(tags, r);
          if (tags.childNodes.length > 0) msg.appendChild(tags);
          card.appendChild(msg);
        }}

        threadsView.appendChild(card);
      }}
    }}

    function render() {{
      const filtered = getFiltered();
      if (activeView === "table") {{
        rowCount.textContent = `${{filtered.length}} de ${{RECORDS.length}} EML`;
        renderTable(filtered);
      }} else {{
        const threadSet = new Set(
          filtered.map(r => r.thread_key || (r.message_id_norm ? `msgid:${{r.message_id_norm}}` : `sin-hilo:${{r.ref}}`))
        );
        rowCount.textContent = `${{threadSet.size}} hilos (${{filtered.length}} EML)`;
        renderThreads(filtered);
      }}
    }}

    qInput.addEventListener("input", render);
    tipoFilter.addEventListener("change", render);
    flagFilter.addEventListener("change", render);
    renderAnomalies();
    render();
  </script>
</body>
</html>
"""


def _save_report(args: argparse.Namespace, doc: str) -> None:
    target = Path(args.output)
    if target.suffix.lower() not in {".htm", ".html"}:
        raise ValueError("Se requiere una salida HTML.")
    inputs = [Path(p) for p in (args.csv, args.merkle, getattr(args, "manifest", None)) if p]
    root = Path(args.output_root) if args.output_root else target.absolute().parent
    fc.eml_output(target, doc.encode("utf-8"), inputs=inputs, overwrite=args.overwrite, root=root)
    print(f"OK: HTML {args.mode} generado en {target}")


def cmd_public(args: argparse.Namespace) -> int:
    merkle_bytes = fc.eml_bytes(Path(args.merkle))
    csv_bytes = fc.eml_bytes(Path(args.csv)) if args.csv is not None else None
    doc = render_public_html(merkle_bytes, csv_bytes)
    _save_report(args, doc)
    return 0


def cmd_private(args: argparse.Namespace) -> int:
    manifest_bytes = fc.eml_bytes(Path(args.manifest))
    manifest_data = preservation.strict_json(manifest_bytes)
    merkle_bytes = fc.eml_bytes(Path(args.merkle)) if args.merkle is not None else None
    csv_bytes = fc.eml_bytes(Path(args.csv)) if args.csv is not None else None
    raw_records = preservation.validate_private(manifest_data, merkle_bytes, csv_bytes)
    records = _private_records(manifest_data, raw_records)
    cross_checks = _build_private_cross_checks(manifest_data, records, merkle_bytes, csv_bytes)
    doc = render_private_html(manifest_data, hashlib.sha256(manifest_bytes).hexdigest(),
                              "records", cross_checks)
    _save_report(args, doc)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Genera informes HTML autocontenidos a partir de resultados EML de IceVeritas."
    )
    sub = parser.add_subparsers(dest="mode", required=True)

    p_pub = sub.add_parser("public", help="Generar HTML a partir del paquete público de Merkle.")
    p_pub.add_argument("--merkle", required=True, help="Ruta a eml_merkle_publico.json")
    p_pub.add_argument("--csv", help="Ruta opcional a eml_manifiesto_publico.csv")
    p_pub.add_argument("--output", required=True, help="Ruta del archivo HTML de salida")
    p_pub.add_argument("--overwrite", action="store_true", help="Permitir sobrescribir el HTML")
    p_pub.set_defaults(func=cmd_public)

    p_priv = sub.add_parser("private", help="Generar HTML privado a partir de eml_manifest_privado.json.")
    p_priv.add_argument("--manifest", required=True, help="Ruta a eml_manifest_privado.json")
    p_priv.add_argument("--merkle", help="Ruta opcional a eml_merkle_publico.json (cruce de integridad)")
    p_priv.add_argument("--csv", help="Ruta opcional a eml_manifiesto_publico.csv (verificación SHA-256)")
    p_priv.add_argument("--output", required=True, help="Ruta del archivo HTML de salida")
    p_priv.add_argument("--overwrite", action="store_true", help="Permitir sobrescribir el HTML")
    p_priv.set_defaults(func=cmd_private)

    for mode in (p_pub, p_priv):
        mode.add_argument("--output-root", help="Limitar --output a este directorio autorizado.")
    args = parser.parse_args()
    try:
        return args.func(args)
    except (OSError, RuntimeError, csv.Error, ValueError, KeyError, TypeError, AttributeError, IndexError, OverflowError) as exc:
        print(f"ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
