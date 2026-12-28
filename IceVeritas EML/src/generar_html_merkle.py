# SPDX-License-Identifier: AGPL-3.0-or-later
"""IceVeritas EML — Informe local y determinista de compromisos Merkle."""

__version__ = "1.0.0"

import argparse
from collections import defaultdict
import hashlib
from html import escape
import os
from pathlib import Path
import re
import sys

import forensic_core as fc
import merkle_tree as mt
import preservar_eml as pe


def digest(value):
    pe.require(isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value),
               "Se requiere un SHA-256 hexadecimal canónico.")
    return value


def public_model(doc, csv, expected):
    """Proyección cerrada. No se transfieren objetos de origen a la plantilla."""
    schema = doc["schema"]
    eml = schema == pe.SCHEMA_PUBLIC_MERKLE
    if eml:
        pe.validate_public(doc, csv)
        pe.require(re.fullmatch("[0-9]{8}T[0-9]{6}Z_[a-f0-9]{8}", doc["run_id"]), "Lote incorrecto.")
    elif schema == mt.SCHEMA_VERSION:
        pe.require(csv is None, "CSV solo disponible para EML.")
        mt.structure(doc)
    else:
        raise ValueError("Perfil desconocido.")
    root = digest(doc["merkle_root"])
    if expected is not None:
        pe.require(digest(expected.lower()) == root, "La raíz externa difiere.")
    rows = []
    groups = defaultdict(list)
    for i, leaf in enumerate(doc["entries"]):
        if eml:
            evidence = leaf["role"] == "EML"
            name = leaf["ref"] if evidence else "CSV público"
            if evidence:
                pe.require(re.fullmatch(r"EML-[0-9]{4,}", name), "Referencia fuera de la lista pública.")
            value = digest(leaf["sha256"])
        else:
            role = leaf["record_id"]
            evidence = role not in (mt.DOC, mt.HTML)
            name = {mt.DOC: "Manifiesto", mt.HTML: "HTML"}.get(role, f"Hoja {i}")
            value = digest(leaf["artifact_sha256"].lower())
        proof = [(step["position"], digest(step["hash"])) for step in leaf["merkle_proof"]]
        pe.require(pe.verify_single_proof(value, leaf["merkle_proof"], root), "Inclusión incorrecta.")
        rows.append((i, name, value, digest(leaf["leaf_hash"]), proof))
        if evidence:
            groups[value].append(name)
    return dict(schema=schema, root=root, batch=doc["run_id"] if eml else "Árbol " + root[:16],
                levels=[[digest(x) for x in level] for level in doc["tree_levels"]],
                groups=groups, rows=rows, csv=csv is not None, external=expected is not None)


STYLE = """
*{box-sizing:border-box}body{margin:0;background:#f1f5fa;color:#0B1030;font:15px/1.5 system-ui,sans-serif}
main{width:min(1160px,96%);margin:24px auto}header,section{padding:clamp(16px,3vw,34px);border-radius:14px;background:white;margin-bottom:16px}
header{background:#0B1030;color:white}header small{color:#A0F4FC;font-weight:700;letter-spacing:.13em}
h1{font-size:clamp(24px,4vw,36px);margin:14px 0 4px}h2{font-size:20px;margin:0 0 14px}
p{margin:8px 0}code{font:13px/1.55 Consolas,monospace;overflow-wrap:anywhere;user-select:all}
.root{display:block;color:#A0F4FC;font-size:clamp(15px,2vw,20px);padding-top:6px}
.meta{border-top:1px solid #435071;margin-top:22px;padding-top:16px}
.stats,.checks,.tools{display:flex;flex-wrap:wrap;gap:12px}.stats div,.checks div{flex:1 1 124px;background:#edf5fa;padding:14px;border-radius:8px}
.stats strong{display:block;font-size:26px}.checks div{flex-basis:185px}.checks b{display:block}
.ok{color:#006452}.off{color:#68541d}table{width:100%;border-collapse:collapse;table-layout:fixed}
td,th{text-align:left;padding:12px 8px;vertical-align:top;overflow-wrap:anywhere;border-bottom:1px solid #dce4ef}
th{background:#e8f3fa}th:first-child{width:18%}summary{cursor:pointer;font-weight:600;color:#17466d;padding:8px 0}
details{margin:6px 0}button,input,select{font:inherit;border:1px solid #acbfd2;padding:7px;border-radius:6px;background:white;color:#0B1030}
button{cursor:pointer;background:#0B1030;color:#A0F4FC}button.copy{font-size:12px;padding:3px 7px;margin:3px}
.tools{margin-bottom:14px}input{flex:1;min-width:120px}.tools[hidden]{display:none}
.path{background:#f3f7fb;padding:8px}footer{padding:4px 16px 24px;color:#40536a}
@media(max-width:700px){thead{display:none}tr,td{display:block}td{border:0;padding:5px}tr{border-bottom:1px solid #acbfd2;padding:10px 0}td:before{display:block;content:attr(data-label);font-weight:bold}}
@media print{body,main{background:white;margin:0;width:100%}header,section{padding:8px}header,.root,header small{background:white;color:black}
.tools,button{display:none!important}tr,.path,.stats{break-inside:avoid}code{font-size:9pt}h2,summary{break-after:avoid}
details::details-content{content-visibility:visible;display:block}}
"""

JS = """
const get=id=>document.getElementById(id), body=get('data'), rows=Array.from(body.rows);
get('tools').hidden=false;
function refresh(){
  const q=get('query').value.toLowerCase().trim(), key=get('order').value;
  let n=0;
  rows.sort((a,b)=>key==='index'?+a.dataset.index- +b.dataset.index:
    a.cells[+key].firstChild.textContent.localeCompare(b.cells[+key].firstChild.textContent));
  for(const row of rows){
    row.hidden=!row.dataset.search.includes(q)||(get('dup').checked&&row.dataset.dup!=='1');
    if(!row.hidden)n++;
    body.append(row);
  }
  get('count').textContent=n+' de '+rows.length;
}
get('tools').addEventListener('input',refresh);refresh();
for(const code of document.querySelectorAll('code')){
  if(!/^[a-f0-9]{64}$/.test(code.textContent))continue;
  const btn=document.createElement('button');btn.className='copy';btn.textContent='Copiar';
  btn.onclick=async()=>{
    try{await navigator.clipboard.writeText(code.textContent);btn.textContent='Copiado'}
    catch{const range=document.createRange();range.selectNodeContents(code);
      const sel=getSelection();sel.removeAllRanges();sel.addRange(range);btn.textContent='Ctrl+C'}
  };code.after(btn);
}
let closed=[];
window.onbeforeprint=()=>{closed=Array.from(document.querySelectorAll('details:not([open])'));closed.forEach(d=>d.open=true)};
window.onafterprint=()=>closed.forEach(d=>d.open=false);
"""


def code(value):
    return '<code>'+escape(value)+'</code>'


def render(model, detail):
    rows, levels, groups = model["rows"], model["levels"], model["groups"]
    count = sum(map(len, groups.values()))
    stats = [("Hojas", len(rows)), ("Evidencias", count), ("Huellas únicas", len(groups)),
             ("Copias adicionales", count-len(groups)), ("Profundidad", len(levels)-1)]
    checks = [("Estructura y raíz", "Coherentes"), ("Inclusión", f"{len(rows)} de {len(rows)} rutas válidas"),
              ("Correspondencia CSV", "Coincide" if model["csv"] else ""),
              ("Raíz externa", "Coincide" if model["external"] else "")]
    mode = "Detallado" if detail else "Básico"
    script = "'unsafe-inline'" if detail else "'none'"
    page = [f"""<!doctype html>
<html lang="es"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src {script}; base-uri 'none'; form-action 'none'">
<title>IceVeritas · Árbol de Merkle · {mode}</title><style>{STYLE}</style></head>
<body><main><header><small>ICEVERITAS &nbsp; / &nbsp; EML-03B &nbsp; / &nbsp; {mode.upper()}</small>
<h1>Árbol de Merkle</h1>Lote · {escape(model['batch'])} &nbsp; / &nbsp; {code(model['schema'])}
<div class="meta">Raíz Merkle · SHA-256<code class="root">{escape(model['root'])}</code></div></header>
<section><div class="stats">"""]
    for title, value in stats:
        page.append(f'<div><strong>{value}</strong>{title}</div>')
    page.append("""</div><p>Los recuentos de huellas y copias excluyen las hojas documentales.
Cada hoja aplica SHA-256 a 0x00 seguido de los 32 bytes de la huella.
Cada nodo aplica SHA-256 a 0x01 seguido de los hijos izquierdo y derecho.
En un nivel impar se repite el último nodo para formar la pareja.</p></section>
<section><h2>Comprobaciones</h2><div class="checks">""")
    for title, result in checks:
        status = "ok" if result else "off"
        page.append(f'<div><b>{title}</b><span class="{status}">{result or "Sin comprobar · entrada ausente"}</span></div>')
    page.append("""</div><p>Se examinaron compromisos criptográficos. No se abrieron los EML ni los archivos referenciados.
La inclusión no acredita autenticidad, autoría, fecha cierta, origen ni completitud del expediente.
La confianza en una raíz externa depende de su procedencia.</p></section>
<section><h2>Registro de hojas</h2>""")
    if detail:
        page.append("""<div class="tools" id="tools" hidden>
<input id="query" type="search" aria-label="Buscar" placeholder="Referencia, índice o huella">
<select id="order" aria-label="Ordenar por"><option value="index">Orden de inclusión</option>
<option value="0">Referencia</option><option value="1">SHA-256</option></select>
<label><input type="checkbox" id="dup"> Solo duplicados</label><output id="count"></output></div>""")
    page.append('<table><thead><tr><th>Referencia · índice</th><th>SHA-256 comprometido</th><th>Hash de hoja</th></tr></thead><tbody id="data">')
    for i, name, value, leaf, proof in rows:
        duplicate = int(len(groups.get(value, [])) > 1 and name in groups.get(value, []))
        attrs = ""
        if detail:
            query = escape(f"{name} {i} {value} {leaf}".lower())
            attrs = f' data-index="{i}" data-dup="{duplicate}" data-search="{query}"'
        page.append(f'<tr{attrs}><td data-label="Referencia"><b>{escape(name)}</b><br>#{i}</td>'
                    f'<td data-label="SHA-256">{code(value)}</td><td data-label="Hash de hoja">{code(leaf)}')
        if detail:
            page.append(f'<details><summary>Ruta de inclusión · {len(proof)} pasos</summary>')
            if not proof:
                page.append("Hoja única, coincide con la raíz.")
            pos = i
            for n, (side, h) in enumerate(proof):
                idx = min(pos ^ 1, len(levels[n])-1)
                label = "izquierda" if side == "left" else "derecha"
                note = " · repetido" if idx == pos else ""
                page.append(f'<p class="path">Nivel {n} · {label} #{idx}{note}<br>{code(h)}</p>')
                pos //= 2
            page.append("</details>")
        page.append("</td></tr>")
    page.append("</tbody></table></section>")
    if detail:
        page.append('<section><h2>Grupos de duplicados</h2>')
        if count == len(groups):
            page.append("Sin huellas repetidas entre evidencias.")
        for h, refs in groups.items():
            if len(refs) > 1:
                page.append(f'<p>{escape(" · ".join(refs))}<br>{code(h)}</p>')
        page.append('</section><section><h2>Niveles del árbol</h2>')
        for n, level in enumerate(levels):
            page.append(f'<details><summary>Nivel {n} · {len(level)} nodos</summary>')
            page.extend(f'<p>#{j} · {code(h)}</p>' for j, h in enumerate(level))
            page.append("</details>")
        page.append("</section>")
    page.append('<footer>IceVeritas · Informe local de verificación criptográfica</footer></main>')
    if detail:
        page.append('<script>'+JS+'</script>')
    page.append('</body></html>\n')
    return "\n".join(page).encode("utf-8")


def generate(merkle, output, csv=None, expected_root=None, view="basic"):
    doc = pe.strict_json(fc.eml_bytes(merkle))
    model = public_model(doc, fc.eml_bytes(csv) if csv is not None else None, expected_root)
    data = render(model, view == "detail")
    dest = fc.eml_path(output)
    pe.require(dest.suffix.lower() == ".html" and not dest.exists(), "Destino HTML no disponible.")
    dest.parent.mkdir(parents=True, exist_ok=True)
    receipt = fc.eml_path(dest.with_suffix(".html.sha256"))
    checksum = hashlib.sha256(data).hexdigest()
    with receipt.open("xb") as stream:
        identity = os.fstat(stream.fileno())
        try:
            stream.write((checksum+"\n").encode("ascii"))
            stream.flush()
            os.fsync(stream.fileno())
            fc.eml_output(dest, data, inputs=(merkle, csv))
        except Exception:
            stream.close()
            if os.path.samestat(identity, receipt.lstat()):
                receipt.unlink()
            raise
    return checksum


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        allow_abbrev=False
    )

    parser.add_argument(
        "--version",
        action="version",
        version=f"IceVeritas Merkle HTML {__version__}"
    )

    parser.add_argument("--merkle", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--csv", type=Path)
    parser.add_argument("--expected-root")
    parser.add_argument(
        "--view",
        choices=("basic", "detail"),
        default="basic"
    )

    try:
        print("SHA-256", generate(**vars(parser.parse_args())))
        return 0
    except Exception as exc:
        print(
            "Entrada rechazada o salida no disponible.",
            type(exc).__name__,
            file=sys.stderr
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())