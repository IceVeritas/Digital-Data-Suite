# SPDX-License-Identifier: AGPL-3.0-or-later
"""Perfil documental privado EML-02. Solo analiza bytes, sin abrir referencias."""
from __future__ import annotations

import base64
import codecs
import hashlib
import re
import sys
import unicodedata
from collections import defaultdict
from datetime import timezone
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime

SOFTWARE = "IceVeritas EML-02"
SCHEMA = "iceveritas.eml_preservation.private.v2"
EXTRACTION = "iceveritas.eml_mime.v2"
CRYPTO = "iceveritas.eml_merkle_public.v1"
VIEW = "iceveritas.eml_html.private.v2"
PROFILES = {"software": SOFTWARE, "extraction": EXTRACTION, "crypto": CRYPTO,
            "parser": "python.email " + sys.version.split()[0]}
ADDRESS = {"from", "sender", "reply-to", "to", "cc", "bcc"}
IDS = {"message-id", "in-reply-to", "references"}
SELECTED = ADDRESS | IDS | {"subject", "date", "received", "dkim-signature",
                            "authentication-results", "received-spf"}
BREAK = rb"(?:\r\n|\n|\r(?!\n))"
SEPARATOR = re.compile(BREAK + BREAK)
FIELDS = ["bcc_hdr", "sender_hdr", "reply_to_hdr", "to_completo", "cc_completo",
          "fecha_literal", "fecha_interpretada", "zona", "utc_documental",
          "estado_fecha", "estado_extraccion", "tipo_documental", "num_documentos",
          "num_inline", "num_firmas", "num_encapsulados", "hilo_inferido",
          "sha256_documentacion"]


def text(raw):
    return raw.decode("utf-8", errors="backslashreplace")


def boolean(value):
    if value is None or (isinstance(value, str) and not value.strip()):
        return None, "AUSENTE"
    if isinstance(value, bool):
        return value, "SI" if value else "NO"
    if type(value) in (str, int):
        token = str(value).strip().casefold()
        if token in {"si", "sí", "true", "1"}:
            return True, "SI"
        if token in {"no", "false", "0"}:
            return False, "NO"
        if token in {"unknown", "desconocido", "n/a", "?"}:
            return None, "DESCONOCIDO"
    return None, "INVALIDO"


def date_info(literal):
    info = dict(literal=literal, interpreted="", zone="", offset="", utc="", status="NOT_FOUND")
    if literal is None:
        return info
    raw = re.sub(r"[\r\n]+[ \t]*", " ", literal).strip()
    info["status"] = "PARSE_ERROR"
    zone = re.search(r"\d{1,2}:\d\d(?::\d\d)?\s*([+-]\d{4}|[A-Za-z]+)(?=\s|\(|$)", raw)
    if zone:
        info["zone"] = zone[1]
    elif re.search(r"\d:\d\d(?::\d\d)?\s*[+-]", raw):
        return info
    try:
        dt = parsedate_to_datetime(raw)
        if dt is None:
            return info
        token = info["zone"]
        if token.startswith(("+", "-")) and (int(token[1:3]) > 23 or int(token[3:]) >= 60):
            return info
        if not token or token == "-0000" or dt.utcoffset() is None:
            info.update(interpreted=dt.replace(tzinfo=None).isoformat(),
                        status="DATE_HEADER_WITHOUT_TIMEZONE")
        else:
            info.update(interpreted=dt.isoformat(), offset=dt.strftime("%z"),
                        utc=dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
                        status="EXTRACTED")
    except (ValueError, TypeError, OverflowError):
        pass
    return info


def identifiers(value):
    return re.findall(r"<[^<>\s]+>", value or "")


def id_key(value):
    local, sep, domain = value.strip("<>").rpartition("@")
    return local + sep + domain.lower() if sep else value.strip("<>")


def _header_blocks(raw):
    if raw.startswith((b"\r", b"\n")):
        return
    top = SEPARATOR.split(raw, maxsplit=1)[0]
    if top.startswith(b"From "):
        top = re.split(BREAK, top, maxsplit=1)[-1]
    for order, block in enumerate(re.split(BREAK + rb"(?![ \t])", top), 1):
        field, colon, content = block.partition(b":")
        if not colon or not re.fullmatch(rb"[!-9;-~]+", field):
            break
        name = field.decode("ascii").lower()
        if name in SELECTED:
            yield order, name, block, content


def headers(raw):
    result, issues = [], []
    for order, name, block, content in _header_blocks(raw):
        literal = text(content)
        entry = dict(position=order, name=name, literal=literal,
                     field_b64=base64.b64encode(block).decode("ascii"),
                     interpreted="", normalized="", defects=[])
        if name in ADDRESS:
            entry["addresses"] = []
        try:
            obj = BytesParser(policy=policy.default).parsebytes(block+b"\r\n\r\n", headersonly=True)[name]
            value = str(obj)
            entry["interpreted"] = value
            entry["normalized"] = unicodedata.normalize("NFC", value.strip())
            entry["defects"] = [type(d).__name__ for d in getattr(obj, "defects", ())]
            if name in ADDRESS:
                entry["addresses"] = [
                    dict(display=a.display_name, address=a.addr_spec,
                         normalized=a.username + "@" + a.domain.lower() if a.domain else a.addr_spec)
                    for a in obj.addresses]
        except (ValueError, TypeError, LookupError, AttributeError, RecursionError, IndexError, UnicodeError):
            entry["defects"].append("HEADER_PARSE_ERROR")
        if name in IDS:
            entry["ids"] = identifiers(literal)
            if not entry["ids"] or (name == "message-id" and len(entry["ids"]) != 1):
                entry["defects"].append("ID_INVALIDO")
        if name == "date":
            entry["date"] = date_info(literal)
            if entry["date"]["status"] != "EXTRACTED":
                entry["defects"].append(entry["date"]["status"])
        issues.extend(f"{order} {name} · {d}" for d in entry["defects"])
        result.append(entry)
    dates = [e["date"] for e in result if e["name"] == "date"]
    primary = dates[0] if len(dates) == 1 else date_info(None)
    if not dates:
        issues.append("DATE_NOT_FOUND")
    if len(dates) > 1:
        primary["status"] = "MULTIPLE_DATES"
        issues.append("MULTIPLE_DATES")
    for field in sorted(ADDRESS | {"subject", "message-id", "in-reply-to", "references"}):
        if sum(e["name"] == field for e in result) > 1:
            issues.append("CABECERA_REPETIDA " + field)
    return dict(headers=result, date=primary, issues=issues)


def values(doc, name):
    return [h["interpreted"] or h["literal"].strip() for h in doc["headers"] if h["name"] == name]


def ids(doc, name):
    return [token for h in doc["headers"] if h["name"] == name for token in h.get("ids", [])]


def classify(subject, replies, refs):
    if re.match(r"(?i)^\s*(?:fw|fwd|rv|wg|tr)\s*:", subject):
        return "POSIBLE_REENVIO", "Prefijo de asunto"
    if replies:
        return "RESPUESTA_DECLARADA", "In-Reply-To"
    if refs:
        return "POSIBLE_RESPUESTA", "References"
    if re.match(r"(?i)^\s*(?:re|aw)\s*:", subject):
        return "POSIBLE_RESPUESTA", "Prefijo de asunto"
    return "SIN_RELACION_DECLARADA", "Sin indicadores"


def _body(raw):
    if raw is None:
        return None
    if raw.startswith((b"\n", b"\r")):
        return re.split(BREAK, raw, maxsplit=1)[-1]
    pieces = SEPARATOR.split(raw, maxsplit=1)
    return pieces[1] if len(pieces) == 2 else None


def _part_sources(raw, boundary):
    """Recuperar el origen de los contenedores sin reserializar el mensaje."""
    if raw is None or not boundary:
        return []
    body = _body(raw)
    if body is None:
        return []
    marker = re.compile(rb"(?:\A|" + BREAK + rb")--" + re.escape(boundary.encode("ascii"))
                        + rb"(--)?[ \t]*(?=" + BREAK + rb"|\Z)")
    start, parts = None, []
    for match in marker.finditer(body):
        if start is not None:
            parts.append(body[start:match.start()])
        if match[1]:
            return parts
        start = re.compile(BREAK).match(body, match.end())
        start = start.end() if start else len(body)
    if start is not None:
        parts.append(body[start:])
    return parts


def _kind(ct, disp, filename, cid, smime, related):
    subtype = ct.split("/")[-1].removeprefix("x-")
    if ct == "message/rfc822":
        return "mensaje_eml"
    if subtype == "pkcs7-signature" or (subtype == "pkcs7-mime" and smime == "signed-data"):
        return "firma_pkcs7"
    if subtype == "pkcs7-mime":
        return "estructura_smime"
    if ct.startswith("multipart/"):
        return "contenedor"
    if disp == "attachment":
        return "documento"
    if (disp == "inline" or cid or related) and (filename or not ct.startswith("text/") or related):
        return "inline"
    if filename:
        return "documento"
    return {"text/plain": "texto", "text/html": "html"}.get(ct, "otro")


def mime_parts(raw):
    parts = []

    def visit(msg, source, pos, related=False):
        item = dict(path=pos, filename="", content_type="", disposition="", content_id="",
                    transfer="", charset="", kind="otro", smime_type="", size_bytes=None,
                    sha256=None, issues=[])
        parts.append(item)
        try:
            if pos.count(".") > 48:
                item["issues"].append("PROFUNDIDAD_EXCEDIDA")
                return
            ct = msg.get_content_type().lower()
            disp = msg.get_content_disposition() or ""
            filename = msg.get_filename() or ""
            cid = str(msg.get("Content-ID", ""))
            cte = str(msg.get("Content-Transfer-Encoding", "")).lower().strip()
            smime = str(msg.get_param("smime-type") or "").lower()
            charset = msg.get_content_charset() or ""
            kind = _kind(ct, disp, filename, cid, smime, related)
            if ct == "multipart/signed" and "pkcs7-signature" in str(msg.get_param("protocol")).lower():
                kind = "estructura_smime"
            item.update(filename=filename, content_type=ct, disposition=disp, content_id=cid,
                        transfer=cte, charset=charset, kind=kind, smime_type=smime)
            if ct.startswith("multipart/") and msg.is_multipart():
                sources = _part_sources(source, msg.get_boundary())
                children = msg.get_payload()
                if len(sources) != len(children):
                    item["issues"].append("ORIGEN_PARTES_NO_ALINEADO")
                    sources = [None] * len(children)
                main = 1
                if ct == "multipart/related" and msg.get_param("start"):
                    matches = [i for i, child in enumerate(children, 1)
                               if str(child.get("Content-ID", "")) == msg.get_param("start")]
                    if len(matches) == 1:
                        main = matches[0]
                    else:
                        item["issues"].append("RAIZ_RELATED_AMBIGUA")
                for i, child in enumerate(children, 1):
                    visit(child, sources[i-1], f"{pos}.{i}", ct == "multipart/related" and i != main)
                return
            if cte not in ("", "7bit", "8bit", "binary", "quoted-printable", "base64"):
                item["issues"].append("TRANSFERENCIA_DESCONOCIDA")
                return
            if kind == "mensaje_eml":
                data = _body(source)
                if data is not None and cte == "base64":
                    data = base64.b64decode(b"".join(data.split()), validate=True)
                elif data is not None and cte == "quoted-printable":
                    import quopri
                    data = quopri.decodestring(data)
            else:
                data = msg.get_payload(decode=True)
            if not isinstance(data, bytes):
                item["issues"].append("CONTENIDO_NO_DECODIFICADO")
                return
            if any(type(x).__name__.startswith("InvalidBase64") for x in msg.defects):
                item["issues"].append("BASE64_INCOMPLETO")
                return
            item.update(size_bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
            if kind == "mensaje_eml":
                nested = BytesParser(policy=policy.default).parsebytes(data)
                visit(nested, data, pos + ".1")
            if charset and ct.startswith("text/"):
                try:
                    codecs.lookup(charset)
                    data.decode(charset)
                except (LookupError, UnicodeError, ValueError):
                    item["issues"].append("CHARSET_DESCONOCIDO_O_INVALIDO")
        except (LookupError, ValueError, UnicodeError, TypeError, AttributeError, IndexError, RecursionError) as exc:
            item["issues"].append("MIME_" + type(exc).__name__)
        finally:
            item["issues"].extend(type(d).__name__ for d in msg.defects)

    try:
        visit(BytesParser(policy=policy.default).parsebytes(raw), raw, "1")
    except (ValueError, TypeError, LookupError, RecursionError, UnicodeError) as exc:
        return [], ["MIME_" + type(exc).__name__]
    return parts, [f"{p['path']} · {issue}" for p in parts for issue in p["issues"]]


def extract(raw):
    doc = headers(raw)
    doc["parts"], defects = mime_parts(raw)
    doc["issues"].extend(defects)
    if not doc["parts"]:
        doc["issues"].append("SIN_PARTES_MIME")
    doc["status"] = "PARCIAL" if doc["issues"] else "COMPLETA"
    doc["mbox"] = raw.startswith(b"From ")
    return doc



def legacy(row):
    """Adaptador de solo lectura. Nunca inventar Bcc, cabeceras ni bytes perdidos."""
    return dict(message_ids=identifiers(row["message_id"]),
                parents=identifiers(row["in_reply_to"]), references=identifiers(row["references"]),
                subject=row["subject"])


def relationship_input(doc):
    return dict(message_ids=ids(doc, "message-id"), parents=ids(doc, "in-reply-to"),
                references=ids(doc, "references"), subject=next(iter(values(doc, "subject")), ""))


def relationships(rows, entries):
    """Grafos de declaraciones y agrupación inferida sin utilizar el asunto como enlace."""
    by_id, by_sha = defaultdict(list), defaultdict(list)
    hashes = {r["ref"]: r["sha256"] for r in rows}
    for ref, sha in hashes.items():
        by_sha[sha].append(ref)
        for key in dict.fromkeys(map(id_key, entries[ref]["message_ids"])):
            by_id[key].append(ref)
    edges = defaultdict(set)
    parent = {ref: ref for ref in hashes}

    def find(x):
        while x != parent[x]:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def join(x, y):
        a, b = find(x), find(y)
        parent[max(a, b)] = min(a, b)

    result = {}
    for ref, sha in hashes.items():
        item = entries[ref]
        duplicates = by_sha[sha]
        join(ref, duplicates[0])
        peers = {x for token in item["message_ids"] for x in by_id[id_key(token)] if hashes[x] != sha}
        kind, reason = classify(item["subject"], item["parents"], item["references"])
        rel = dict(kind=kind, basis=reason, links=[], cycle=False, message_ids=item["message_ids"],
                   same_id_other_content=sorted(peers), exact_copies=[x for x in duplicates if x != ref],
                   ambiguous=len(item["message_ids"]) > 1 or bool(peers))
        for field, names in (("In-Reply-To", item["parents"]), ("References", item["references"])):
            multiple = field == "In-Reply-To" and len(set(map(id_key, names))) > 1
            rel["ambiguous"] |= multiple
            for token in names:
                targets = by_id.get(id_key(token), [])
                uncertain = len({hashes[t] for t in targets}) > 1 or any(
                    len(entries[t]["message_ids"]) != 1 for t in targets)
                status = "EXTERNO" if not targets else "AMBIGUO" if uncertain else "LOCAL"
                rel["links"].append(dict(header=field, token=token, targets=targets, status=status))
                rel["ambiguous"] |= uncertain
                if status == "LOCAL":
                    for target in targets:
                        edges[ref].add(target)
                        if not multiple:
                            join(ref, target)
        result[ref] = rel

    # Solo se etiquetan los nodos que regresan a sí mismos por enlaces resueltos.
    for ref, rel in result.items():
        rel["thread"] = "GRUPO-" + find(ref)
        pending = list(edges[ref])
        visited = set()
        while pending:
            node = pending.pop()
            if node == ref:
                rel["cycle"] = True
                break
            if node not in visited:
                visited.add(node)
                pending.extend(edges[node] - visited)
    return result


def link_documents(rows, docs):
    links = relationships(rows, {ref: relationship_input(doc) for ref, doc in docs.items()})
    for ref, doc in docs.items():
        doc["relations"] = links[ref]


def private_columns(doc):
    import json
    d, rel = doc["date"], doc["relations"]
    counts = [sum(p["kind"] == kind for p in doc["parts"])
              for kind in ("documento", "inline", "firma_pkcs7", "mensaje_eml")]
    serialized = json.dumps(doc, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    cols = [" | ".join(values(doc, key)) for key in ("bcc", "sender", "reply-to", "to", "cc")]
    cols.extend([d["literal"] or "", d["interpreted"], d["zone"], d["utc"], d["status"],
                 doc["status"], rel["kind"], *counts, rel["thread"],
                 hashlib.sha256(serialized.encode("ascii")).hexdigest()])
    return dict(zip(FIELDS, cols, strict=True))

def validate_document(d):
    """Comprobación de estructura antes de mostrar. verify_run coteja también los EML."""
    def check(condition):
        if not condition:
            raise ValueError("Estructura documental v2 incoherente.")

    def texts(items):
        return isinstance(items, list) and all(isinstance(s, str) for s in items)

    check(texts(d["issues"]))
    position = 0
    dates = []
    for h in d["headers"]:
        check(isinstance(h, dict) and h.get("name") in SELECTED)
        name = h["name"]
        required = {"position", "name", "literal", "field_b64", "interpreted", "normalized", "defects"}
        if name in ADDRESS:
            required.add("addresses")
        if name in IDS:
            required.add("ids")
        if name == "date":
            required.add("date")
        check(set(h) == required and type(h["position"]) is int and h["position"] > position
              and texts(h["defects"]) and all(isinstance(h[k], str)
              for k in ("literal", "field_b64", "interpreted", "normalized")))
        position = h["position"]
        field, colon, content = base64.b64decode(h["field_b64"], validate=True).partition(b":")
        check(colon and field.lower() == name.encode() and text(content) == h["literal"])
        if name in IDS:
            check(h["ids"] == identifiers(h["literal"]))
        if name in ADDRESS:
            check(isinstance(h["addresses"], list) and all(isinstance(a, dict)
                  and set(a) == {"display", "address", "normalized"}
                  and all(isinstance(v, str) for v in a.values()) for a in h["addresses"]))
        if name == "date":
            dates.append(h["date"])
            check(isinstance(h["date"], dict) and set(h["date"]) == set(date_info(None))
                  and all(isinstance(v, str) for v in h["date"].values())
                  and h["date"]["literal"] == h["literal"])
    expected = dates[0] if len(dates) == 1 else date_info(None)
    if len(dates) > 1:
        expected["status"] = "MULTIPLE_DATES"
    check(d["date"] == expected)
    paths = set()
    fields = {"path", "filename", "content_type", "disposition", "content_id",
              "transfer", "charset", "kind", "smime_type"}
    check(d["parts"] or d["issues"])
    for p in d["parts"]:
        check(isinstance(p, dict) and set(p) == fields | {"size_bytes", "sha256", "issues"}
              and all(isinstance(p[k], str) for k in fields) and texts(p["issues"]))
        path = p["path"]
        check(path not in paths and re.fullmatch(r"1(?:\.[1-9]\d*)*", path)
              and (path == "1" or path.rpartition(".")[0] in paths))
        paths.add(path)
        check(p["kind"] in {"texto", "html", "documento", "inline", "firma_pkcs7",
                            "estructura_smime", "mensaje_eml", "contenedor", "otro"})
        if p["size_bytes"] is None:
            check(p["sha256"] is None and (p["issues"] or p["kind"] in {"contenedor", "estructura_smime"}))
        else:
            check(type(p["size_bytes"]) is int and p["size_bytes"] >= 0
                  and isinstance(p["sha256"], str) and re.fullmatch("[0-9a-f]{64}", p["sha256"]))


def check_bcc_refs(documents, refs):
    """Bloquear coincidencias literales identificables en referencias aportadas."""
    refs = {ref.casefold() for ref in refs}
    for doc in documents:
        for h in doc["headers"]:
            if h["name"] != "bcc":
                continue
            for addr in h["addresses"]:
                local, _, domain = addr["address"].rpartition("@")
                for token in (local, domain, addr["display"]):
                    if token and token.casefold() in refs:
                        raise ValueError("BLOQUEO_PRIVACIDAD. Referencia coincidente con un dato Bcc.")
