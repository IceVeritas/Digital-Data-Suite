"""Regresión EML-01. Solo usa una colección sintética temporal, sin red."""
import contextlib
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

PHASE = Path(__file__).resolve().parents[1]
DEV = PHASE / "src"
# Solo para producir los controles históricos. La versión bajo prueba es DEV.
BASE = PHASE / "tests" / "fixtures" / "prototype"
sys.path.insert(0, str(DEV))
import forensic_core as fc
import generar_html_eml as html
import inventariar_eml as inv
import preservar_eml as pe

PRIVATE = Path("01_privado")
PUBLIC = Path("02_publico")
MAN = PRIVATE / "eml_manifest_privado.json"
LOG = PRIVATE / "eml_custody_log.jsonl"
INV = PRIVATE / "eml_inventario_privado.csv"
TXT = PRIVATE / "eml_manifest_sha256.txt"
CSV = PUBLIC / "eml_manifiesto_publico.csv"
MERKLE = PUBLIC / "eml_merkle_publico.json"
ORIG = PRIVATE / "originals"
SENTINEL = b"Informe anterior: conservar bytes"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def write(path, obj):
    path.write_bytes(encode(obj) + b"\n")


def snapshot(folder):
    return {f.relative_to(folder): (sha(f.read_bytes()), f.stat().st_mtime_ns)
            for f in folder.rglob("*") if f.is_file()}


def sample(folder):
    folder.mkdir()
    for i in range(1, 11):
        lines = [
            "From: Nombre Privado <privado@dominio.example>",
            "To: INFO@dominio.example, persona@dominio.example",
            "Date: Tue, 03 Feb 2026 10:25:00 +0100",
            f"Message-ID: <m{i}@dominio.example>",
            f"Subject: RESERVADO-{i}",
        ]
        body = "Contenido sintético"
        if i == 1:
            lines += ["Cc: Office@dominio.example", "Bcc: oculto@personal.example"]
        if i == 2:
            lines += ["In-Reply-To: <m1@dominio.example>", "References: <m1@dominio.example>"]
            lines[2] = "Date: Tue, 03 Feb 2026 04:25:00 -0500"
        if i == 3:
            lines += ["MIME-Version: 1.0", "Content-Type: multipart/mixed; boundary=parte"]
            body = ('--parte\r\nContent-Type: text/html\r\n\r\n<b>PRIVADO</b>\r\n--parte\r\n'
                    'Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n'
                    'Content-Disposition: attachment; filename="dato.txt"\r\n\r\nQUJD\r\n--parte--')
        if i == 5:
            lines += ["DKIM-Signature: v=1; d=dominio.example; b=TEST"]
        if i == 6:
            lines.pop(2)
        if i == 7:
            lines[2] = "Date: fecha desconocida"
        if i == 8:
            lines[3] = "Message-ID: <m2@dominio.example>"
        if i == 9:
            lines.append("Content-Type: multipart/mixed; boundary=no_existe")
        raw = ("\r\n".join(lines) + "\r\n\r\n" + body + "\r\n").encode()
        if i == 4:
            raw = (folder / "02.eml").read_bytes()
        (folder / (f"{i:02}." + ("EML" if i == 10 else "eml"))).write_bytes(raw)


def invoke(source, script, *args):
    return subprocess.run([sys.executable, "-B", "-X", "utf8", source / script, *args],
                          capture_output=True, encoding="utf-8", timeout=40)


def csv_bytes(rows):
    buffer = io.StringIO(newline="")
    csv.writer(buffer, lineterminator="\n").writerows(rows)
    return buffer.getvalue().encode()


def csv_table(path):
    return list(csv.reader(io.StringIO(path.read_bytes().decode(), newline="")))


def independent_tree(pairs, csv_digest):
    """Referencia independiente, sin llamar a las funciones de construcción auditadas."""
    leaves = [{"ref": ref, "role": "EML", "sha256": digest} for ref, digest in sorted(pairs)]
    leaves.append(dict(ref="__PUBLIC_MANIFEST_CSV__", role="MANIFEST_CSV", sha256=csv_digest))
    levels = [[sha(b"\x00" + bytes.fromhex(x["sha256"])) for x in leaves]]
    while len(levels[-1]) > 1:
        layer = levels[-1]
        levels.append([sha(b"\x01" + bytes.fromhex(layer[i] + layer[min(i+1, len(layer)-1)]))
                       for i in range(0, len(layer), 2)])
    for i, leaf in enumerate(leaves):
        proof = []
        leaf.update(leaf_index=i, leaf_hash=levels[0][i], merkle_proof=proof)
        for layer in levels[:-1]:
            proof.append(dict(position="left" if i % 2 else "right",
                              hash=layer[min(i ^ 1, len(layer)-1)]))
            i //= 2
    return dict(merkle_root=levels[-1][0], tree_levels=levels, entries=leaves,
                leaf_count=len(leaves), tree_depth=len(levels)-1, public_manifest_csv_sha256=csv_digest)


def rechain(events):
    prev = "0"*64
    lines = []
    for i, event in enumerate(events, 1):
        event.pop("event_sha256", None)
        event.update(seq=i, prev_event_sha256=prev)
        prev = sha(encode(event))
        event["event_sha256"] = prev
        lines.append(encode(event))
    return b"\n".join(lines) + b"\n"


def command(entry, args):
    with patch.object(sys, "argv", ["eml", *map(str, args)]), \
            contextlib.redirect_stderr(io.StringIO()) as err, contextlib.redirect_stdout(io.StringIO()):
        code = entry()
    return code, err.getvalue()


class Phase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory(prefix="eml01_")
        cls.addClassCleanup(temp.cleanup)
        cls.work = Path(temp.name).resolve()
        cls.src = cls.work / "src"
        sample(cls.src)
        cls.originals = snapshot(cls.src)
        for src, name in [(BASE, "old"), (DEV, "new")]:
            target = cls.work / name
            result = invoke(src, "preservar_eml.py", "preserve", "--input", cls.src, "--output", target)
            if result.returncode:
                raise RuntimeError(result.stderr)
            setattr(cls, name, next(target.glob("eml_run_*")))
        cls.before = snapshot(cls.old)
        cls.new_before = snapshot(cls.new)

    @classmethod
    def tearDownClass(cls):
        if (snapshot(cls.src) != cls.originals or snapshot(cls.old) != cls.before
                or snapshot(cls.new) != cls.new_before):
            raise AssertionError("Cambios en entradas sintéticas de referencia.")

    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=self.work)
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.run_dir = self.tmp / "copy"
        shutil.copytree(self.old, self.run_dir)
        self.output = self.tmp / "informe.html"

    def verify(self, folder=None, ok=False):
        code, error = command(pe.main, ["verify", "--run-dir", folder or self.run_dir])
        self.assertEqual(code, 0 if ok else 1, error)
        return error

    def public(self, ok=False, extra=(), no_csv=False, target=None):
        args = ["public", "--merkle", self.run_dir / MERKLE, "--output", target or self.output]
        if not no_csv:
            args += ["--csv", self.run_dir / CSV]
        code, error = command(html.main, [*args, *extra])
        self.assertEqual(code, 0 if ok else 1, error)

    def rejected(self):
        self.public()
        self.assertFalse(self.output.exists())
        self.output.write_bytes(SENTINEL)
        self.public(extra=["--overwrite"])
        self.assertEqual(self.output.read_bytes(), SENTINEL)
        self.output.unlink()
        self.assertFalse(list(self.tmp.glob(".eml-*.tmp")))

    def recsv(self, table):
        """Mantener la huella y el árbol coherentes para aislar la validación del CSV."""
        data = csv_bytes(table)
        (self.run_dir / CSV).write_bytes(data)
        mk = read(self.old / MERKLE)
        pairs = [(r["ref"], r["sha256"]) for r in mk["entries"][:-1]]
        mk.update(independent_tree(pairs, sha(data)))
        write(self.run_dir / MERKLE, mk)

    def test_base_y_desarrollo(self):
        self.verify(self.old, ok=True)
        self.verify(self.new, ok=True)
        a, b = read(self.old / MERKLE), read(self.new / MERKLE)
        self.assertEqual((self.old / CSV).read_bytes(), (self.new / CSV).read_bytes())
        pairs = [(f.stem, sha(f.read_bytes())) for f in (self.old / ORIG).glob("*.eml")]
        oracle = independent_tree(pairs, sha((self.old / CSV).read_bytes()))
        self.assertEqual([len(x) for x in oracle["tree_levels"]], [11, 6, 3, 2, 1])
        for k, expected in oracle.items():
            self.assertEqual(a[k], expected)
            self.assertEqual(b[k], expected)
        self.assertEqual(read(self.new / MAN)["unique_sha256"], 9)
        self.assertEqual(read(self.old / MAN)["records"], read(self.new / MAN)["records"])
        print("Raíz sintética base = desarrollo = cálculo independiente", oracle["merkle_root"])
        print("SHA-256 CSV público sintético", oracle["public_manifest_csv_sha256"])

    def test_base_reproduce_C1_y_C2(self):
        r = invoke(BASE, "generar_html_eml.py", "public", "--merkle", self.run_dir / MERKLE,
                   "--csv", self.run_dir / INV, "--output", self.output)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(b"privado@dominio.example", self.output.read_bytes())
        self.output.unlink()
        (self.run_dir / LOG).write_bytes(b"")
        self.assertEqual(invoke(BASE, "preservar_eml.py", "verify", "--run-dir", self.run_dir).returncode, 0)
        self.verify()
        (self.run_dir / CSV).write_bytes((self.run_dir / INV).read_bytes())
        self.rejected()

    def test_html_valido_con_y_sin_csv(self):
        self.public(ok=True)
        data = self.output.read_bytes()
        for marker in (b"privado@", b"RESERVADO", b"oculto@", b"dominio.example", b"dato.txt"):
            self.assertNotIn(marker, data)
        self.assertIn(b"tamano_bytes", data)
        self.public()
        self.assertEqual(self.output.read_bytes(), data)
        self.public(ok=True, extra=["--overwrite"], no_csv=True)
        self.assertNotIn(b"tamano_bytes", self.output.read_bytes())

    def test_private_cruces(self):
        args = ["private", "--manifest", self.run_dir / MAN, "--output", self.output,
                "--merkle", self.run_dir / MERKLE, "--csv", self.run_dir / CSV]
        code, err = command(html.main, args)
        self.assertEqual(code, 0, err)
        old = self.output.read_bytes()
        (self.run_dir / CSV).write_bytes((self.run_dir / INV).read_bytes())
        self.assertEqual(command(html.main, args + ["--overwrite"])[0], 1)
        self.assertEqual(old, self.output.read_bytes())

    def test_mapa_orden_distinto_y_arbol_par(self):
        refmap = self.tmp / "map.csv"
        refmap.write_bytes(b"ruta_relativa;ref\n01.eml;ZZ-1\n02.eml;AA-1\n")
        src = self.tmp / "subset"
        src.mkdir()
        for i in (1, 2, 3):
            shutil.copyfile(self.src / f"{i:02}.eml", src / f"{i:02}.eml")
        args = ["preserve", "--input", src, "--output", self.tmp / "b", "--ref-map", refmap]
        self.assertEqual(command(pe.main, args)[0], 0)
        run = next((self.tmp / "b").glob("eml_run_*"))
        self.verify(run, ok=True)
        self.assertEqual(read(run / MERKLE)["leaf_count"], 4)

    def test_inventario_exclusivo(self):
        src = self.tmp / "input"
        shutil.copytree(self.src, src)
        dest = src / "Consultas_Iniciales_borrador.csv"
        self.assertEqual(command(inv.main, ["--input", src])[0], 0)
        old = dest.read_bytes()
        self.assertTrue(old.startswith(b"\xef\xbb\xbf"))
        rows = list(csv.DictReader(io.StringIO(old.decode("utf-8-sig")), delimiter=";"))
        self.assertEqual(len(rows), 10)
        for row in rows:
            self.assertEqual(row["SHA256"], sha((self.tmp / row["Ruta_EML"]).read_bytes()))
        self.assertEqual(command(inv.main, ["--input", src])[0], 1)
        self.assertEqual(old, dest.read_bytes())

    def test_preservacion_interrumpida(self):
        target = self.tmp / "salida"
        with patch.object(pe, "write_csv", side_effect=OSError("interrumpido")):
            code, _ = command(pe.main, ["preserve", "--input", self.src, "--output", target])
        self.assertEqual(code, 1)
        self.assertFalse(list(target.glob("eml_run_*")))
        self.verify(next(target.glob(".incompleto_*")))

    def test_descartar_salida_si_falla_autocontrol(self):
        target = self.tmp / "salida"
        with patch.object(pe, "verify_run", side_effect=ValueError("inconsistencia")):
            code, _ = command(pe.main, ["preserve", "--input", self.src, "--output", target])
        self.assertEqual(code, 1)
        self.assertFalse(list(target.glob("eml_run_*")))

    def test_mapa_sin_registros(self):
        refmap = self.tmp / "map.csv"
        refmap.write_bytes(b"ruta_relativa;ref")
        target = self.tmp / "salida"
        args = ["preserve", "--input", self.src, "--output", target, "--ref-map", refmap]
        self.assertEqual(command(pe.main, args)[0], 1)
        self.assertFalse(target.exists())

    def test_referencia_mapa_duplicada(self):
        refmap = self.tmp / "map.csv"
        refmap.write_bytes(b"ruta_relativa;ref\n01.eml;Prueba\n02.eml;prueba\n")
        target = self.tmp / "salida"
        args = ["preserve", "--input", self.src, "--output", target, "--ref-map", refmap]
        self.assertEqual(command(pe.main, args)[0], 1)
        self.assertFalse(list(target.glob("eml_run_*")))

    def test_publicacion_subdirectorio_autorizado(self):
        dest = self.tmp / "salida" / "sub" / "informe.html"
        self.public(ok=True, target=dest, extra=["--output-root", self.tmp / "salida"])
        self.assertTrue(dest.is_file())

    def test_datos_privados_por_cli_real(self):
        r = invoke(DEV, "generar_html_eml.py", "public", "--merkle", self.run_dir / MERKLE,
                   "--csv", self.run_dir / INV, "--output", self.output, "--overwrite")
        self.assertEqual(r.returncode, 1)
        self.assertFalse(self.output.exists())
        self.assertNotIn("privado@", r.stderr)

    def test_cabeceras_duplicadas_en_jsonl(self):
        log = self.run_dir / LOG
        log.write_bytes(b'{"seq":1,' + log.read_bytes()[1:])
        self.assertIn("Clave JSON", self.verify())

    def test_verificar_multiplicidad_con_hash_repetido(self):
        m = read(self.old / MERKLE)
        pairs = [(r["ref"], r["sha256"]) for r in m["entries"][:-1]]
        # Mantener el conjunto de hashes, cambiando la referencia de una de las copias.
        pairs[3] = ("ZZ-4", pairs[3][1])
        m.update(independent_tree(pairs, m["public_manifest_csv_sha256"]))
        write(self.run_dir / MERKLE, m)
        self.sync_headers()
        self.rejected()
        self.assertIn("CSV no corresponde", self.verify())

    def test_custodia_rechazo_en_cli_real(self):
        log = self.run_dir / LOG
        log.write_bytes(b"".join(log.read_bytes().splitlines(keepends=True)[:-1]))
        r = invoke(DEV, "preservar_eml.py", "verify", "--run-dir", self.run_dir)
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("[VALID]", r.stdout)

    def test_hash_csv_distinto(self):
        path = self.run_dir / CSV
        path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
        self.rejected()
        self.verify()

    def test_json_duplicado(self):
        path = self.run_dir / MERKLE
        path.write_bytes(b'{"leaf_count":11,' + path.read_bytes()[1:])
        self.rejected()
        self.verify()

    def test_csv_privado_con_huella_coherente(self):
        self.recsv(csv_table(self.old / INV))
        self.rejected()

    def test_csv_discrepancia_tipo_valido(self):
        tab = csv_table(self.old / CSV)
        tab[1][1] = "POSIBLE_RESPUESTA"
        self.recsv(tab)
        self.sync_headers()
        self.assertIn("Inventario público", self.verify())

    def sync_headers(self):
        """Aislar comprobaciones de contenido de la comparación de digests de archivo."""
        mk = read(self.run_dir / MERKLE)
        doc = read(self.run_dir / MAN)
        doc.update(merkle_root=mk["merkle_root"], merkle_bundle_sha256=sha((self.run_dir / MERKLE).read_bytes()),
                   public_manifest_csv_sha256=mk["public_manifest_csv_sha256"])
        write(self.run_dir / MAN, doc)
        events = [json.loads(x) for x in (self.run_dir / LOG).read_bytes().splitlines()]
        for key in ("merkle_root", "merkle_bundle_sha256", "public_manifest_csv_sha256"):
            events[-1][key] = doc[key]
        (self.run_dir / LOG).write_bytes(rechain(events))

    def test_privado_y_csv_discrepan_del_eml(self):
        doc = read(self.run_dir / MAN)
        doc["records"][0]["subject"] = "Diferente"
        write(self.run_dir / MAN, doc)
        self.assertIn("inventario privado", self.verify())
        table = csv_table(self.run_dir / INV)
        table[1][table[0].index("subject")] = "Diferente"
        (self.run_dir / INV).write_bytes(csv_bytes(table))
        self.assertIn("Metadatos incompatibles", self.verify())

    def test_fuera_de_originals(self):
        (self.run_dir / "oculto.EML").write_bytes(b"otro")
        self.verify()

    def test_copia_modificada_mismo_tamano(self):
        path = self.run_dir / ORIG / "EML-0001.eml"
        path.chmod(stat.S_IWRITE | stat.S_IREAD)
        path.write_bytes(b"A" + path.read_bytes()[1:])
        self.assertIn("huella", self.verify())

    def test_ruta_destino_acotada(self):
        dest = self.tmp / "externo" / "informe.html"
        self.public(extra=["--output-root", self.tmp / "permitido"], target=dest)
        self.assertFalse(dest.parent.exists())
        self.public(target=self.tmp / "a" / ".." / "salida.html")
        self.assertFalse((self.tmp / "salida.html").exists())

    def test_entrada_no_reemplazable(self):
        src = self.run_dir / MERKLE
        old = src.read_bytes()
        self.public(extra=["--overwrite"], target=src)
        self.assertEqual(old, src.read_bytes())
        self.output.write_bytes(old)
        code, _ = command(html.main, ["public", "--merkle", self.output, "--output", self.output, "--overwrite"])
        self.assertEqual(code, 1)
        self.assertEqual(old, self.output.read_bytes())

    def test_escritura_interrumpida(self):
        self.output.write_bytes(SENTINEL)
        with patch.object(fc.os, "replace", side_effect=OSError("interrumpido")):
            self.public(extra=["--overwrite"])
        self.assertEqual(self.output.read_bytes(), SENTINEL)
        self.assertFalse(list(self.tmp.glob(".eml-*.tmp")))

    def test_no_escribir_en_entrada(self):
        args = ["preserve", "--input", self.src, "--output", self.src / "resultado"]
        self.assertEqual(command(pe.main, args)[0], 1)
        self.assertFalse((self.src / "resultado").exists())

    def test_enlace_duro(self):
        other = self.tmp / "original.txt"
        other.write_bytes(SENTINEL)
        os.link(other, self.output)
        self.public(extra=["--overwrite"])
        self.assertEqual(other.read_bytes(), SENTINEL)
        self.assertTrue(other.samefile(self.output))
        os.link(self.run_dir / ORIG / "EML-0001.eml", self.tmp / "alias")
        self.verify()

    def test_enlaces_directorio(self):
        remote = self.tmp / "otra"
        remote.mkdir()
        alias = self.tmp / "alias"
        if os.name == "nt":
            import _winapi
            _winapi.CreateJunction(str(remote), str(alias))
        else:
            alias.symlink_to(remote, target_is_directory=True)
        self.public(target=alias / "prueba.html")
        self.assertFalse((remote / "prueba.html").exists())
        self.assertEqual(command(pe.main, ["preserve", "--input", alias, "--output", self.tmp / "salidas"])[0], 1)
        self.assertFalse((self.tmp / "salidas").exists())
        self.assertEqual(command(pe.main, ["preserve", "--input", self.src, "--output", alias / "salida"])[0], 1)
        self.assertFalse((remote / "salida").exists())
        linked = self.run_dir / ORIG
        moved = self.tmp / "solo_sintetico"
        linked.rename(moved)
        if os.name == "nt":
            _winapi.CreateJunction(str(moved), str(linked))
        else:
            linked.symlink_to(moved, target_is_directory=True)
        self.verify()

    def test_mapa_relativo_inseguro(self):
        refmap = self.tmp / "map.csv"
        refmap.write_bytes(b"ruta_relativa;ref\n../otro.eml;EML-0001\n")
        args = ["preserve", "--input", self.src, "--output", self.tmp / "b", "--ref-map", refmap]
        self.assertEqual(command(pe.main, args)[0], 1)
        self.assertFalse((self.tmp / "b").exists())

    def test_ruta_externa_mismos_bytes(self):
        doc = read(self.run_dir / MAN)
        row = doc["records"][0]
        other = self.tmp / "otro.eml"
        other.write_bytes((self.src / "01.eml").read_bytes())
        row["archivo_preservado"] = str(other)
        write(self.run_dir / MAN, doc)
        self.assertIn("copia no corresponde", self.verify())

    def test_log_secuencia(self):
        path = self.run_dir / LOG
        events = [json.loads(line) for line in path.read_bytes().splitlines()]
        events[-1]["seq"] = 20
        events[-1].pop("event_sha256")
        events[-1]["event_sha256"] = sha(encode(events[-1]))
        path.write_bytes(b"".join(encode(x)+b"\n" for x in events))
        self.assertIn("evento 12", self.verify())

    def test_log_enlace_anterior(self):
        path = self.run_dir / LOG
        events = [json.loads(line) for line in path.read_bytes().splitlines()]
        events[-1]["prev_event_sha256"] = "0"*64
        events[-1].pop("event_sha256")
        events[-1]["event_sha256"] = sha(encode(events[-1]))
        path.write_bytes(b"".join(encode(x)+b"\n" for x in events))
        self.assertIn("evento 12", self.verify())


# Cada variante dispone de su propia copia temporal y figura por nombre en el registro.
def variant(group, name, mutate):
    def case(self):
        if group == "csv":
            table = csv_table(self.old / CSV)
            mutate(table)
            self.recsv(table)
            self.rejected()
        elif group == "merkle":
            doc = read(self.old / MERKLE)
            mutate(doc)
            write(self.run_dir / MERKLE, doc)
            self.rejected()
            self.public(no_csv=True)
            self.assertFalse(self.output.exists())
            self.verify()
        elif group == "custodia":
            events = [json.loads(line) for line in (self.old / LOG).read_bytes().splitlines()]
            mutate(events)
            (self.run_dir / LOG).write_bytes(rechain(events))
            self.verify()
        elif group == "privado":
            doc = read(self.old / MAN)
            mutate(doc)
            write(self.run_dir / MAN, doc)
            self.verify()
        elif group == "archivo":
            mutate(self.run_dir)
            self.verify()
    setattr(Phase, f"test_{group}_{name}", case)


for name, mutation in {
    "campo_privado": lambda t: t[0].__setitem__(1, "subject"),
    "campo_nuevo": lambda t: t[0].append("extra"),
    "campo_repetido": lambda t: t[0].__setitem__(3,"ref"),
    "sin_cabecera": lambda t: t.pop(0),
    "fila_larga": lambda t: t[1].append("extra"),
    "fila_corta": lambda t: t[1].pop(),
    "sin_datos": lambda t: t.__delitem__(slice(1, None)),
    "incompleto": lambda t: t.pop(),
    "fila_extra": lambda t: t.append(["Z-99", *t[1][1:]]),
    "fila_duplicada": lambda t: t.append(t[1]),
    "orden": lambda t: t.insert(1, t.pop()),
    "ref_caja": lambda t: t[2].__setitem__(0, t[1][0].lower()),
    "tipo_duplicado": lambda t: t[4].__setitem__(1, "POSIBLE_CONSULTA_INICIAL"),
    "dkim_duplicado": lambda t: t[4].__setitem__(7, "SI"),
    "adjuntos_duplicado": lambda t: t[4].__setitem__(6, "1"),
    "tamano_duplicado": lambda t: t[4].__setitem__(3, "999"),
}.items():
    variant("csv", name, mutation)
for name, col, val in [
    ("ref_ajena", 0, "A-000"), ("ref_correo", 0, "a@b.example"),
    ("ref_ruta", 0, "../ruta"), ("ref_reservada", 0, "__PUBLIC_MANIFEST_CSV__"),
    ("ref_vacia", 0, ""), ("tipo", 1, "otro"), ("extension", 2, ".txt"),
    ("tamano", 3, "-1"), ("sha_formato", 4, "g"*64), ("sha_ajeno", 4, "1"*64),
    ("duplicado", 5, "SI"), ("adjuntos", 6, "1.5"), ("dkim", 7, "true"), ("estado", 8, "KO"),
]:
    variant("csv", name, lambda t, c=col, v=val: t[1].__setitem__(c, v))

for name, mutation in {
    "esquema": lambda m: m.update(schema="otro"),
    "extra": lambda m: m.update(privado="no permitido"),
    "nota": lambda m: m.update(note="texto no autorizado"),
    "raiz": lambda m: m.update(merkle_root="b"*64),
    "niveles": lambda m: m["tree_levels"][0].reverse(),
    "profundidad": lambda m: m.update(tree_depth=1),
    "cardinalidad": lambda m: m.update(leaf_count=10),
    "rol": lambda m: m["entries"][1].update(role="MANIFEST_CSV"),
    "sin_manifiesto": lambda m: m["entries"].pop(),
    "duplicada": lambda m: m["entries"].insert(0, m["entries"][0]),
    "indice": lambda m: m["entries"][0].update(leaf_index=False),
    "hash_hoja": lambda m: m["entries"][0].update(leaf_hash="b"*64),
    "paso": lambda m: m["entries"][0]["merkle_proof"][0].update(position="left"),
    "prueba_corta": lambda m: m["entries"][0]["merkle_proof"].pop(),
    "orden": lambda m: m["entries"].insert(0, m["entries"].pop(1)),
}.items():
    variant("merkle", name, mutation)
for name, mutation in {
    "sin_inicio": lambda e: e.pop(0), "sin_cierre": lambda e: e.pop(),
    "inicio_doble": lambda e: e.__setitem__(1,e[0].copy()),
    "cierre_doble": lambda e: e.__setitem__(-2,e[-1].copy()),
    "faltante": lambda e: e.pop(2), "repetido": lambda e: e.__setitem__(3,e[2].copy()),
    "desorden": lambda e: e.insert(2,e.pop(1)),
    "lote_inicio": lambda e: e[0].update(run_id="otro"),
    "lote_intermedio": lambda e: e[2].update(run_id="otro"),
    "lote_cierre": lambda e: e[-1].update(run_id="otro"),
    "origen": lambda e: e[0].update(input_root="otro"),
    "ruta": lambda e: e[1].update(source_rel="otro.eml"),
    "copia": lambda e: e[1].update(preserved_file="otro.eml"),
    "referencia": lambda e: e[1].update(ref="OTRO"),
    "tamano": lambda e: e[1].update(size_bytes=1),
    "sha": lambda e: e[1].update(sha256="0"*64),
    "cierre_antes_manifiesto": lambda e: e[-1].update(timestamp_utc="2001-01-01T00:00:00Z"),
    "sin_fecha": lambda e: e[1].pop("timestamp_utc"),
    "sin_tipo": lambda e: e[1].pop("event"),
    "cierre_total": lambda e: e[-1].update(eml_count=9),
    "cierre_incidencias": lambda e: e[-1].update(security_events_count=4),
    "cierre_raiz": lambda e: e[-1].update(merkle_root="f"*64),
    "cierre_csv": lambda e: e[-1].update(public_manifest_csv_sha256="f"*64),
    "cierre_json": lambda e: e[-1].update(merkle_bundle_sha256="f"*64),
}.items():
    variant("custodia", name, mutation)
for name, mutation in {
    "total": lambda d: d.update(total_eml=9), "unicos": lambda d: d.update(unique_sha256=10),
    "incidencia": lambda d: d.update(security_events=[{}]),
    "identidad": lambda d: d.update(run_id="otro"),
    "raiz": lambda d: d.update(merkle_root="0"*64),
    "hash_paquete": lambda d: d.update(merkle_bundle_sha256="0"*64),
    "duplicado": lambda d: d["records"].append(d["records"][0]),
    "grupo": lambda d: d["records"][1].update(grupos_duplicado=""),
    "retroceso": lambda d: d["records"][0].update(archivo_preservado="../otro.eml"),
    "origen_absoluto": lambda d: d["records"][0].update(ruta_relativa_origen="C:/otro.eml"),
    "origen_duplicado": lambda d: d["records"][0].update(ruta_relativa_origen="02.eml"),
}.items():
    variant("privado", name, mutation)


def absent(path):
    path.chmod(stat.S_IWRITE | stat.S_IREAD)
    path.unlink()


for file in [LOG, MAN, INV, TXT, CSV, MERKLE, ORIG / "EML-0001.eml"]:
    variant("archivo", "ausente_" + file.stem.replace("-", "_"), lambda d, f=file: absent(d / f))
variant("archivo", "excedente", lambda d: (d / ORIG / "otro.eml").write_bytes(b"otro"))
variant("archivo", "txt", lambda d: (d / TXT).write_bytes(b"otro\n"))
variant("archivo", "log_vacio", lambda d: (d / LOG).write_bytes(b""))
variant("archivo", "log_truncado", lambda d: (d / LOG).write_bytes((d / LOG).read_bytes()[:-1]))
variant("archivo", "log_hash", lambda d: (d / LOG).write_bytes(
    (d / LOG).read_bytes().replace(b"RUN_START", b"RUN_OTHER", 1)))

if __name__ == "__main__":
    unittest.main()
