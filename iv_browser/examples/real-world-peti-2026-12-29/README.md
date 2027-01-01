# Proyecto Cassandra · Portal de Peticiones del Parlamento Europeo

**29 de diciembre de 2026 · IV Browser 1.4.0 Beta 3 · Linux X11**

IV Browser fue utilizado para documentar el cuestionario preliminar durante el procedimiento de presentación de una petición ante PETI. La secuencia comprende nueve capturas de ventana en siete registros entre las 13:00:08 y las 13:07:37 UTC. La última recoge el mensaje del portal sobre la respuesta a la pregunta 4 de 8. El expediente documenta esa interacción. Por sí solo no acredita el registro ni la admisión de una petición.

Este caso corresponde a una utilización operativa real. Las validaciones controladas de desarrollo tienen un alcance separado.

## Material conservado

| Directorio o archivo | Contenido |
|---|---|
| [acquisition](acquisition/) | Salida de IV Browser y del conversor. Cada registro conserva `manifest.json`, PNG, MHTML, metadatos JSON, acta TXT, PDF y registro de conversión. |
| [preservation](preservation/20261229T125856Z_d552b4f8/) | Ejecución de Ingesta con originales, derivados, copias selladas, diario, inventario, recibo RFC 3161 y árbol Merkle. |
| [Verificación definitiva](temporal-verification/OTS_Verification_20261230T215105Z/ots_bitcoin_core_verify_20261230T215541Z.json) | **PASS** · Informe v2 con las cuatro cabeceras serializadas. El mismo directorio contiene el árbol y ambas versiones del recibo. |
| [Actualización histórica](temporal-verification/OTS_Verification_20261230T205331Z/) | Copia del árbol, recibo actualizado `.ots`, copia del recibo anterior `.ots.bak` e informe histórico de actualización y verificación. |
| [cross-check.json](cross-check.json) | Comprobaciones de distribución del 30 de diciembre de 2026 y correspondencia individual de 61 archivos. Este informe posterior queda fuera del cierre original. |

Los archivos documentales mantienen sus nombres y bytes. Las raíces de adquisición y preservación se presentan como `acquisition/` y `preservation/`. Se conservan también los bloqueos vacíos presentes en los directorios. Los directorios vacíos pueden omitirse en un repositorio Git. El nombre de la cuenta del portal figura en el contenido, la configuración DNS identifica el resolutor local y el informe histórico contiene rutas absolutas del equipo. Las rutas históricas no se utilizan para la verificación de la copia.

## Resultado consolidado del caso

| Comprobación | Resultado | Alcance |
|---|---|---|
| Pruebas Merkle del expediente | **73/73** | Se reconstruyó la raíz y se comprobó cada ruta de inclusión. |
| Atestaciones Bitcoin de OpenTimestamps | **4/4** | Las raíces derivadas del recibo coinciden con las de los cuatro bloques. |
| Hashes de cabecera | **4/4** | El proyecto recalculó y contrastó los hashes de las cabeceras obtenidas de su nodo local Bitcoin Core. |
| Prueba de trabajo | **4/4** | El proyecto validó la prueba de trabajo de las cuatro cabeceras. |

Los resultados Bitcoin corresponden a la comprobación operativa posterior del proyecto. La validación de estas cuatro atestaciones se distingue de la clasificación general de recibos mixtos en Beta 3. Las entradas de calendario que permanecen en el archivo no constituyen otras cuatro atestaciones Bitcoin.

## Comprobaciones de distribución sin conexión

| Control repetido el 30 de diciembre | Resultado |
|---|---|
| Manifiestos de adquisición v2 | 7 registros y 36 huellas de captura verificadas. No se encontraron firmas CMS separadas de los manifiestos. |
| Correspondencia con Ingesta | 43 originales y 18 derivados coinciden en tamaño, SHA-256 y contenido binario. Los 16 bloqueos de adquisición son archivos auxiliares. |
| Inventario portátil | 72 archivos verificados, incluidos 9 PNG sellados y los 2 registros de ejecución. Los PNG sellados se comprueban por separado de los originales. |
| Custodia | 140 eventos encadenados, 70 `PREPARED` y 70 `VERIFIED`. Secuencia, enlace previo y huella de cada evento comprobados. |
| Merkle | Raíz reconstruida con los 72 archivos y el manifiesto de cierre. Las 73 pruebas de inclusión son válidas. |
| RFC 3161 | La impronta del token coincide con el SHA-256 del manifiesto. El alcance es `IMPRINT_ONLY`. No se validó la confianza de la TSA. |
| OpenTimestamps | El compromiso del recibo actualizado coincide con el SHA-256 del JSON del árbol. Se identificaron cuatro atestaciones Bitcoin y cuatro ramas pendientes de calendario. |
| Bitcoin Core | No se realizó una nueva consulta al nodo durante la preparación del paquete. |

## PROJECT CASSANDRA · Verificación definitiva de OpenTimestamps

El [informe v2](temporal-verification/OTS_Verification_20261230T215105Z/ots_bitcoin_core_verify_20261230T215541Z.json) del 30 de diciembre de 2026 a las 21:55:41 UTC registra **PASS**. Bitcoin Core informó de 982363 bloques y otras tantas cabeceras en Mainnet. La ejecución comprobó las cuatro alturas esperadas y situó los bloques en la cadena activa.

| Bloque | Hora de cabecera UTC | Confirmaciones al verificar |
|---|---|---|
| 982176 | 2026-12-29 13:42:09 | 188 |
| 982180 | 2026-12-29 14:19:00 | 184 |
| 982183 | 2026-12-29 14:44:40 | 181 |
| 982224 | 2026-12-30 00:04:34 | 140 |

Las horas corresponden a los bloques. El anclaje vincula el archivo del árbol con esos bloques y no determina la hora exacta de cada captura. El informe y los recibos de actualización son posteriores al cierre de Ingesta y quedan fuera de las 73 pruebas.

### Antecedentes operativos

El [informe de actualización](temporal-verification/OTS_Verification_20261230T205331Z/ots_upgrade_verify.json) registra el éxito de `ots upgrade` y `ots info`. El recibo pasó de 805 a 4.882 bytes. En el árbol actualizado figuran las alturas **982176, 982180, 982183 y 982224**. La comprobación de distribución confirmó las cuatro alturas mediante la lectura del recibo binario y `ots info`.

El acceso de `bitcoin-cli` y `ots verify` al nodo falló por falta de autenticación RPC. El informe original conserva `bitcoin_verified=false` y una lista vacía. El valor `NOT_CHECKED` de `cross-check.json` se refiere exclusivamente al cotejo sin conexión. Ambos archivos conservan el resultado de su respectiva ejecución. En otro intento, ya con acceso al nodo, se seleccionó el recibo inicial de 805 bytes. El resultado fue `FAIL` con cero atestaciones disponibles. El recibo inicial corresponde exactamente al `.ots.bak` de la ejecución definitiva. El recibo actualizado de 4.882 bytes coincide byte a byte con el de la actualización histórica. El fallo de selección no invalida ninguna de las cuatro atestaciones posteriores.

### Raíces de bloque obtenidas del recibo

Se reprodujeron las operaciones del archivo OTS y se cotejaron las cuatro raíces con la salida de `ots info`. Se muestran en el orden hexadecimal empleado por Bitcoin Core. La raíz interna del expediente y la huella del archivo del árbol se detallan por separado.

| Altura | Raíz Merkle del bloque derivada del recibo |
|---|---|
| 982176 | `8320469a13a32fe178b124fed75bc66c8558425753910279d018211b2a2bc999` |
| 982180 | `165bf5a7b447bda32acd4878a6c332b854275ce77e63c3e3206cf6c745c7d73c` |
| 982183 | `f404a68c163a6d6c40261fdd46f5e520586f36e4cda3c108a7823f824aadc48d` |
| 982224 | `dc8088c66f932126edb2c3a9da75c2e0d38964288f1ba7d23e5a04b73ae1586e` |

En el cotejo sin conexión se compararon los mensajes OTS con los bytes 36 a 67 de cada cabecera de 80 bytes. Se recalculó el doble SHA-256 y se invirtió el orden de los bytes para comparar el identificador de bloque. Los cuatro valores cumplen el objetivo de dificultad codificado en `nBits` (`170238da`). La pertenencia a la cadena activa y las confirmaciones proceden del nodo en la fecha del informe. Las cuatro cabeceras aisladas no permiten reconstruir la cadena completa.

### Huellas del expediente

| Objeto | SHA-256 o raíz |
|---|---|
| Manifiesto de Ingesta | `3473b334216344016243a5e70a736eaf730472e6143e90dcf8763708325255a5` |
| Raíz interna del árbol | `8cc06ef021251a7f1ed3affbfc26bd647b2914bfd906658eb15a22e32a0b5952` |
| Archivo JSON del árbol y compromiso OTS | `141eb5cce67513c4b022c3e07e5cebd8f4278bebaca517b61cc33882c5f8b6de` |
| Informe definitivo v2 | `40a97c95b24241a919ce6b7fb9fce30ff0d640cb3217204bb311d4438d33f881` |
| Recibo anterior | `40d358603b118242bb0b8ff7a8101005bc4f81e9f48bed5b576c784f1ddc3ede` |
| Recibo actualizado | `db0b20cf69d3d329355dc7bf9fa756fcc8462c2b89268114486eed7f04180508` |

## Reproducción sin red

Desde la raíz del repositorio con las [dependencias disponibles](../../docs/ES/components/gv_browser/INSTALLATION.md), ejecutar en Linux los controles siguientes. No hace falta abrir los MHTML, iniciar Chromium ni volver a adquirir las páginas.

```sh
sha256sum -c SHA256SUMS
case_dir=examples/real-world-peti-2026-12-29
run="$case_dir/preservation/20261229T125856Z_d552b4f8"
ots_dir="$case_dir/temporal-verification/OTS_Verification_20261230T215105Z"
tree=merkle_tree_20261229T125856Z_d552b4f8_20261229T130850Z.json
python3 -B -m iv_browser.temporal "$run" --require integrity
python3 -B -m merkle_tree verify --bundle "$run/proofs/$tree" \
  --source-manifest "$run/ingesta_manifest.json"
cmp "$run/proofs/$tree" "$ots_dir/$tree"
sha256sum "$ots_dir/$tree" "$ots_dir/$tree.ots" "$ots_dir/$tree.ots.bak"
```

El resultado esperado es `INTEGRITY_ONLY` con 73 pruebas y la raíz indicada. El segundo verificador devuelve `73/73`. La comparación binaria no emite texto si los dos JSON coinciden. En el entorno de revisión, `python -m ingesta --verify-run` en un proceso nuevo no interpretó `message_imprint`. El control mediante `iv_browser.temporal` sí procesó el token y el inventario.

Para repetir la comparación entre los documentos de adquisición y los archivos de Ingesta, continuar en la misma terminal.

```sh
python3 -B - "$case_dir" "$run" <<'PY'
import hashlib, json, pathlib, sys
case, run = map(pathlib.Path, sys.argv[1:])
rows = json.loads((case / "cross-check.json").read_text())["file_comparison"]
if len({r["path"] for r in rows}) != 61 or len(rows) != 61:
    raise SystemExit("Inventario de correspondencia incompleto")
for row in rows:
    name = row["path"]
    a = (case / "acquisition" / name).read_bytes()
    b = (run / row["location"] / name).read_bytes()
    if a != b or len(a) != row["size"] or hashlib.sha256(a).hexdigest() != row["sha256"]:
        raise SystemExit(name)
print("61/61")
PY
```

Con OpenTimestamps Client disponible, ejecutar `ots info "$ots_dir/$tree.ots"`. Comparar `File sha256 hash` con la huella del archivo JSON completo y revisar las cuatro entradas `BitcoinBlockHeaderAttestation`. El modo `--require ots` de Beta 3 espera un compromiso sobre la raíz interna y devuelve `OTS_ROOT_MISMATCH` para este formato de sellado de archivo. Para repetir el contraste con un nodo local, obtener el identificador de cada bloque con `bitcoin-cli getblockhash ALTURA` y la cabecera con `bitcoin-cli getblockheader HASH`. Comparar `merkleroot` con la tabla. Para el recálculo del hash y la comprobación de la prueba de trabajo, conservar también la cabecera serializada que devuelve `bitcoin-cli getblockheader HASH false`.

<details>
<summary>Repetir el cotejo del informe v2 y de las cuatro cabeceras sin conexión</summary>

En la misma terminal, ejecutar con las aserciones de Python activadas. El resultado esperado es `PASS 4/4`. Este procedimiento utiliza el decodificador del proyecto y se limita a este expediente.

```sh
python3 -B -E - "$ots_dir" <<'PY'
import hashlib, json, pathlib, sys
from _blockchain_anchor import decode_ots, collect_attestations

folder = pathlib.Path(sys.argv[1])
raw = (folder / "ots_bitcoin_core_verify_20261230T215541Z.json").read_bytes()
sha = hashlib.sha256
assert sha(raw).hexdigest() == "40a97c95b24241a919ce6b7fb9fce30ff0d640cb3217204bb311d4438d33f881"
r = json.loads(raw)
assert r["status"] == "PASS" and r["bitcoin_core"]["chain"] == "main"
digest = sha((folder / r["target"]).read_bytes()).digest()
assert digest.hex() == r["target_sha256"]
for suffix, key, size, count in [(".bak", "original_receipt_sha256", 805, 0),
                                 ("", "receipt_sha256", 4882, 4)]:
    data = (folder / (r["receipt"] + suffix)).read_bytes()
    assert len(data) == size and sha(data).hexdigest() == r[key]
    _, _, algorithm, commitment, tree = decode_ots(data)
    assert algorithm == 8 and commitment == digest
    entries = []
    collect_attestations(tree, entries)
    bitcoin = [a for a in entries if a["kind"] == "bitcoin"]
    assert len(bitcoin) == count
roots = {a["block_height"]: a["digest"] for a in bitcoin}
assert sorted(roots) == r["expected_block_heights"] == [982176, 982180, 982183, 982224]
assert len(r["attestations"]) == r["attestations_total"] == r["attestations_verified"] == 4
for a in r["attestations"]:
    h = bytes.fromhex(a["block_header_hex"])
    b = a["block_header"]
    assert len(h) == 80 and b["height"] == a["height"]
    assert roots.pop(a["height"]) == h[36:68] == bytes.fromhex(a["ots_attestation_message_hex"])
    assert h[36:68][::-1].hex() == a["merkle_root"] == b["merkleroot"]
    result = sha(sha(h).digest()).digest()[::-1].hex()
    assert result == a["blockhash"] == a["blockhash_recalculated"] == b["hash"]
    assert h[72:76][::-1].hex() == b["bits"] == a["bits"] == "170238da"
    bits = int.from_bytes(h[72:76], "little")
    target = (bits & 0x7fffff) << (8 * ((bits >> 24) - 3))
    assert target == int(a["pow_target"], 16) == int(b["target"], 16)
    assert 0 < int(result, 16) <= target <= (0xffff << 208)
    assert a["confirmations"] == b["confirmations"] == r["bitcoin_core"]["blocks"] - a["height"] + 1
    assert a["active_chain"] and a["status"] == "VERIFIED"
    print(a["height"], result)
assert not roots
print("PASS 4/4")
PY
```

</details>

## Alcance probatorio

La adquisición conserva contexto DNS. Las nueve observaciones de conexión indican `NOT_OBSERVED`. La preservación del certificado TLS del sitio está pendiente de integración. El sello de la TSA cumple una función distinta. No se reivindica conformidad eIDAS ni se garantiza la admisibilidad judicial.

Los archivos del portal se conservan como material documental de terceros. La inclusión del caso no atribuye al proyecto derechos sobre sus contenidos ni implica respaldo institucional.
