# IceVeritas EML Suite v1.0.0

Herramientas locales de **Atanas Atanasov — IceVeritas** para preservar archivos EML, analizar metadatos privados y verificar lotes y compromisos Merkle. [GNU AGPL v3 o posterior](../LICENSE). No se declara certificación forense.

## Preparación

Extraiga el ZIP completo en una carpeta nueva. Abra PowerShell en esa raíz. Entorno ensayado con Windows 10 compilación 19045, CPython 3.14.10 y Node.js 24.22.3. Las herramientas usan la biblioteca estándar. Node permite ejecutar también la prueba DOM de la suite de 184 casos. No se requiere pip ni acceso a Internet. Linux y macOS quedan sin ensayar.

La primera orden verifica el lote sintético incluido. En [examples](../examples) hay diez EML bajo batch/01_privado/originals, inventarios, manifiestos, pruebas de inclusión y cuatro HTML. Se sustituyó la ruta de origen por la etiqueta lógica `synthetic` y se reconstruyó la cadena de custodia de la muestra. Hay un duplicado y defectos de análisis deliberados.

Para un lote nuevo, prepare copias en `inbox` y una carpeta externa vacía `runs`. El inventariador escribe un CSV privado dentro de la entrada. Omita ese paso si la fuente es de solo lectura. Compruebe el lote seleccionado por `$run` y utilice destinos nuevos.

```powershell
python -B src/preservar_eml.py verify --run-dir examples/batch
python -B src/inventariar_eml.py --input inbox
python -B src/preservar_eml.py preserve --input inbox --output runs
$run = (Get-ChildItem runs -Directory -Filter eml_run_* | Sort-Object Name -Descending | Select-Object -First 1).FullName
python -B src/preservar_eml.py verify --run-dir $run
$m = "$run/02_publico/eml_merkle_publico.json"
$c = "$run/02_publico/eml_manifiesto_publico.csv"
$p = "$run/01_privado/eml_manifest_privado.json"
python -B src/generar_html_eml.py private --manifest $p --merkle $m --csv $c --output private.html
python -B src/generar_html_eml.py public --merkle $m --csv $c --output public.html
python -B src/generar_html_merkle.py --merkle $m --output basic.html
python -B src/generar_html_merkle.py --merkle $m --csv $c --view detail --output detail.html
python -I -B -X utf8 -m unittest discover -s tests -v
```

## Arquitectura y opciones

- `forensic_core.py` centraliza rutas, acceso, marcas temporales y escritura. Mantiene IceVeritas-Core 2.5.0.
- `eml_documental.py` interpreta cabeceras, direcciones, fechas, MIME y relaciones. Ambos módulos son bibliotecas.
- `inventariar_eml.py --input` crea el borrador privado.
- `preservar_eml.py preserve` admite `--ref-map` con cabecera `ruta_relativa;ref`. Conserva originales y genera inventarios, cadena de custodia y árbol. `verify --run-dir` contrasta el lote completo.
- `generar_html_eml.py private` requiere manifiesto y admite cruces opcionales con Merkle y CSV. `public` requiere Merkle y admite el CSV público. Ambos admiten `--output-root` y `--overwrite` explícito.
- `generar_html_merkle.py` requiere `--merkle` y `--output` nuevo. Admite `--csv` para EML, `--expected-root` y `--view basic` o `detail`. Emite un recibo .html.sha256. Las referencias públicas del generador Merkle EML deben comenzar por EML- seguido de al menos cuatro dígitos.
- `merkle_tree.py` conserva V1.0.2. Para manifiestos genéricos iceveritas.manifest/2.0 use `build --manifest manifest.json --output receipts` con `--exclude-manifest-hash` opcional. Para comprobarlos use `verify --bundle receipt.json` con `--manifest`, `--expected-root` y `--record-id` opcionales. El último filtra el recuento individual. El recibo genérico puede contener rutas privadas.

## Interpretación

Contraste el SHA-256 del ZIP por un canal independiente y ejecute la [comprobación de archivos](verification.md). Calcule por separado las huellas de los originales y coteje tamaños, referencias y repeticiones. Añada `--expected-root $trustedRoot` al generador Merkle con una raíz externa fiable. La integridad indica concordancia de bytes. La completitud se refiere al inventario esperado. La autoría, la autenticidad del remitente y la fecha cierta requieren evidencias adicionales. Las firmas se clasifican sin validarlas. Revise las referencias públicas antes de difundirlas y proteja todos los registros privados.
