
# IceVeritas EML v1.0.0

[English](../README.md) | **Español**

**Preservación de correspondencia electrónica, cadena de custodia digital y verificación criptográfica independiente.**

[Funcionalidades](#funcionalidades) · [Arquitectura](#arquitectura) · [Requisitos](#requisitos) · [Primeros pasos](#primeros-pasos) · [Referencia CLI](#referencia-de-la-línea-de-comandos) · [Verificación](#verificación-independiente) · [Pruebas](#pruebas-automatizadas) · [Historial de cambios](../CHANGELOG.md)

---

IceVeritas EML es un conjunto de herramientas de código abierto diseñado para preservar correspondencia electrónica en formato EML, mantener su integridad binaria, extraer metadatos documentales y generar registros verificables de evidencias digitales.

Desarrollado por **Atanas Atanasov — IceVeritas** como componente de GigaVeritas Digital Data Suite.

## Funcionalidades

### Preservación de correspondencia electrónica

- Preservación byte a byte de los archivos EML originales.
- Verificación de integridad mediante SHA-256.
- Registros de cadena de custodia digital encadenados criptográficamente.
- Inventario de evidencias y detección de duplicados.
- Verificación de archivos preservados, manifiestos y registros de custodia.
- Creación segura de archivos y protección frente a sobrescrituras accidentales.

### Análisis documental

- Extracción de cabeceras y direcciones de correo electrónico.
- Tratamiento privado de la información Bcc.
- Conservación de fechas originales y normalización UTC.
- Análisis de estructuras MIME.
- Clasificación de adjuntos, recursos incrustados e indicadores de firma.
- Identificación de relaciones entre mensajes y conversaciones.
- Detección de mensajes duplicados y coincidencias contradictorias de Message-ID.

### Verificación criptográfica

- Construcción determinista de árboles de Merkle mediante SHA-256.
- Pruebas individuales de inclusión.
- Verificación estructural completa.
- Verificación de correspondencia documental.
- Comparación con raíces Merkle obtenidas de manera independiente.
- Compatibilidad con los perfiles Merkle históricos de IceVeritas.

### Informes documentales

- Informes HTML privados con metadatos detallados.
- Informes HTML públicos con campos autorizados.
- Informes Merkle independientes, básicos e interactivos.
- Generación reproducible de informes Merkle.
- Recibos SHA-256 independientes de los informes HTML Merkle generados.

Todo el procesamiento se realiza localmente. No requiere servicios web externos.

## Arquitectura

| Módulo | Función |
|---|---|
| `forensic_core.py` | Acceso a archivos, validación de rutas, marcas temporales y escritura controlada |
| `eml_documental.py` | Extracción de cabeceras, fechas, direcciones, MIME y relaciones entre mensajes |
| `inventariar_eml.py` | Generación de inventarios de correspondencia electrónica |
| `preservar_eml.py` | Preservación binaria, custodia y verificación de lotes |
| `merkle_tree.py` | Construcción y verificación de árboles Merkle genéricos |
| `generar_html_eml.py` | Informes documentales públicos y privados |
| `generar_html_merkle.py` | Informes criptográficos HTML independientes |

### Flujo de trabajo

```mermaid
flowchart TD
    A["Archivos EML"] --> B["Inventario"]
    A --> C["Preservación binaria"]
    C --> D["Manifiesto privado y custodia"]
    C --> E["Manifiesto público y árbol Merkle"]
    D --> F["HTML privado"]
    E --> G["HTML público"]
    E --> H["HTML Merkle"]
```

## Requisitos

La versión 1.0.0 se ha validado en el siguiente entorno:

| Componente | Versión validada |
|---|---|
| Sistema operativo | Windows 10, compilación 19045 |
| Python | CPython 3.14.10 |
| Node.js | 24.22.3 |
| IceVeritas-Core | 2.5.0 |
| Merkle Tree | V1.0.2 |

Las herramientas utilizan la biblioteca estándar de Python. No requieren instalar paquetes mediante pip.

Node.js es necesario para ejecutar la suite completa de regresión, que incluye una prueba con DOM simulado.

Linux y macOS todavía no han completado el proceso íntegro de validación de esta distribución.

Los mensajes de la línea de comandos y los informes generados están actualmente en español.

## Primeros pasos

Extraiga el archivo de distribución completo en un directorio nuevo y abra PowerShell en su raíz.

### 1. Examinar el ejemplo sintético

El directorio [examples](../examples/) contiene un lote sintético de diez archivos EML, acompañado de manifiestos, registros de custodia, pruebas de inclusión Merkle e informes HTML.

La muestra incorpora intencionadamente duplicados, fechas incompletas y estructuras MIME defectuosas para demostrar el comportamiento de IceVeritas EML ante diferentes condiciones de entrada.

Toda la correspondencia de ejemplo es sintética.

Verificar el lote incluido:

```powershell
python -B src/preservar_eml.py verify --run-dir examples/batch
```

Consultar los informes generados:

- [Informe documental privado — ejemplo sintético](../examples/private.html)
- [Informe documental público](../examples/public.html)
- [Informe Merkle básico](../examples/basic.html)
- [Informe Merkle interactivo](../examples/detail.html)

### 2. Crear un inventario

Prepare un directorio escribible denominado `inbox` con copias de los archivos EML.

```powershell
python -B src/inventariar_eml.py --input inbox
```

El inventario es un documento privado que se crea dentro del directorio de entrada.

Omita esta operación cuando trabaje con una fuente de solo lectura.

### 3. Preservar un nuevo lote EML

Prepare un directorio de salida independiente denominado `runs`.

```powershell
python -B src/preservar_eml.py preserve --input inbox --output runs
```

El procedimiento de preservación genera copias de los archivos EML originales, manifiestos documentales, registros de custodia y un compromiso Merkle público.

Seleccione el lote de preservación correspondiente.

```powershell
$run = (Get-ChildItem runs -Directory -Filter eml_run_* | Sort-Object Name -Descending | Select-Object -First 1).FullName
```

Compruebe que `$run` corresponde al lote deseado antes de continuar.

### 4. Verificar el lote preservado

```powershell
python -B src/preservar_eml.py verify --run-dir $run
```

### 5. Preparar las entradas de los informes

```powershell
$m = "$run/02_publico/eml_merkle_publico.json"
$c = "$run/02_publico/eml_manifiesto_publico.csv"
$p = "$run/01_privado/eml_manifest_privado.json"
```

Utilice nombres de salida nuevos para los informes generados.

### 6. Generar un informe documental privado

```powershell
python -B src/generar_html_eml.py private --manifest $p --merkle $m --csv $c --output private.html
```

Los informes privados contienen información documental detallada, incluidas las direcciones de correo originales y los destinatarios Bcc cuando estén disponibles.

Mantenga los informes generados a partir de correspondencia real dentro del entorno privado autorizado.

### 7. Generar un informe documental público

```powershell
python -B src/generar_html_eml.py public --merkle $m --csv $c --output public.html
```

Los informes públicos utilizan un conjunto restringido de campos. Revise el contenido antes de ponerlo a disposición de terceros.

### 8. Generar informes Merkle independientes

Informe básico:

```powershell
python -B src/generar_html_merkle.py --merkle $m --output basic.html
```

Informe detallado e interactivo:

```powershell
python -B src/generar_html_merkle.py --merkle $m --csv $c --view detail --output detail.html
```

Ambos informes contienen información de verificación criptográfica y un recibo SHA-256 externo asociado.

## Referencia de la línea de comandos

### inventariar_eml.py

Genera un inventario privado preliminar.

Argumento obligatorio:

- `--input`

### preservar_eml.py

Comandos:

- `preserve`
- `verify`

Mapa de referencias opcional:

- `--ref-map`

Los mapas de referencias utilizan campos separados por punto y coma:

```csv
ruta_relativa;ref
```

### generar_html_eml.py

Comandos:

- `private`
- `public`

Ambos admiten:

- `--output-root`
- `--overwrite`

Utilice `--overwrite` de manera explícita únicamente cuando desee reemplazar un informe existente.

### generar_html_merkle.py

Argumentos obligatorios:

- `--merkle`
- `--output`

Argumentos opcionales:

- `--csv`
- `--expected-root`
- `--view basic`
- `--view detail`

Para el perfil Merkle EML, las referencias públicas de evidencia deben utilizar el prefijo `EML-` seguido de al menos cuatro dígitos.

### merkle_tree.py

Admite manifiestos genéricos con el perfil `iceveritas.manifest/2.0`.

Construir un recibo Merkle genérico:

```powershell
python -B src/merkle_tree.py build --manifest manifest.json --output receipts
```

Verificar un recibo:

```powershell
python -B src/merkle_tree.py verify --bundle receipt.json
```

Opciones adicionales:

- `--exclude-manifest-hash`
- `--manifest`
- `--expected-root`
- `--record-id`

Los recibos genéricos pueden contener nombres, referencias y rutas privadas. Revise su contenido antes de divulgarlo.

El adaptador del generador HTML independiente utiliza etiquetas posicionales para limitar la información expuesta en sus informes.

Para consultar información adicional sobre la línea de comandos:

```powershell
python -B src/merkle_tree.py --help
```

La misma opción de ayuda está disponible en las demás herramientas CLI.

## Verificación independiente

IceVeritas EML proporciona procedimientos de verificación independiente de la distribución del software, las evidencias preservadas y los informes criptográficos generados.

- Verificar el ZIP descargado mediante el SHA-256 publicado.
- Verificar los archivos distribuidos mediante `SHA256SUMS.txt`.
- Calcular independientemente el SHA-256 de los EML originales.
- Comparar tamaños, referencias y multiplicidad de las evidencias.
- Verificar los registros de custodia y las pruebas de inclusión Merkle.
- Contrastar la raíz Merkle con una referencia independiente de confianza cuando esté disponible.

Consulte la [guía de verificación independiente](verification.md) para conocer los procedimientos detallados.

## Pruebas automatizadas

La versión 1.0.0 incorpora una suite autónoma de regresión de **184 pruebas automatizadas**.

Las pruebas abarcan preservación, custodia, extracción de metadatos, construcción Merkle, verificación estructural, generación de informes, controles de privacidad, seguridad de rutas y creación concurrente de archivos.

Ejecutar la suite completa:

```powershell
python -I -B -X utf8 -m unittest discover -s tests -v
```

Las pruebas se han superado tanto desde el directorio de distribución autónomo como desde el ZIP de distribución extraído.

## Principios metodológicos

IceVeritas EML distingue tres aspectos del tratamiento de evidencias digitales:

- **Preservación:** mantener los bytes originales y documentar su tratamiento.
- **Verificación:** comprobar la integridad y coherencia de los registros preservados.
- **Interpretación:** extraer y organizar la información documental conforme a reglas de procesamiento explícitas.

La integridad criptográfica no acredita por sí sola la identidad del remitente, la autoría, la autenticidad ni la veracidad del contenido de un mensaje.

La completitud se evalúa respecto del inventario de evidencias esperado.

La fecha de un correo electrónico es un valor declarado dentro del propio mensaje. No constituye una acreditación temporal independiente.

Se identifican los indicadores de firma criptográfica, pero esta versión no acredita su validez.

IceVeritas EML no declara contar con certificación forense.

Consulte las [limitaciones conocidas](../LIMITATIONS.md) para ampliar esta información.

## Desarrollo

IceVeritas EML forma parte del desarrollo continuo del framework de evidencias digitales IceVeritas.

El próximo ciclo de desarrollo se centrará en la ampliación de los informes documentales públicos, las políticas configurables de divulgación y la seudonimización de las direcciones de correo electrónico.

El historial de desarrollo y los cambios de versión se documentan en el [Changelog](../CHANGELOG.md) y las [notas de versión](../RELEASE_NOTES.md).

## Autor y licencia

**Atanas Atanasov — IceVeritas**

Sitio web: [icedux.com](https://icedux.com)

Repositorio: [GigaVeritas Digital Data Suite](https://github.com/IceVeritas/GigaVeritas-Digital-Data-Suite)

Distribuido bajo la [GNU Affero General Public License v3.0 o posterior](../LICENSE).
