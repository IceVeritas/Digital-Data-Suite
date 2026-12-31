# Guía de uso

## Preparar el entorno

Confirma la autorización y el alcance. Anota versión, navegador, entorno gráfico y referencia del reloj. Reserva un perfil y una carpeta de salida por sesión fuera del repositorio. El conversor procesa también PNG preexistentes en subdirectorios.

Este ejemplo abre Chromium. Para realizar pruebas sin adquisición, sigue la [guía de instalación](INSTALLATION.md).

```sh
giga browser --watch-dir "$HOME/records/session-01" --profile-dir "$HOME/profiles/session-01" --prefix IV --start-index 1
```

Revisa el ejecutable, el perfil, el puerto y el directorio que aparecen en la consola. Mantén una sola pestaña web. CDP elige la primera página apta y puede diferir de la visible. Comprueba título y URL tras cada redirección.

## Adquirir

Navega directamente o utiliza **Anterior**, **Siguiente** y **Volver a la lista**. Escribe el contexto en **Notas/Observaciones** antes de cada captura. Marca **Mantenerse en mismo folder** para añadir al expediente activo de esta sesión. Por defecto se crea otro. Reiniciar no reabre automáticamente un expediente anterior.

| Modalidad | Acción |
|---|---|
| Página completa | Espera a que se cargue el contenido. CDP solicita la página más allá del área visible. |
| Seleccionar área | Arrastra sobre la página y suelta para confirmar. Escape cancela la selección. |
| Ventana Chromium | Identifica la ventana correcta y revisa la información visible en las barras del navegador. |
| Región de pantalla | Delimita el rectángulo en el escritorio y evita incluir notificaciones o aplicaciones ajenas. |

Pulsa **CAPTURAR** y espera el resultado. El MHTML corresponde a la página y se obtiene por separado. Puede diferir de la región visual. Si se produce un error, documenta los archivos parciales antes de repetir.

## Revisar y cerrar

Para el primer expediente con valores iniciales, busca `IV-0001/manifest.json`. La primera captura lleva el identificador `IV-0001-CAP-0001`. Comprueba el PNG, el MHTML, el JSON de metadatos y el TXT. Revisa las consultas DNS individualmente. La dirección resuelta no demuestra a qué servidor se conectó Chromium.

El PDF es un derivado. En `*.png.conversion.json` comprueba identificadores, versión del conversor, hora UTC, rutas, tamaños y huellas de origen y destino. `CONVERTED` indica conversión, `PENDING` trabajo pendiente, `FAILED` error y `EXISTING_UNVERIFIED` un PDF cuya relación no se confirmó. Conserva el archivo existente para revisarlo.

Espera al conversor y pulsa **Finalizar sesión**. Antes de reabrir el directorio, conserva los resultados y comprueba qué quedó pendiente. Completa el expediente antes de [firmar](MANIFEST_SIGNATURE.md). Guarda por separado el informe de verificación y el registro de entregas. Consulta los [formatos detallados](../../../EN/components/gv_browser/FILE_FORMATS.md).

## Continuación y recuperación

Las capturas nuevas se registran en `iceveritas.record_manifest.v2`. Para continuar un asunto v1 o firmado, crea otro expediente y anota la relación por separado. El programa rechaza esquemas desconocidos y la ampliación de v1. La presencia de `manifest.json.p7s` bloquea nuevas entradas. Si guardas la firma en otra ruta, aísla el expediente firmado.

El controlador publica cada archivo por separado y actualiza el índice al final. Ante un error, conserva todo y busca `capture_publication_error`. Si falló la sincronización final, comprueba si la captura ya figura en el índice. Un cierre brusco puede dejar temporales y archivos sin registrar. Nunca los incorpores como si se hubieran confirmado. Al reintentar dentro del expediente activo se saltan los identificadores con archivos residuales. Tras reiniciar, comienza un expediente nuevo.

Añadir una captura al expediente activo solo avanza el contador de capturas. Los nuevos expedientes respetan el mayor identificador existente. Tras la conversión y la firma opcional, sigue la [guía de Ingesta](INGESTA.md). Espera un cierre correcto antes del traslado.

## Caso operativo

El [expediente PETI](../../../../examples/real-world-peti-2026-12-29/README.md) se conserva para comprobación en lectura. Utilizar otra ruta para nuevas capturas y para el vigilante. Una URL HTTPS no acredita el certificado del sitio.
