# Configuración

El controlador lee [config.json](../../../../iv_browser/config.json) junto al script que se ejecuta. Una instalación normal lee su propia copia. Reinicia la aplicación después de modificar el archivo.

```json
{
  "url_list": {
    "enabled": false,
    "items": []
  }
}
```

El modo manual abre `about:blank` o la URL indicada. Para navegación secuencial, usa `true` y una lista no vacía, por ejemplo `["https://example.org/"]`. El controlador solicita la primera entrada al iniciar la interfaz. Comprueba todas las URL aunque la lista esté desactivada. Deben ser HTTP o HTTPS con servidor. No publiques listas de expedientes.

La configuración de `giga --config ARCHIVO` es independiente y tiene prioridad sobre `GIGA_CONFIG`. Ejemplo para un archivo situado en la raíz del repositorio.

```json
{
  "runtimes": {"browser": ".venv/bin/python"},
  "paths": {
    "browser_script": "iv_browser/iv_browser.py",
    "browser_manifest_signer": "iv_browser/manifest_signing.py"
  }
}
```

Sin ajustes se usan el intérprete actual y los scripts incluidos. `GIGA_BROWSER_PYTHON` prevalece sobre el intérprete configurado. Las rutas relativas parten del directorio del archivo de configuración o del directorio actual si solo se usa la variable de entorno. Usa exclusivamente configuraciones de confianza porque seleccionan código ejecutable.

El registro se guarda en `~/.local/state/iv_browser/iv_browser.log`. Consulta [opciones y valores iniciales](CLI.md).

Utiliza `GIGA_BROWSER_PYTHON` y las claves de Browser. Migra explícitamente las variables anteriores. Ingesta recibe por separado `--watch_dir` y `--output_dir` con raíces independientes. La TSA solo se activa con una URL explícita en `--tsa-url`.

## Migración desde GV Browser, GV Almaz y GV Tekmerion

Usa `from iv_browser import iv_browser, manifest_signing`. El paquete autónomo utiliza `python -m iv_browser` y no incluye el módulo histórico `gv_browser`. Se mantienen `giga browser` y `browser-manifest`. Los alias de comandos y claves antiguas emiten avisos por stderr. Las claves actuales prevalecen. El orden de prioridad de las variables es `GIGA_BROWSER_PYTHON`, `GIGA_ALMAZ_PYTHON` y `GIGA_TEKMERION_PYTHON`.

Retira las rutas a scripts antiguos para usar los incluidos. Las rutas relativas históricas conocidas se redirigen con aviso. Revisa manualmente las rutas personalizadas, en especial las absolutas a otra copia, que pueden rechazarse. Cada ruta relativa de script o intérprete se resuelve por separado desde el directorio del JSON. El perfil Chromium y los registros anteriores permanecen en su sitio. El cambio solo afecta a nuevas salidas. Conserva los nombres de herramientas históricos y el esquema `iceveritas.almaz.ingesta.v1`.
