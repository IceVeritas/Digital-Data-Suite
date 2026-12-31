# Instalación

Se necesita Linux con sesión gráfica X11, Python 3.10 o posterior con venv y Tkinter, Chromium compatible y un sistema de archivos local con enlaces físicos, bloqueos, renombrado atómico y sincronización de directorios. Para capturar ventanas se utilizan `wmctrl` e `import` de ImageMagick. El selector de escritorio exige `XDG_SESSION_TYPE=x11`. No se ha validado el uso en Wayland ni Windows.

Desde la raíz del repositorio y con los requisitos de sistema disponibles, ejecuta lo siguiente.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
giga --version
giga status --json
giga browser --help
command -v wmctrl
command -v import
```

Comprueba la versión 1.4.0 Beta 3 y los dos estados `READY`. Comprueba Chromium con `command -v chromium` o indica la ruta con `--browser-bin`. El estado no valida la pantalla ni las bibliotecas.

Para editar la configuración del repositorio, elige `python -m pip install -e .` en lugar de la instalación normal. Otra opción es instalar `python -m pip install -r requirements.txt` y ejecutar `python -m giga` desde la raíz. El extra `python -m pip install '.[suite]'` añade pyHanko y requests para las solicitudes de sellado temporal. La instalación puede consultar un índice de paquetes. Con ruedas locales preparadas se puede usar `--no-index --find-links ./wheels`.

Consulta la [configuración](CONFIGURATION.md) antes de abrir una sesión.

Comprueba `python -m ingesta --help` y `python -m merkle_tree verify --help` tras instalar. La verificación portátil de PNG funciona sin conexión con las dependencias básicas. Las solicitudes TSA opcionales requieren el extra `suite`.

## IV Browser · instalación aislada

Instala `iv-browser` 1.4.0b3 en un entorno nuevo. El despachador anterior de GigaVeritas también instala `giga`. Mantén ambas distribuciones en entornos separados. Ejecuta las comprobaciones siguientes fuera del árbol de fuentes. Ambos scripts deben apuntar al paquete instalado `iv_browser`. Para trabajar con las fuentes, usa el intérprete del proyecto con `python -m giga` desde la raíz.

```sh
command -v giga
python -c 'import sys, giga.cli, iv_browser; print(sys.executable, giga.cli.__file__, iv_browser.__file__)'
giga status --json
python -m iv_browser --help
```

## Verificación de la distribución

Desde la raíz de la distribución de GitHub, antes de instalar, ejecutar `sha256sum -c SHA256SUMS`. El caso PETI se distribuye con el repositorio y queda fuera de la rueda Python. El comando opcional `ots info` pertenece a OpenTimestamps Client. La adquisición y el control del inventario no lo requieren.
