# Referencia de comandos

Usa `giga` o `python -m giga`. Si necesitas `--config ARCHIVO`, colócalo antes del comando.

```sh
giga --version
giga --help
giga status --json --module browser --module browser-signature
giga browser --help
giga sign browser-manifest --help
giga inspect browser-manifest --help
giga verify browser-manifest --help
```

| Opción de adquisición | Función y valor inicial |
|---|---|
| `--watch-dir` | Directorio obligatorio de expedientes y vigilancia recursiva. Se crea si falta. |
| `--prefix` | Prefijo `IV`. Evita separadores de ruta. |
| `--start-index` | Primer número, por defecto 1. Se omiten carpetas existentes. |
| `--profile-dir` | Perfil persistente `~/.local/share/GigaVeritas/BrowserProfiles/GV-Forensic`. |
| `--port` | Puerto local de CDP, por defecto 9222. |
| `--browser-bin` | Ejecutable preferente. Si no está disponible, se busca en PATH. |
| `--url` | URL inicial `about:blank`. La lista activa solicita su primera entrada a continuación. |

`status` admite varios `--module`. Revisa cada elemento de `components`. Un resultado `MISSING` puede coexistir con código 0. El código 2 indica argumentos incorrectos, error controlado o criterios de verificación incumplidos. El 127 indica que el despachador no pudo localizar o iniciar el intérprete o script. Otros fallos del proceso mantienen su propio código.

[Uso](USER_GUIDE.md) · [Matriz de resultados y códigos de v1 y v2](MANIFEST_SIGNATURE.md)

La CLI conserva el JSON y el código del verificador. Solo v2 puede devolver 0 en verificación. Una firma v1 válida mantiene el código 2 por cobertura limitada.

Las formas obsoletas `giga almaz`, `almaz-manifest`, `giga tekmerion` y `tekmerion-manifest` se redirigen con un aviso en stderr. Usa `giga browser` y `browser-manifest`. Inicia [Ingesta](INGESTA.md) por separado mediante `python -m ingesta`. Comprueba el expediente con `python -m ingesta --verify-run DIR`.

`python -m ingesta --watch_dir DIR --output_dir RAIZ --resume-run RUN_ID --tsa-url ""` exige reanudar la ejecución abierta indicada. Añade `--once` para un único pase de cierre. Usa `--verify-run DIR` por separado sobre la ejecución cerrada. Consulta la [guía de reanudación](INGESTA.md).
