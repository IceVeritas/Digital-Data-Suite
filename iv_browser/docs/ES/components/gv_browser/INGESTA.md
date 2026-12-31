# Ingesta y verificación autónoma

**Ingesta se inicia por separado.** El navegador inicia el conversor de PNG a PDF. Para una primera comprobación usa una carpeta de capturas nueva. Espera los informes `CONVERTED`, finaliza la sesión y guarda las firmas opcionales junto a los manifiestos antes de cerrar Ingesta.

```sh
python -m ingesta --watch_dir "$HOME/records/session-01" --output_dir "$HOME/preserved" --once --tsa-url ""
```

Las raíces deben estar separadas. Con `--once` se procesa y cierra una sola vez. Sin esa opción el vigilante conserva los archivos estables y aplaza los manifiestos modificables, firmas y pares de conversión hasta pulsar **Ctrl+C**. Espera el mensaje final y comprueba el código de salida. Cerrar la ventana de terminal puede interrumpir el proceso antes de generar las pruebas.

## Qué conservar

Copia la carpeta completa de la ejecución. `originals/` conserva los bytes y rutas nativas. `sealed/` contiene otras copias con metadatos. Un PNG puede conservar los píxeles y tener otro SHA-256. `derivatives/` conserva el PDF y el JSON de conversión. `logs/` guarda el registro operativo. En la raíz quedan `ingesta_custody_log.jsonl` y `ingesta_manifest.json`. `proofs/` contiene el árbol, el recibo y, cuando se configura, el token temporal.

Cada entrada se resuelve por `location` y `relative_path`. El manifiesto de cierre aporta una hoja adicional. Los recibos y el árbol quedan fuera del inventario para evitar referencias circulares. El número de hojas depende de los archivos. Los eventos `PREPARED` y `VERIFIED` documentan cada publicación. Mantén una copia independiente de la raíz Merkle y de los informes de firma.

Los bloqueos internos pueden quedar vacíos después del cierre. Un archivo vacío no demuestra que haya un proceso activo. No borres los bloqueos. Se reconocen por nombre reservado y contexto. La extensión `.lock` o `.tmp` por sí sola no excluye una evidencia. Los temporales de trabajo, los bloqueos del sistema y las cachés del programa quedan fuera de las áreas inventariadas. La regla de caché reconoce `__pycache__/*.cpython-<ABI>[.opt-N].pyc`. El resto de archivos recibidos sigue protegido. Separa cualquier evidencia que use un nombre interno reservado antes de activar la vigilancia.

Si aparece `IN_PROGRESS`, conserva todo. Comprueba los escritores activos, las conversiones, las firmas y los errores de integridad. Repite el comando con las mismas raíces una vez estabilizada la entrada. Una publicación preparada se recupera si coincide. Un destino inesperado, una copia alterada, archivos pendientes o una entrada vacía impiden el cierre. Si el origen ha cambiado, preserva la ejecución parcial y usa una raíz de salida nueva para otra ejecución.

## Verificar después de trasladar

```sh
run="$HOME/preserved/trasladado"
python -m ingesta --verify-run "$run"
python -m merkle_tree verify --bundle "$run"/proofs/merkle_tree_*.json --source-manifest "$run/ingesta_manifest.json"
```

El primer comando verifica sin escribir y devuelve 0 si el conjunto es coherente o 2 al fallar la verificación. Comprueba los estados individuales. Una ejecución válida puede incluir un v1 con cobertura incompleta o registros sin firma. Contrasta la identidad del firmante con [raíces independientes](MANIFEST_SIGNATURE.md). El segundo comando reconstruye el árbol y verifica los archivos. Si omites `--source-manifest` solo se comprueban las pruebas matemáticas.

Para Ingesta de Beta 2 añade `--originals-root DIR` al segundo comando. El inventario histórico depende de aquella raíz externa. No regeneres sus pruebas. Consulta la [matriz técnica](../../../EN/components/gv_browser/INGESTA.md).

Las horas UTC proceden del equipo. `--tsa-url ""` mantiene la TSA desactivada. Solicitar un sello real exige una URL explícita. La comprobación de la huella y del token almacenado no acredita por sí sola la confianza en el prestador.

## Vigilancia continua

Consulta las transiciones JSON en el registro UTC. Incluyen ejecución, expediente cuando se conoce, archivo relativo, operación, motivo, estado, reintentos, carácter transitorio y resultado. Los estados WAITING_FOR_FILE, WAITING_FOR_STABILITY, WAITING_FOR_MANIFEST, WAITING_FOR_CONVERSION y WAITING_FOR_SIGNATURE identifican qué se espera. La firma sigue siendo opcional. Tres reintentos consecutivos del mismo incidente elevan el aviso. Una huella discrepante aparece como HASH_MISMATCH. INVALID_MANIFEST, INVALID_SIGNATURE y RECOVERY_REQUIRED requieren revisión. VERIFIED con RECOVERED indica que la comprobación posterior pasó. No se repite el mensaje en cada sondeo ni se añade un evento de custodia por sondeo. Un cierre con incidencias deja IN_PROGRESS.

## Reanudación identificada

Añade `--resume-run RUN_ID` con las dos raíces originales para exigir una ejecución IN_PROGRESS concreta. Un identificador inválido, finalizado, de otra entrada o inexistente provoca un error sin abrir otra ejecución. Sin la opción se puede crear una nueva si no hay ninguna pendiente. Si hay varias, indica cuál reanudar.

El conversor registra la huella prevista antes de enlazar el PDF. Si se interrumpe entre enlace e informe, reinicia el conversor para que contraste el PNG y el PDF antes de completar la conversión. Ingesta conserva en su área privada los bytes sellados preparados. Nunca borres manualmente el registro, el área de trabajo ni los bloqueos para forzar el cierre.

## Control de expedientes con sello

En el entorno de revisión de Beta 3, `--verify-run` devolvió un error al interpretar `message_imprint` en un proceso nuevo. Para el control de integridad del [caso PETI](../../../../examples/real-world-peti-2026-12-29/README.md) se utilizó `python -m iv_browser.temporal RUN --require integrity`. El resultado `IMPRINT_ONLY` limita la comprobación temporal a la impronta.
