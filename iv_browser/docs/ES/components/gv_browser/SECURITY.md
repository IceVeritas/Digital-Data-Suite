# Seguridad y límites de interpretación

Usa un escritorio aislado y un directorio con permisos restringidos. El perfil persiste y puede contener sesiones y cookies. Mantén privado el puerto CDP. El controlador accede por la interfaz local y arranca Chromium con `--remote-allow-origins=*`. Evita redirecciones de puerto y procesos locales no fiables.

La navegación y las consultas DNS pueden producir tráfico externo. Los comandos opcionales pueden usar servicios de sellado, calendarios o un cliente de nodo local. Estas operaciones son independientes de las pruebas sintéticas.

Protege los originales, el perfil, el PKCS#12 y el registro de eventos. Las URL, las consultas DNS, las notas, el MHTML y las capturas pueden contener información privada. Examina copias en un entorno aislado. Conserva aparte cualquier versión anonimizada.

| Concepto | Alcance |
|---|---|
| Integridad | Las huellas coincidentes permiten contrastar bytes frente a una referencia. |
| Autenticidad | La firma relaciona el manifiesto con una clave. La identidad y el control efectivo de la clave requieren comprobaciones independientes. |
| Procedencia | Los identificadores y registros describen relaciones declaradas entre archivos. |
| Preservación | Las escrituras exclusivas reducen sobrescrituras. Se necesitan controles de acceso, copias y revisiones posteriores. |
| Cadena de custodia | Documenta responsables, accesos, entregas y cambios de almacenamiento fuera de la aplicación. |
| Veracidad y valor probatorio | Una captura puede reproducir información errónea. Su interpretación exige contexto y corroboración. No se afirma certificación, conformidad normativa ni admisibilidad judicial. |

Persisten riesgos de expedientes parciales, errores de registro y cambios entre operaciones. El uso operativo documentado en PETI no cubre todas las condiciones de interrupción y recuperación. Beta 3 no identifica el extremo remoto efectivo ni conserva certificados TLS de sitios web. No se reivindica conformidad eIDAS ni se garantiza la admisibilidad judicial.

Los bloqueos coordinan procesos cooperantes. No impiden cambios externos. El controlador vuelve a comprobar las huellas antes de actualizar el índice y el verificador revisa la identidad de los archivos al finalizar. Una copia idéntica sustituida antes de iniciar la verificación no se distingue por su huella. Si aparece `RECORD_BUSY`, espera al cierre de la escritura y revisa el manifiesto antes de firmar. La firma comprueba la estructura y el certificado. Verifica los archivos después de firmar.

Protege una referencia independiente de la raíz Merkle. Verifica una copia de solo lectura y usa material de confianza local. Conserva los bloqueos y restringe el acceso a la salida. La [política de Ingesta](INGESTA.md) distingue integridad del traslado, cobertura nativa y confianza temporal.
