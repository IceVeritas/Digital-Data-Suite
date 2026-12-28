# Datos de ejemplo (`ejemplos/`)

Esta carpeta contiene únicamente **datos ficticios o debidamente anonimizados** con fines de prueba, demostración y validación técnica del generador de informes HTML.

## Aviso importante

- **No contiene datos reales:** Ninguno de los archivos `.eml` o `.json` de este directorio corresponde a comunicaciones reales, personas identificables ni registros privados de custodia.
- **Separación de entornos:** Los archivos reales y los manifiestos privados (`eml_manifest_privado_*.json`, `informe_privado.html`, etc.) deben permanecer estrictamente fuera de esta carpeta (por ejemplo, en `privado/`, excluida de Git mediante `.gitignore`).

## Propósito

Estos archivos permiten:

1. Probar el script generador del informe HTML sin tocar los datos originales.
2. Verificar el correcto mapeo de campos entre el manifiesto JSON y la interfaz visual (por ejemplo: `from_hdr`, `to_hdr`, `cc_hdr`, `ruta_relativa_origen` e `inicio_mbox_from`).
3. Reproducir pruebas de formato, agrupación por hilos y filtros antes de aplicar cambios sobre el archivo privado de trabajo.

## Nota de uso

Si vas a añadir nuevos ejemplos a esta carpeta, utiliza siempre direcciones ficticias del tipo `usuario@ejemplo.com`, `info@empresa-ejemplo.test` o dominios reservados (`.example`, `.test`), y evita incluir rutas locales reales de tu equipo o metadatos identificativos.
