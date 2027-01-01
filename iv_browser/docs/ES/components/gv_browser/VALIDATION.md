# Política de validación local · IV Browser 1.4.0b3

La opción elegida define la pregunta que responde la CLI. Sin las opciones nuevas se conserva la interfaz heredada. Los alias almaz-manifest y tekmerion-manifest siguen disponibles. Use un entorno con los requisitos del proyecto.

```sh
giga verify browser-manifest --manifest RECORD/manifest.json --integrity-json
giga verify browser-manifest --manifest RECORD/manifest.json --policy TRUST/cms.json
python -m ingesta --verify-run RUN --integrity-json
python -m ingesta --verify-run RUN --policy TRUST/positive.json
```

```json
{
  "signer_roots": "root.pem",
  "signer_sha256": "<SHA256 signer DER>",
  "tsa_roots": "root.pem",
  "tsa_policy": "1.3.6.1.4.1.4146.2.2",
  "require_timestamp": true,
  "request": "positive.tsq",
  "response": "positive.tsr",
  "allowed_algorithms": ["RSA-SHA256"],
  "revocation": {
    "<SHA256 signer DER>": {"ocsp": "good.ocsp"},
    "<SHA256 TSA DER>": {"crl": "leaf.crl"},
    "<SHA256 intermediate DER>": {"crl": "ca.crl"}
  }
}
```

## Configuración

El ejemplo muestra el perfil de laboratorio con una variante OCSP. Sustituya los marcadores por huellas hexadecimales minúsculas de los certificados DER. Autorice por un canal independiente cada raíz PEM, la huella del firmante y el OID de la TSA. Custodie el perfil y todas sus entradas fuera del expediente y de la carpeta de registro. Las rutas relativas parten del perfil. Las claves desconocidas de primer nivel se rechazan. La CLI de política excluye las opciones heredadas de ancla y huella.

El modo estricto requiere firmas CMS, registros v2 completos, cadena válida y estado de cada certificado salvo el ancla. Seleccione exactamente una CRL completa directa o una respuesta OCSP directa del emisor en DER por huella. Se exige thisUpdate ≤ instante pertinente < nextUpdate. Sin cobertura histórica no se puede afirmar ausencia de revocación. No hay consultas ni raíces automáticas. RSA de al menos 2048 bits y SHA-256 son el único perfil admitido. Una lista vacía de algoritmos impide aceptar. Se exige digitalSignature y, por decisión local, codeSigning para el firmante y exclusivamente timeStamping crítico para la TSA.

Por defecto se exige sello. Para verificar un manifiesto aislado, use cms.json con require_timestamp en false. Esto permite también un cierre sin TSA. Si existe sello en el cierre, siempre se verifica. La solicitud y la respuesta completas deben conservarse externamente. El .tsr del expediente contiene solo el token. Un cierre heredado sin esos auxiliares no permite comprobar todo el intercambio.

El perfil TSA predeterminado es `cp14`. La opción explícita `"tsa_profile": "interop-v1"` aplica una política distinta de interoperabilidad solo a la TSA. Compruebe el perfil y la huella de la política antes de aceptar el resultado.

## Decisión y diagnóstico

El resultado iceveritas.validation.v1 separa integrity, portable o manifest, records y tsa. Cada registro incluye cobertura, firma matemática, coincidencia de contenido cuando se calculó, identidad, vigencia, ruta y revocación. timestamp_validity y temporal_evidence distinguen una impronta de una prueba de existencia. El perfil se identifica por su SHA-256. Se detiene la decisión en el primer impedimento. NOT_CHECKED indica un control no completado, NOT_CONFIGURED ausencia de servicio, NOT_APPLICABLE que el objeto no tiene ese mecanismo.

| Modo o decisión | Código | Interpretación |
|---|---:|---|
| --integrity-json · INTEGRITY_ONLY | 0 | Control estructural y binario. Consulte portable.records para firmas ausentes. En manifiestos aislados se evalúan los archivos. |
| --policy · STRICT_ACCEPTED | 0 | Aceptación solo para el perfil autorizado. Compruebe además require_timestamp y la huella del perfil. |
| --policy · INTEROP_ACCEPTED | 0 | Aceptado con el perfil TSA interop-v1. |
| INVALID | 2 | Inconsistencia detectada, por ejemplo CMS_CONTENT_MISMATCH o REVOKED. |
| POLICY_REJECTED | 2 | Incumplimiento, por ejemplo SIGNATURE_MISSING, TIMESTAMP_REQUIRED o SIGNER_MISMATCH. |
| INDETERMINATE | 3 | Falta evidencia aplicable, por ejemplo REVOCATION_MISSING o TSA_TRANSCRIPT_MISSING. |

Los errores de sintaxis de la CLI devuelven 2. Un error de lanzamiento o salida sin JSON válido tampoco acredita nada. v1 conserva su cobertura parcial. El modo portátil mantiene los requisitos físicos y de custodia heredados y puede rechazar una firma rota antes de examinar la ruta. Para diagnosticarla por separado, use la orden del registro.

La firma vincula bytes y la huella autorizada vincula el certificado seleccionado. La identidad civil requiere verificación adicional. La hora declarada y signingTime no sustituyen genTime. Se valida en genTime solo tras acreditar la TSA y la vinculación a ingesta_manifest.json. En otro caso permitido se usa el reloj de verificación. El sello no establece la hora exacta de captura ni la veracidad del contenido. El laboratorio no acredita cualificación jurídica ni certificación.
