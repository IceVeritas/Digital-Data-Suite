# Firma, inspección y verificación

La firma separada protege los bytes exactos del manifiesto. El alcance indirecto depende de las huellas declaradas.

| Cobertura | v1 | v2 |
|---|---|---|
| PNG y MHTML | Nombre y SHA-256 | Nombre y SHA-256 |
| JSON de metadatos | Solo nombre | Nombre y SHA-256 |
| Acta TXT | Sin referencia | Nombre y SHA-256 |
| PDF, JSON de conversión y registro de eventos | Fuera de la firma | Fuera de la firma |

No se asignan huellas retroactivas. Los metadatos v1 legibles se indican como `NOT_HASHED_BY_SCHEMA`.

## Precedencia y código de salida

| Estado de archivos | Criterio | Código de `verify` |
|---|---|---|
| `INTEGRITY_INVALID` | Estructura o esquema inválido, huella ausente o mal formada, ruta insegura o ambigua, o discrepancia comprobada | 2 |
| `INTEGRITY_INCOMPLETE` | Sin invalidez comprobada, pero con cobertura limitada v1, archivos ausentes o lectura inestable | 2 |
| `INTEGRITY_COMPLETE` | Coinciden los cuatro archivos de cada captura v2, pero falla la firma, el certificado, la identidad o la confianza solicitada | 2 |
| `INTEGRITY_COMPLETE` | Coinciden los cuatro, el manifiesto es estable y se superan la firma y los demás controles exigidos | 0 |

Prevalece la invalidez sobre la falta de cobertura, incluso en v1. Un error estructural detiene el recorrido de referencias. En un manifiesto bien formado se comprueba cada archivo. `signature_math_status` puede ser `VALID` para los atributos CMS aunque se haya alterado el manifiesto. Revisa también la huella y `signature_status`. Sin raíces solicitadas, el código 0 puede coexistir con `TRUST_NOT_CHECKED`. Si indicas `--trust-roots`, se exige `CERTIFICATE_CHAIN_VALID`.

## Procedimiento

Con el expediente terminado, usa un PKCS#12 separado y raíces PEM de confianza aportadas por el operador. Los ejemplos presuponen una terminal para introducir la contraseña de forma oculta.

```sh
record="$HOME/records/session-01/IV-0001"
giga inspect browser-manifest --p12 "$HOME/keys/signer.p12"
giga sign browser-manifest --manifest "$record/manifest.json" --p12 "$HOME/keys/signer.p12"
giga inspect browser-manifest --signature "$record/manifest.json.p7s"
giga verify browser-manifest --manifest "$record/manifest.json" --trust-roots "$HOME/keys/roots.pem"
```

La contraseña se busca en `--p12-pass-file`, después en `GIGA_MANIFEST_P12_PASSWORD` y finalmente en la terminal. El archivo debe ser regular, sin enlace simbólico ni permisos para grupo u otros, por ejemplo 0600. Evita exponer contraseñas en argumentos o variables compartidas.

La firma CMS/PKCS#7 separada en DER protege los bytes exactos del manifiesto, incluidos espacios y saltos de línea. El firmador comprueba estructura y certificado, sin recalcular las huellas de los archivos. Requiere RSA de al menos 2048 bits, certificado vigente y usos compatibles. Usa SHA-256 y PKCS#1 v1.5. Si existe una firma compatible puede devolver `ALREADY_SIGNED`. No sobrescribe una firma distinta. Conserva cada versión del manifiesto con su firma. Usa `--signature` para indicar otro archivo.

## Leer el informe

1. Revisa `manifest_schema_status`, `manifest_snapshot_status` y `errors`. Investiga cambios durante la lectura o referencias inseguras.
2. Distingue `signature_status` de `manifest_integrity`. Comprueba `SIGNATURE_VALID` y `MANIFEST_INTEGRITY_MATCH`.
3. Comprueba vigencia, usos e identidad. Para contrastar una huella independiente usa `--expected-cert-sha256`. Inspeccionar el certificado no prueba la integridad del expediente.
4. Distingue `CERTIFICATE_CHAIN_VALID`, `CERTIFICATE_CHAIN_UNTRUSTED` y `TRUST_NOT_CHECKED`. Las raíces ausentes, vacías o ilegibles pueden dejar la confianza sin comprobar. La validación es local. La revocación y el sellado temporal requieren [comprobaciones adicionales](VALIDATION.md).
5. Examina `artifact_checks` elemento por elemento. Se recalculan las huellas de PNG y MHTML y, en v2, las del JSON y el TXT. Investiga cualquier ausencia, ruta ambigua, error de lectura o discrepancia. El PDF, su registro de conversión y el log quedan fuera de esta verificación.

[Seguridad y limitaciones](SECURITY.md) · [Referencia técnica](../../../EN/components/gv_browser/MANIFEST_SIGNATURE.md)

[Ingesta](INGESTA.md) conserva `manifest.json` y la firma contigua `manifest.json.p7s` sin alterar sus bytes. Para repetir la comprobación tras el traslado usa `RUN_ID/originals/IV-0001` y raíces de confianza independientes. El resultado portátil no amplía la cobertura CMS a registros, PDF o sellados.
