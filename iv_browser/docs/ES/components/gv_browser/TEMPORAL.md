# Verificación temporal portátil · 1.4.0b3

El comando instalado equivale a `python -m iv_browser.temporal`. RUN es la carpeta completa de la ejecución finalizada de Ingesta. Usa el [perfil estricto](VALIDATION.md) con raíces, pin, política de TSA y revocación independientes. Mantén las rutas relativas al JSON del perfil, por ejemplo request=../exchange/request.tsq y response=../exchange/response.tsr. El acceso a Bitcoin Core está desactivado por defecto.

```sh
iv-verify-temporal RUN --require integrity
iv-verify-temporal RUN --require rfc3161 --policy trust/strict.json \
  --ots first.ots --ots updated.ots --save review-01
iv-verify-temporal RUN --require ots --ots first.ots --ots updated.ots
iv-verify-temporal RUN --require both --policy trust/strict.json \
  --ots first.ots --ots updated.ots --expect-binding SHA256
```

Sustituye SHA256 por la huella de binding.json conservada por un canal independiente. Ordena los --ots de más antiguo a más reciente. Solo una nueva versión que prolonga las ramas pendientes y conserva las demás satisface el control de continuidad. La raíz del recibo debe coincidir con la reconstruida. Un archivo OTS aislado sobre la misma raíz no demuestra el historial. Para detectar cambios incluso entre compromisos equivalentes comprueba la referencia externa de toda la secuencia.

| --require | Criterio de éxito |
|---|---|
| integrity | Control documental y del inventario. Revisar la cobertura de cada registro. |
| rfc3161 | Aceptación bajo el perfil TSA seleccionado (cp14 o interop-v1) con sello válido sobre el manifiesto de cierre. |
| ots | Estructura y vinculación a la raíz. OTS_BOUND_ONLY incluye recibos pendientes. |
| bitcoin | Todas las ramas comprobadas frente a Bitcoin Core local. |
| both | Predeterminado. Exige rfc3161 y bitcoin. |

El JSON iceveritas.temporal.v1 enumera por separado los controles. Un código 0 se limita al criterio elegido. El 1 señala un error de operación, el 2 invalidez o incumplimiento, el 3 información insuficiente y el 4 verificación parcial. Una contradicción en los archivos aportados impide la aceptación. Sin política solo se puede comprobar la impronta de un token presente. Sin nodo, NOT_CHECKED o PENDING impiden confirmar Bitcoin. No se usa un informe guardado como acreditación actual. Solo tras autorización añade --core para consultar por bitcoin-cli las cabeceras de Mainnet mediante RPC local de lectura. No se contactan calendarios desde el verificador.

## Conservación

En un cierre futuro autorizado con --tsa-url, añadir --tsa-archive con una ruta externa nueva. El directorio padre debe existir. Se guardan los cuerpos originales de solicitud y respuesta antes de interpretar el DER, sin cabeceras HTTP. Requiere el extra suite. Si no hay respuesta solo podrá conservarse la petición. El cierre heredado sin esa opción no guarda el intercambio completo. Una respuesta íntegra y el token del expediente son archivos distintos.

--save exige un directorio externo nuevo. Allí se conservan los objetos leídos, el informe, binding.json y SHA256SUMS. Verifica desde dentro con `sha256sum -c SHA256SUMS`. La huella de binding.json cubre los bytes de los objetos capturados, incluidos los OTS numerados. El inventario tiene que custodiarse externamente. No demuestra por sí solo el origen. Guarda además la ejecución completa, el perfil autorizado, sus entradas públicas y los informes de actualización. Conservar cada versión y todos los diagnósticos. No incluir claves ni credenciales.

Para comprobar una transferencia, mueve el expediente completo con sus pruebas, transfiere el intercambio binario y las versiones OTS, y aporta desde un canal independiente el perfil con las anclas autorizadas. Repite con las mismas entradas y la huella esperada. No uses las rutas históricas de un informe como orígenes de confianza. La fecha del sello y la confirmación de una atestación son observaciones independientes.

## Objeto del recibo

El [caso PETI](../../../../examples/real-world-peti-2026-12-29/README.md) utiliza un recibo OTS sobre el SHA-256 del archivo JSON del árbol. El modo `--require ots` de Beta 3 espera la raíz interna y devuelve `OTS_ROOT_MISMATCH` para ese recibo. La comparación correcta en este caso se realiza con la huella del archivo completo.
