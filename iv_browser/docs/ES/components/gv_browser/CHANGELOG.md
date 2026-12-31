# Historial de IV Browser

[English](../../../../CHANGELOG.md) · [Guía de uso](USER_GUIDE.md)

## 1.4.0 Beta 3 — Unreleased

IV Browser (IceVeritas Browser) usa iv-browser e iv_browser.

- Se documentó la utilización operativa del [caso PETI](../../../../examples/real-world-peti-2026-12-29/README.md) y se incorporaron comprobaciones de integridad, custodia, Merkle y vinculación OTS. La comprobación posterior con cabeceras del nodo local Bitcoin Core confirmó las cuatro atestaciones, los cuatro hashes de cabecera y las cuatro pruebas de trabajo. Las [notas de publicación](../../../../RELEASE_NOTES.md) distinguen los resultados del expediente de las validaciones controladas.
- La lista de paquetes de distribución se ajustó a los módulos presentes en el exportado autónomo.

La [verificación portátil](TEMPORAL.md) comprueba el intercambio RFC 3161, las versiones OTS y, opcionalmente, cabeceras locales de Mainnet. Las atestaciones mixtas quedan como parciales. Se añadió la conservación opcional de TSQ y TSR y se adaptó Bitcoin RPC 1.1.0 de Web Audit.

La [validación sin red](VALIDATION.md) distingue integridad, CMS, confianza explícita, revocación local y acreditación RFC 3161. Se conserva el comportamiento predeterminado.

Se corrigieron las dimensiones IHDR de las capturas X11 y el encuadre de página completa al ocultarse las barras de desplazamiento de Chrome.

Se separaron originales, copias selladas y derivados PDF conservando rutas nativas, hashes y píxeles. El cierre comprueba el inventario portátil y el registro de custodia en dos fases. La TSA requiere una URL explícita.

- El conversor contrasta el PNG gestionado con su manifiesto antes de renderizar y preserva los registros de conversión confirmados. Se excluyen bloqueos propios y se incluyen evidencias `.lock` y `.tmp`.

- Se añadieron transiciones UTC con ruta, operación, reintentos acotados antes del escalado y resultado de recuperación. Se comprueba la salida aunque no cambie la entrada.

- Se añadió reanudación explícita por identificador y protección del cierre anterior. Se recuperaron sellados preparados e informes PDF interrumpidos sin reemplazar evidencias.

## 1.4.0 Beta 2 · Unreleased

- Implementadas la firma separada y la verificación v2 junto a v1. Se informa por separado del cálculo criptográfico sobre los atributos CMS y de la huella del manifiesto. Se comprueban PNG, MHTML, JSON y TXT de cada captura v2.

- Los expedientes nuevos usan v2. El controlador serializa JSON y TXT una vez, calcula las huellas de los bytes definitivos y comprueba los cuatro archivos antes de publicar el manifiesto.

- El conversor, la ingesta y el lector Merkle de la raíz reconocen v2.

- Las discrepancias, rutas inseguras y referencias ambiguas prevalecen sobre ausencias y cobertura limitada. Si se solicitan raíces de confianza, la CLI exige una cadena válida para devolver éxito.

## 1.4.0 Beta 1 · Sin publicar

**Implementado.** Transición de GV Browser a GV Tekmerion. La distribución autónoma `1.4.0b1` incluye controlador, configuración manual por defecto, conversor, bloqueos y firma. La CLI `giga` ofrece adquisición, estado local, firma, inspección y verificación. Chromium se busca en PATH o se indica mediante una ruta explícita. Se corrigió el import de expresiones regulares para localizar ventanas por proceso hijo.

El código de origen ya contenía el firmador CMS/PKCS#7 y un despachador compartido. No consta aquí su fecha de incorporación inicial. Este hito registra su empaquetado independiente. Se mantienen los identificadores de los esquemas v1 y los registros históricos.

## 1.3.2-x11-beta · 13 de diciembre de 2026

GV Browser integró el inicio y cierre del vigilante recursivo de PNG. El conversor revisa imágenes existentes y nuevas, espera su estabilidad y genera derivados PDF con registros de procedencia. Conserva los PNG y el manifiesto. En esta etapa ya se documentan cuatro modalidades X11. No se asigna una fecha inicial sin acreditar a las capturas de ventana y escritorio.
