[English](#en) · [Español](#es) · [Български](#bg) · [Русский](#ru)

<a id="en"></a>

# IV Browser

**Forensic Web Acquisition Browser** · IceVeritas Browser · IceVeritas · Digital Data Suite

**1.4.0 Beta 3** · Linux X11 · Python 3.10+

IV Browser lets an operator capture a web page, part of it, a Chromium window or a desktop region. New v2 records bind PNG, MHTML, metadata JSON and TXT to individual SHA-256 digests. A separate worker creates PDF derivatives. The operator can sign the finished manifest and inspect the signature without opening a browser.

**Historical v1 records.** Before relying on a result, read the [verification limits](../docs/EN/components/gv_browser/MANIFEST_SIGNATURE.md). Even with a valid signature and matching PNG and MHTML hashes, v1 metadata lacks a digest. Verification reports `INTEGRITY_INCOMPLETE` and exits with code 2. Beta 3 has been tested against real artifacts (including RFC 3161 `.tsr` timestamp tokens and Merkle proof JSON manifests); broader cross-platform and automated end-to-end validation remains ongoing.

[Offline strict verification](../docs/EN/components/gv_browser/VALIDATION.md) · [Install](../docs/EN/components/gv_browser/INSTALLATION.md) · [User guide](../docs/EN/components/gv_browser/USER_GUIDE.md) · [Technical index](../docs/EN/components/gv_browser/README.md) · [Change history](../CHANGELOG.md)

After installation, these checks do not start an acquisition.

```sh
giga --version
giga status
giga browser --help
python -m ingesta --help
```

[Ingesta](../docs/EN/components/gv_browser/INGESTA.md) runs separately. It preserves original bytes and builds a portable run with sealed copies, derivatives, custody and Merkle proofs. Verify a transferred run with `python -m ingesta --verify-run DIR`.

See the [v1/v2 comparison](../docs/EN/components/gv_browser/FILE_FORMATS.md).

This document defines the standalone boundary of the `iv_browser/` component. See the repository [license](../LICENSE). The predecessor code comes from the [GigaVeritas Digital Evidence Framework](https://github.com/IceVeritas/GigaVeritas-Digital-Evidence-Framework).

<a id="es"></a>

## Español

**IV Browser 1.4.0 Beta 3** permite adquirir contenido web en Linux X11, conservar PNG, MHTML, JSON y TXT con huellas SHA-256 en v2 y generar derivados PDF independientes. La firma del manifiesto es opcional. **IV Browser 1.4.0 Beta 3** permite adquirir contenido web en Linux X11, conservar PNG, MHTML, JSON y TXT con huellas SHA-256 en v2 y generar derivados PDF independientes. La firma del manifiesto es opcional. Beta 3 ha pasado pruebas reales con archivos verificables (incluyendo tokens de sellado temporal RFC 3161 `.tsr` y manifiestos JSON de Merkle); la validación automatizada y multiplataforma sigue en curso.

[Ingesta y verificación autónoma](../docs/ES/components/gv_browser/INGESTA.md) se ejecutan por separado. Conserva la carpeta completa de cada ejecución.

**Verificación v1.** Incluso con firma válida y huellas coincidentes, el JSON de metadatos carece de huella en el manifiesto. El resultado global es `INTEGRITY_INCOMPLETE` y el código de salida es 2.

[Verificación estricta sin red](../docs/ES/components/gv_browser/VALIDATION.md) · [Instalación](../docs/ES/components/gv_browser/INSTALLATION.md) · [Guía de uso](../docs/ES/components/gv_browser/USER_GUIDE.md) · [Documentación operativa](../docs/ES/README.md) · [Historial](../docs/ES/components/gv_browser/CHANGELOG.md)

<a id="bg"></a>

## Български

В процес на разработка.

<a id="ru"></a>

## Русский

Находится в разработке.