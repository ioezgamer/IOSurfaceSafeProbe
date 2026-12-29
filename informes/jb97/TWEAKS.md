# Personalización en iPhone14,3 / iOS 27.0, sin jailbreak

Qué se puede de verdad con iconos, Dock y personalización del sistema en este aparato y este
build, con una app firmada por SideStore con Apple ID gratuito. Investigado contra fuentes
actuales, no de memoria: iOS 26 y 27 son muy posteriores al corte de conocimiento.

## El resumen, por si no lees más

| | Alcanzable |
|---|---|
| **Iconos** | **~80–85 %** |
| **Dock** | **~15–20 %** |

Casi todo lo que se puede está en los iconos. En el Dock, casi nada.

## Lo implementado: iconos alternativos de la app

Es lo único del encargo soportado **del todo** por Apple. No depende de ningún fallo, no escribe
fuera del contenedor, y no se rompe cuando Apple parchea algo.

Cuatro variantes nuevas (rojo, verde, ámbar, sigilo) en la misma familia que el icono original.
Se eligen desde la pantalla Tweaks y el cambio sobrevive a reinicios.

Detalles que importan:

- El cableado va por `ASSETCATALOG_COMPILER_APPICON_NAME`,
  `ASSETCATALOG_COMPILER_ALTERNATE_APPICON_NAMES` e `..._INCLUDE_ALL_APPICON_ASSETS` en
  `project.yml`. **No** por `INFOPLIST_KEY_*`: `CFBundleIcons` es un diccionario anidado que no
  cabe en una, y Apple dice expresamente que esas claves no se editan a mano.
- El nombre que se pasa a `setAlternateIconName:` es el del `.appiconset`, **letra por letra**.
- Los PNG van a 1024×1024 **sin canal alfa**. (Nota: el `AppIcon.png` original sí tiene alfa.
  No bloquea nada al instalar por SideStore, pero no es conforme.)
- `preparar-bundle.sh` verifica que las cuatro entradas llegaron al `Info.plist`. Mismo modo de
  fallo que ya costó una IPA inservible con `UIFileSharingEnabled`: si alguien renombra un
  `.appiconset`, actool no falla, simplemente no emite la entrada.
- **La alerta del sistema al cambiar el icono no se puede quitar** por vía soportada. Lo que
  circula es API privada; no se usa, porque rompe la app en cuanto Apple cambia el selector.
- Descartado dentro de esta vía: los ficheros `.icon` de Icon Composer. El CI fija Xcode 26.3,
  justo la versión con informes de que `setAlternateIconName` falla con `.icon`, e Icon Composer
  es solo macOS.

Opcional y no implementado: variantes claro/oscuro/teñido por icono, con la clave `appearances`
en el mismo `Contents.json`. Si no se dan, iOS se las inventa.

## Lo que es nativo: no hay nada que programar

- **Mantener pulsado > Editar > Personalizar**: modos Predeterminado, Oscuro, Transparente y
  Teñido con cuentagotas, más iconos grandes sin etiqueta. Global, no por app.
- **Ajustes > Apariencia > Liquid Glass** (novedad de 27.0): deslizador de transparencia. El Dock
  hereda ese nivel. **Es lo más cerca que vas a estar de «cambiar el Dock» sin tocar nada.**
- **Contenido del Dock**: arrastrando. Cuatro elementos; una carpeta cuenta como uno.
- **Colocación libre con huecos** en la cuadrícula.
- **Atajos > Abrir app > Añadir a pantalla de inicio**: icono propio para cualquier app, sin
  exploits ni perfiles. Manual, uno por app, y no sustituye el icono original.
- Aviso: con *Reducir transparencia* o *Aumentar contraste* activos, el estilo Transparente
  pierde el efecto. Y los iconos hechos con Atajos **no** reciben Claro/Teñido: si los mezclas,
  cantan.

## Lo descartado, y por qué

| Vía | Motivo | Cerrado en |
|---|---|---|
| Nugget / sparserestore / BookRestore | «DO NOT USE THIS ON iOS 27! It will most likely result in data loss» | iOS 27 |
| Tweaks de MobileGestalt por la ruta Nugget | «not supported on iOS 26.2+. It will never be supported» | iOS 26.2 |
| TrollStore y todo lo que dependa de él | Tope 17.0; 17.0.1+ «will NEVER be supported» | iOS 17.0.1 |
| Cyanide / SBCustomizer (Dock, columnas, filas) | Rango 17.0–18.7.1 y 26.0–26.0.1. 27.0 fuera | fuera de rango |
| Terminus en este aparato | Soporte por pareja exacta aparato+build; iPhone14,3 no está | nunca lo soportó |
| Samae | Su backend para 27.0–27.2.1 **es** Terminus | — |
| `com.apple.homescreenlayout` con clave Dock | Exige supervisar el iPhone: borrarlo entero + Mac con Apple Configurator, y deja el layout bloqueado | inasumible |
| Dock: huecos, tamaño, filas, fondo, ocultarlo | Exige inyección en SpringBoard | jailbreak |
| Tematizar iconos del sistema (estilo WinterBoard) | Exige escritura en /System y /Applications | jailbreak con root |

Sin verificar, y por eso sin código: perfiles `.mobileconfig` con payload de Web Clip. Apple
documenta la clave `Icon`, pero no hay fuente que cubra iOS 27, hay contradicción de tamaños
entre dos páginas de Apple, y un radar abierto dice que un Web Clip apuntando a un esquema de app
falla a partir de la segunda apertura. **Hay que probarlo a mano antes de escribir nada.**

## La pantalla de MobileGestalt que ya existía

**No está muerta por iOS 27. Está muerta por el App Group, y puede que lleve muerta desde el
primer día.**

La técnica sigue viva: worse_query declara «iOS 26.0 – 26.7.2 / 27.2», y 27.0 está dentro. Lo que
falta es el requisito. `IOSurfaceSafeProbe.entitlements` pide `group.1669a1048b00156e.1` a `.5`,
que son los grupos de **FlareStore**. SideStore con Apple ID gratuito reescribe los grupos a su
propio formato, así que esos cinco no se conceden, `wq_app_group()` no encuentra contenedor, y la
pantalla no puede ni leer el plist.

**Compruébalo tú:** abre CacheWipe y mira el mensaje de estado de esa sección.

Tres defectos corregidos, y los tres eran afirmaciones falsas:

1. La verificación tras escribir comprobaba que la clave **existiera**, no su valor. Una clave que
   ya estaba con el valor viejo contaba como éxito y el recuento «(N ok)» salía inflado.
2. Sin App Group, la vista ofrecía un botón de cargar que no podía funcionar nunca. Ahora hay una
   tarjeta que explica el motivo real.
3. El diálogo de aplicar no decía que el plist se reescribe entero (`.atomic`, inodo nuevo,
   propietario la app) y acto seguido se marca `UF_IMMUTABLE`. Sobre MobileGestalt esa
   combinación es la receta clásica del bucle de arranque que solo se sale restaurando el
   aparato. Ahora lo dice.

Una cosa que **no** era defecto, al contrario de lo que apuntó el análisis automático:
`respring()` sí tiene rama de fallo y en sandbox imprime «reboot manually», que es correcto.

## Lo que queda fuera, dicho de una vez

Todo lo estructural del Dock. El icono real dentro del bundle de otra app. Tematizar apps del
sistema. Quitar la alerta de cambio de icono. Y cualquier cosa que pase por TrollStore, por
supervisión MDM o por jailbreak: en un iPhone 13 con 27.0, ninguna de las tres existe.

Para iconos a medida de **otras** apps sin jailbreak hay una vía viva en 27.0 (hotd0g, un 0-day
de julio de 2026 aún sin parchear, que usa Facet). No se ha portado: es un 0-day que muere el día
que Apple lo cierre, lo que coloca es un lanzador Web Clip y no el icono real de la app, y no está
verificado en iPhone14,3. Si te interesa, la prueba barata es instalar Facet por SideStore y ver
si funciona en tu aparato antes de portar una sola línea.
