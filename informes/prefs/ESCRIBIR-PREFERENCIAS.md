# Escribir las preferencias de otra app: por que no es un canal

Pregunta que mandaba, contestada primero porque si salia que no, lo demas sobraba:
**si se escribe directamente el .plist de `Library/Preferences` de otra app, llega eso a la app?**

## Respuesta: no de forma fiable

El fichero no es el dueno de la copia vigente. En iOS, `NSUserDefaults` y `CFPreferences` no leen
el fichero: le piden el dominio por XPC a **cfprefsd**, que lo mantiene en memoria y lo vuelca a
disco cuando le conviene. Lo que hay en el .plist es lo ultimo que se escribio, no el estado que
la app ve.

Apple lo dice por escrito, dos veces:

> "preference data is cached after it is first read. Changes made externally are not
> automatically incorporated."
> — documentacion de `CFPreferencesAppSynchronize`

> "Don't access the files of the defaults database directly from the file system. Modifying one of
> the underlying files directly may cause data loss, a delay in changes being available, or an app
> crash."
> — documentacion de `UserDefaults`

Asi que una escritura por debajo puede (a) ser ignorada porque cfprefsd ya tiene el dominio
cacheado, o (b) ser pisada cuando el demonio vuelque su copia. Y sin jailbreak no hay forma
documentada de obligarle a releer: no se le puede matar desde el sandbox de una app de terceros y
no hay API publica para invalidar el dominio de OTRA app.

## Los cuatro reparos del refutador

Importan porque cambian el grado de certeza, no la conclusion.

1. **Toda la cadena de fuentes es macOS.** Se verificaron una a una: las dos de eclecticlight son
   solo macOS, offsec es macOS 11.3, cocoa-dev es macOS, adamdemasi es iOS 8 de 2014, y la pagina
   de `CFPreferencesAppSynchronize` es de la era Carbon, anterior a cfprefsd. La unica fuente
   primaria de iOS es un RCA de Project Zero, y es de iOS 12. **Cero fuentes de iOS 26 o 27.**
   O sea: "verificado" vale para la arquitectura de la API, no para el comportamiento de iOS 27.
   Como el veredicto es "no escribas", el error posible cae del lado seguro.

2. **Hueco de alcance, el reparo mas serio.** El argumento de cfprefsd solo demuestra que no hay
   canal para los dominios que se leen con `NSUserDefaults`/`CFPreferences`. Un plist que este en
   `Library/Preferences` pero que un SDK lea y escriba por su cuenta con `PropertyListSerialization`
   **no pasa por cfprefsd en absoluto**, y para ese si habria canal. De las 23333 claves leidas no
   se ha comprobado cuantas salen de ficheros asi. Es una comprobacion de riesgo cero sobre datos
   ya en la mano, y convierte un "no hay canal" universal en un "no hay canal para los dominios de
   NSUserDefaults; para el resto, sin comprobar".

3. **El riesgo estaba mal atribuido.** El peligro de dejar el plist roto no viene del volcado del
   demonio, que es atomico (temporal + rename).

4. **El respring de Erosion no es un respring limpio.** Es agotamiento de memoria provocado desde
   un WKWebView. Eso no reinicia cfprefsd.

## El precedente que yo cite estaba mal

Dije que Cowabunga y Nugget cambian preferencias de apps sin jailbreak y que quiza alguna de sus
claves viviera en las rutas que este aparato alcanza. **Ninguna.** Comprobado linea a linea en el
codigo de las dos: escriben en `/var/Managed Preferences/mobile/`,
`/var/preferences/FeatureFlags/Global.plist`, la cache de MobileGestalt,
`/var/db/com.apple.xpc.launchd/disabled.plist` y `/var/mobile/Library/Preferences/`. **Ninguna de
esas es un contenedor de app.** Y no escriben en vivo: colocan los ficheros por restauracion
parcial de copia de seguridad, con ordenador y reinicio.

### Aviso que importa para este aparato en concreto

El README de Nugget, literal:

> "DO NOT USE THIS ON iOS 27! It will most likely result in data loss. Apple has patched the
> partial restore method."

Este aparato corre iOS 27.0.

## Adobe Express: no queda nada aprovechable

De las doce claves legibles, ninguna sobrevive como personalizacion segura:

| Clave | Veredicto |
|---|---|
| `Enable_Purchase_Failure`, `Enable_Purchase_Restore` | EXCLUIDAS (tocan compras) |
| `Account_Deletion_Test_Mode` | PELIGROSA (toca cuentas) |
| `Theo_Settings_*PreferredByTester`, `aep_sdk_env_override` | PELIGROSAS (apuntan la app a servidores de prueba) |
| `app_pull_to_refresh`, `EnvironmentIndicator` | NO CLASIFICABLES: se habian colado como "seguras" con confianza "plausible" y fuente "lectura del nombre" |
| `Print_Analytics_Logs` | Sin efecto: sin ordenador no hay donde leer la salida |
| `bolt_video_dev_tools`, `Hide_URL_Cop` | Sin fuente |

Las 2987 del `FeatureFlagsDict` no se han visto; esto son solo las doce sueltas. Busqueda de
codigo en GitHub: 0 aciertos para `PreferredByTester`, `Hide_URL_Cop`, `bolt_video_dev_tools`,
`aep_sdk_env_override`. El aviso de terceros de Adobe Express (iOS) 2026 no lista ningun SDK de
banderas ni de experimentos.

## Chrome iOS: la palanca grande esta muerta, quedan migajas

Se propuso Chrome como mejor objetivo que Adobe porque su codigo se puede leer. La palanca fuerte
(`EnableFreeformCommandLineFlags` + `FreeformCommandLineFlag1..5`) **no sirve**, y lo dice la
documentacion del propio Chromium:

> "It is not possible to run with flags the official releases (Google Chrome from App Store or
> Testflight)."

Ademas `NTPLocation` se leia dentro de `CreateExperimentalTestingPolicies()` y acaba como politica
de empresa: venia rotulada como segura y no lo es.

Lo que si queda, leido sin gate de build en `system_flags.mm`: `EnableOmniboxDebugging`,
`EnableSpotlightDebugging`, `EnableAIPrototypingMenu`, `ShowCatalogItems`,
`ShowBackendPromoDebugTools`, `HomeSurfaceDuration`, `InactiveTabsDemoMode`,
`ForceInactiveTabsUserEducation`. Y un candidato mejor que el refutador aporto con codigo a la
vista: `NSForceRightToLeftWritingDirection`, leido en `base/ios/ios_util.mm` por `IsInForcedRTL()`
y consultado en `base/i18n/rtl.cc`. Esta en `base/`, sin marca de build y sin pasar por la linea de
comandos, de modo que entra tambien en el binario oficial.

**Sobre todas ellas sigue pesando cfprefsd.** Son candidatas, no tweaks.

## Que se hace con esto

Nada se escribe. El explorador lee y tapa secretos, y ahi se queda. La via de las preferencias por
app queda documentada como cerrada, con el hueco del punto 2 anotado por si alguien quiere
comprobarlo con los datos que ya hay.
