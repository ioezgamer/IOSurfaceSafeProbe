#!/usr/bin/env bash
# Prepara y verifica el .app recien construido, antes de empaquetarlo en una IPA.
#
# POR QUE EXISTE ESTE FICHERO. Habia tres workflows que construyen la app (ipa.yml, build.yml,
# release.yml) y los tres han divergido ya dos veces: primero en si regeneraban el proyecto con
# XcodeGen, y luego en si inyectaban las claves de reparto de ficheros. Cada divergencia costo
# una IPA inservible que solo se detecto en el telefono. Con un solo sitio donde vive el paso,
# no hay tercera vez.
#
# Uso:  scripts/preparar-bundle.sh <ruta al .app>
set -euo pipefail

APP="${1:?falta la ruta al .app}"
PLIST="$APP/Info.plist"
[ -f "$PLIST" ] || { echo "FALLO: no existe $PLIST"; exit 1; }

# 1. Reparto de ficheros. INFOPLIST_KEY_UIFileSharingEnabled esta declarada en project.yml pero
#    NO sobrevive la sintesis de Info.plist de Xcode: se verifico en la IPA del build aa1c689,
#    donde LSSupportsOpeningDocumentsInPlace si aparece y UIFileSharingEnabled no. Sin esa clave
#    la carpeta Documents no se lista en la app Archivos, y entonces ningun log ni checkpoint que
#    las sondas escriben con isr_append_log/isr_checkpoint se puede sacar del dispositivo. El
#    bundle no va firmado, asi que editar Info.plist no invalida ninguna firma; SideStore vuelve
#    a firmar al instalar.
plutil -replace UIFileSharingEnabled -bool YES "$PLIST"
plutil -replace LSSupportsOpeningDocumentsInPlace -bool YES "$PLIST"

for KEY in UIFileSharingEnabled LSSupportsOpeningDocumentsInPlace; do
  VAL="$(plutil -extract "$KEY" raw "$PLIST" 2>/dev/null || echo AUSENTE)"
  echo "$KEY = $VAL"
  case "$VAL" in
    true|1|YES) ;;
    *) echo "FALLO: $KEY no quedo activa en el bundle construido"; exit 1 ;;
  esac
done

# 2. El kernelcache de JB97. Si alguien toca el bloque sources de project.yml y el recurso deja
#    de copiarse, el unico sitio donde eso se detectaba era el telefono, donde la sonda imprime
#    "FALLO: el recurso kernelcache.lzfse no esta en el bundle". Eso cuesta un ciclo de CI mas
#    una instalacion mas diez minutos de corrida. Aqui cuesta cero.
KC="$APP/kernelcache.lzfse"
ESPERADO=21123755
if [ ! -f "$KC" ]; then
  echo "FALLO: kernelcache.lzfse no llego al bundle"; exit 1
fi
TAM="$(stat -f%z "$KC")"
if [ "$TAM" -ne "$ESPERADO" ]; then
  echo "FALLO: kernelcache.lzfse mide $TAM bytes y se esperaban $ESPERADO"; exit 1
fi
echo "kernelcache.lzfse = $TAM bytes"

# 3. Iconos alternativos. CFBundleIcons > CFBundleAlternateIcons lo genera actool a partir de
#    las claves ASSETCATALOG_COMPILER_* de project.yml. Si alguien renombra un .appiconset, o
#    la lista de ALTERNATE_APPICON_NAMES se desincroniza de las carpetas que hay en
#    Assets.xcassets, actool NO falla: simplemente no emite la entrada, y entonces
#    setAlternateIconName: devuelve error en el telefono y la seccion de iconos queda muerta
#    sin que nada lo avise antes. Es el mismo modo de fallo que el del bloque 1.
#    No se inyecta a mano: Apple dice expresamente que esas claves no se editan. Si falta, es
#    que la configuracion del catalogo esta mal y hay que arreglarla ahi.
ESPERADOS="AppIconRojo AppIconVerde AppIconAmbar AppIconSigilo"
if ! plutil -extract CFBundleIcons.CFBundleAlternateIcons xml1 -o - "$PLIST" >/dev/null 2>&1; then
  echo "FALLO: el bundle no lleva CFBundleIcons.CFBundleAlternateIcons"
  echo "       revisa ASSETCATALOG_COMPILER_ALTERNATE_APPICON_NAMES en project.yml"
  exit 1
fi
for NOMBRE in $ESPERADOS; do
  if ! plutil -extract "CFBundleIcons.CFBundleAlternateIcons.$NOMBRE.CFBundleIconName" raw "$PLIST" >/dev/null 2>&1; then
    echo "FALLO: falta el icono alternativo $NOMBRE en el Info.plist del bundle"
    exit 1
  fi
  echo "icono alternativo $NOMBRE = ok"
done

echo "bundle preparado y verificado: $APP"
