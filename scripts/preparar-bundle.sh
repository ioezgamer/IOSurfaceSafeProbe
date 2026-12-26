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

echo "bundle preparado y verificado: $APP"
