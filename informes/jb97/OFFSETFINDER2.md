# OffsetFinder2 (PR #6 de Terminus) y el hueco de 24A437

## Que es

`tools/offsetfinder2/`, 2009 lineas, de c22dev, en el PR #6 abierto contra Revealer-team/Terminus.
Toma un enlace de IPSW o un kernelcache crudo y emite la entrada completa de `kProfiles[]` lista
para pegar en `sources/krw/target_profile.m`.

## Por que importa para este aparato

Su README dice que deriva del kernelcache, sin falta de flags:

    staticKernelBase, imageSize, textExecBase, traceRingBase/Counter, scratchBase,
    hostVMInfo64*, bulkRead*, template sizes/sha256, hwxCPUSubtype, zeroMapCount

y del kext ANE: `readSink`/`writeSink` planes y `readPostObjectLinkOffset`.

Eso cubre exactamente los 7 campos que le faltaban al perfil de iPhone14,3 / 24A437:
`scratchBase`, `hostVMInfo64ControlBase`, `hostVMInfo64DataBase`, `bulkReadControlBase`,
`bulkReadDataBase`, `bulkReadAckControlBase` y `bulkReadAckDataBase`.

## Requisitos, comprobados

- Python 3 y capstone. Nada mas para la ruta de kernelcache local.
- El CLI `ipsw` de blacktop SOLO si se le da una URL de IPSW. Con un kernelcache ya extraido
  no hace falta, y no toca la red.
- `resources/` y `device_profiles/` del repositorio, leidos en su sitio.
- NO hace falta un Mac para la ruta principal. La seccion "Carriers" del README, que si necesita
  macOS y ANECompiler, es solo para construir un carrier de una generacion que no lo tenga.
  El A15 es subtipo 5 y el PR #6 ya trae `read_s5_template.hwx` y `zero_s5_template.hwx`
  precompilados.

Auditado `run.sh` antes de nada: usa `ipsw` solo con URLs http(s), el `rm -rf` es sobre su propio
directorio temporal, y no hay `eval`, ni tuberias a shell, ni `sudo`, ni `chmod`.

## Lo que el README advierte

Los subtipos 4/5/6/9/10 (A14/A15/A16/A18/A19) no tienen carrier validado en hardware. Para ellos
la derivacion es estatica y las capabilities caen por defecto a `0xfef` (NoTargetZero). El propio
README lo dice: "Carrier admission and the proof have to be confirmed on hardware." Lo que sale
es un candidato, igual que los que la comunidad esta mandando por PR.

Tambien menciona `iphone15,2-24a437` entre los casos que necesitaron el transporte por clon del
compilador, asi que 24A437 no es terreno del todo virgen para ellos.

## Estado

No ejecutado desde esta sesion. Queda documentado para que la decision sea del dueno del aparato.
