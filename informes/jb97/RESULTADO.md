# JB97: KASLR resuelto en iPhone14,3 / 24A437

**26 de diciembre de 2026. Primera vez que el resolutor de Terminus se prueba en un A15 (H14).
Funciono a la primera, en 159 segundos de un presupuesto de 600.**

## El resultado

| | |
|---|---|
| Deslizamiento | `0x0000000033528000` |
| Base estatica | `0xFFFFFFF00700C000` |
| Base en ejecucion | `0xFFFFFFF03A534000` |
| Veredicto | `KASLR97_PASS` |

## Como se comprobo, y no solo que lo dijera la sonda

**La suma cuadra.** `0xFFFFFFF00700C000 + 0x33528000 = 0xFFFFFFF03A534000`, exactamente lo
publicado. La sonda lo comprueba ella misma y publica `vec97_coherencia_terna = OK`.

**La base estatica coincide con una medida independiente.** Antes de construir la IPA se leyo
`0xFFFFFFF00700C000` de las ordenes de carga del Mach-O del kernelcache extraido del IPSW, sin
tocar ningun aparato. La sonda compara contra ese valor cableado y publico `COINCIDE`.

**El deslizamiento es estructuralmente plausible.** `0x33528000` es multiplo exacto de `0x4000`,
que es el granulo de 16 KiB del A15, y cae en la ranura 52.554 de las 2^18 que el resolutor
barre.

**El voto gano con holgura.** 87 apoyos contra 14 del segundo, razon 6,21 a 1, cuando el
criterio exige 2 a 1 y un minimo de 12 palabras distintas. No fue un empate resuelto por poco.

**El kernelcache era el del kernel en ejecucion, validado por el respaldo de kern.version.**
La corrida imprimio `DC15DBFE-CEAA-3968-BF5F-C5B5C3587577`, identico al UUID leido del IPSW.

## CORRECCION: aqui se afirmo algo falso

La version anterior de este documento decia que `kern.uuid` si se lee desde una app en iOS 27.0
sobre A15, y que eso corregia el comentario de `kaslr_slide.c:258-260`. **Es falso.**

La linea que imprimio el UUID es `kaslr_slide.c:788`, y lo que imprime es `kc_uuid`, que sale de
parsear el `LC_UUID` de com.apple.kernel DENTRO DEL FICHERO del kernelcache (linea ~237). El
`(kern.uuid)` de ese printf es una etiqueta que explica a que valor corresponde, como aclara el
comentario de la linea 119: "The UUID taken is com.apple.kernel's own LC_UUID, which is what
kern.uuid reports". La lectura real del sysctl es la linea 283, en `want`, y esa no se imprime.

La pestana Kernel de la app lee `sysctlbyname("kern.uuid", ...)` directamente, en este aparato y
este build, y **falla**: la pantalla lo marca como "no se pudo medir" y cae a comparar por build.
Esa es la prueba directa.

El comentario de Terminus es correcto. La corrida de JB97 sigue siendo valida: tomo el respaldo
por `kern.version`, que es exactamente el camino que sus autores disenaron para este caso.

## Los numeros de la corrida

```
727.767 direcciones de retorno candidatas extraidas del kernelcache
5.639 MB de RAM, 3.960 MB disponibles antes de jetsam
aseo: 140,62 s, 800 pilas aparcadas 16 ms, 3.632 MB retenidos
142,0 s: 1.701.142 lecturas, 5.493.361 paginas, 339 con cadena de marcos
total: 159 s de 600
```

El disparador se monto sin problema (la linea `[2]` con `UF_COMPRESSED, mapped shared`), de modo
que la divulgacion de libcompression + decmpfs **sigue abierta en 27.0 sobre A15**.

## Que es y que no es

Es KASLR, no lectura y escritura de kernel, y desde luego no un jailbreak. Es el primer paso de
los que hacen falta, y el unico que hasta hoy no tenia ningun dato en este aparato: noventa y
seis rondas de JB90 a JB96 sobre la tabla de despacho del scaler recuperaron cero bits.

Lo siguiente es la lectura y escritura, que en este aparato pasaria por el fallo del parser HWX
del ANE. Ese analisis esta en `ANE-H11.md`, y su conclusion corta es que el fallo **si esta
presente y sin parchear** en este build, pero que el perfil de direcciones que Terminus necesita
para usarlo lleva 38 campos mas que no salen de un desensamblador lineal.
