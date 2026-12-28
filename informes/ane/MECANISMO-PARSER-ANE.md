# El fallo del parser ANE: el mecanismo completo

Este documento une dos análisis que hasta ahora vivían separados y que se tapan
los huecos el uno al otro:

- **El fallo, en el aparato propio** — `informes/jb97/ANE-H11.md`, análisis
  estático sobre `kernelcache.release.iphone14` de
  `iPhone14,3_27.0_24A437_Restore.ipsw`. Es la mitad "¿existe el bug aquí?".
- **La weaponización, en código público** — lectura del repo
  `Revealer-team/Terminus` (commit `b5756377`), verificada cifra por cifra: 249
  de 264 citas confirmadas abriendo los ficheros. Es la mitad "¿cómo se
  convierte el bug en lectura/escritura de kernel?".

Cada cifra de la parte de Terminus lleva su `fichero:línea` o un offset medido
sobre un binario de `resources/`. Las de la parte del aparato vienen de
`ANE-H11.md`, que a su vez las sacó del kernelcache. Nada aquí es de memoria.

El fallo es **público y ya parcheado** por Apple en iOS 27.3 beta 1
(`24C5037i`). 24A437 es 27.0, anterior: en este aparato no está parcheado
(`ANE-H11.md`).

---

## El fallo, en una frase

El modelo de la Neural Engine trae, por cada PlanarMap, un ID de plano de 32
bits que el driver guarda **crudo** y luego usa **como índice sin acotar** en un
array de la pila. Solo 0..3 son válidos; un número mayor escribe fuera del
array, sobre registros que el consumidor restaurará después. Terminus elige esos
números para que la escritura caiga donde quiere.

---

## 1. Dónde entra el número

**En el fichero (parte de Terminus).** Un HWX es un Mach-O con `magic`
`0xbeefface` y `cputype 0x80` (`hwx_layout.m:6-7`). Dentro, la sección
`__runtime` es una tira de registros; un PlanarMap es un registro de 0xdc bytes
con el opcode 4 en +0x24 y, en offsets fijos:

- **+0x64 — el ID de plano.** Medido: en `write_max_template.hwx` el registro en
  0x659c tiene plano 0 y el siguiente plano 1; `krw.m:2532-2535` parchea 0x6600
  (=+0x64) con el plano. La plantilla que se envía es legítima (planos 0 y 1);
  el exploit solo reescribe ese entero antes de cargarla.
- +0x9c — el valor de 32 bits que el mapa deposita.

**En el kernel (parte del aparato).** Ese ID de plano del fichero es la
propiedad **`0x581`**, confirmada en el kernelcache real en
`0xfffffff008a42954`, dentro del conmutador de propiedades del parser HWX:

    0xfffffff008a42954   cmp   w23, #0x581      ; w23 = ID de propiedad
    0xfffffff008a42958   b.eq  0xfffffff008a42aa4

Y el manejador **guarda el valor crudo**, sin comparación de rango adyacente, en
`0xfffffff008a42aa4`:

    str   w22, [x26, #0x84]   ; el ID de plano del atacante -> contexto +0x84

> **Nota de cruce.** Mi lectura del repo de Terminus declaró como hueco que
> `0x581` "no aparece en el código". Correcto: no está en el repo *público*
> —`hwx_layout.m` es el validador de Terminus en espacio de usuario, no el
> parser de Apple— pero **sí está en este kernelcache**, en la dirección de
> arriba. Las dos fuentes se confirman mutuamente: el campo del fichero es
> +0x64; la propiedad del parser es 0x581; el valor acaba en el contexto +0x84.

---

## 2. Cómo un índice sin acotar se vuelve una escritura útil

La aritmética está escrita en el propio perfil del aparato
(`device_profiles/iphone14,3-24a437.json:41`, en el repo de Terminus):

    inner SP+0xd0+0x2c+plane*4

El consumidor tiene un array de asignaciones en SP+0xd0+0x2c y usa el ID de
plano crudo, escalado por 4, como índice. Sin límite. El array válido (planos
0..3) ocupa 16 bytes; a partir de ahí se escribe sobre la pila. Cada número de
plano que usa Terminus cae donde el perfil dice:

| plano | offset | aterriza en |
|------:|-------:|-------------|
| 93    | 0x270  | x24 guardado (UMAX) |
| 105   | 0x2a0  | x29/x30 del prólogo (ZERO) |
| 237   | 0x4b0  | cruza marco 0x2b0 -> x26 del consumidor en +0x200 |
| 251   | 0x4e8  | -> x19 del consumidor en +0x238 |

Es una sola ecuación lineal (`target_profile.m:360-361`:
*"x26 at planes 237/238 for reads, x24 at 93/94 for UMAX, x29 at 105/106 for the
bounded zero store"*).

**Por qué dos plantillas.** Cada PlanarMap escribe 32 bits y el abuso solo da dos
valores gratis: poner un registro a **cero** (ZERO) o a **máximo sin signo**
(UMAX). Con esas dos primitivas más la línea base se compone un valor arbitrario.
Por eso los planos van en parejas consecutivas (`krw.m:644`, `:703`): una pareja
escribe las dos mitades de un puntero de 64 bits.

> **Relación entre los dos offsets.** El kernelcache muestra el paso "guardar el
> número": `str w22, [x26, #0x84]`. El perfil de Terminus da el paso "usarlo como
> índice": `SP+0xd0+0x2c+plane*4`. Son dos etapas del mismo flujo: se guarda en
> contexto +0x84, se recarga, se indexa con él. `ANE-H11.md` dice con honestidad
> que no trazó cuál de los 223 usos de +0x84 es el indexado; el perfil de
> Terminus da esa aritmética, pero sobre H12/H16, no sobre el H14 del A15.

---

## 3. Cómo se lee memoria del kernel

XNU cachea las estadísticas del host. Terminus congela esa caché (16 llamadas
seguidas superan el recálculo, `krw.m:90`) y entonces tiene **dos mecanismos
distintos** —aquí el readme simplifica:

- **Lectura de un qword:** la caché es un **buzón**. El parser ANE escribe las
  dos mitades del valor leído en el buffer de datos y un `host_statistics64`
  normal las saca (`krw.m:3601-3603` recompone
  `(0x90)<<32 | (0x48)`).
- **Sesión bulk / socket:** se reescribe el puntero `control+0x18` y **el kernel
  copia desde donde le digas** con su `copyout` sano. La sonda del repo lo prueba
  leyendo `0x100000cfeedfacf` —la cabecera Mach-O del kernelcache por una API
  pública (`krw.m:1718`).

La parte frágil (el parser) solo planta un qword; la exfiltración la hace código
sano del kernel. Por eso es estable. La captura del aparato decía
`carrier: socket`: el segundo camino, lecturas repetidas sin tocar ANE cada vez.

---

## 4. Alcance y parche

- **Terminus no mira la versión de iOS.** La única puerta es
  `KRWTargetProfileFind(machine, build)` (`target_profile.m:531-541`): una lista
  literal de ocho pares máquina/build. "Soporta 27.0–27.2.1" describe qué se
  probó, no un predicado del código.
- **La huella del parche está en la tabla.** La fila `iphone19,4-24C65` tiene las
  direcciones de KASLR pero `writeLowPlane=0`, `exactBindVectorOffset=0` y solo
  la capacidad `PersistentLifecycle`: sabe dónde está el kernel pero declara que
  no tiene primitiva. En 24C65 el bug ya no sirve.
- **Familia ANE.** El `ane_interface` del aparato es `AppleH11ANEInterface`
  (mismo kext que iPhone12,x). "H12"/"H18" no son silicio sino geometrías de
  carrier. Que el mecanismo sea idéntico en H11 (A13) y H16 (A20) —mismos +0xd0,
  +0x2c, 0x2b0 en los dos perfiles— indica código compartido del parser, no una
  peculiaridad del chip.

---

## 5. La frontera: tener el fallo no es tener el exploit

Esto lo dice ya `ANE-H11.md` y lo repito aquí porque es lo que de verdad
importa, y no cambia:

- **El fallo está confirmado en este aparato.** La propiedad 0x581, el store sin
  acotar en contexto +0x84, la cronología (24A437 es anterior a 27.3). Eso es
  todo verificable y está verificado.
- **El exploit NO está.** Un perfil que Terminus pueda ejecutar lleva decenas de
  campos de `evidence` que el kernelcache no da solo —`ane_planar_assignment_store`,
  `ane_planar_consumer_stack_frame_size`, `write_max_sink_planes`,
  `zero_sink_planes` y el resto. Los nombres `ida_database` y
  `ida_full_analysis_status` de los perfiles publicados dicen de dónde salieron:
  de sesiones de IDA a mano, y contra H16/H12, no contra el H14 del A15.
- **El paso que falta trazar** es exactamente cuál de los 223 usos de +0x84 es el
  índice de la tabla, y si alguno acota. Eso es análisis de flujo de datos sobre
  el kext real, no búsqueda de patrones, y no se ha hecho.

Lo que hay en `informes/terminus/iphone14,3-24a437.json` es trabajo propio
anterior, con `status: 14-de-14-derivado-SIN-VALIDAR-EN-APARATO`: su propio
estado dice que no se ha validado en el aparato, y la copia del clon de Terminus
lo marcaba además `bloqueado-por-scratch-base`. No es un perfil ejecutable y este
documento no lo convierte en uno: solo explica el mecanismo del fallo público y
deja la frontera donde está.
