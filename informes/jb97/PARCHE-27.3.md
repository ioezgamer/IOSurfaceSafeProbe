# El parche del fallo del ANE: qué cambió Apple, instrucción a instrucción

Análisis estático de dos kernelcaches públicos de Apple para `iPhone14,3`, sin tocar ningún
aparato. Builds comparados:

| | build | xnu |
|---|---|---|
| vulnerable | 27.0 `24A437` | `xnu-13432.2.10~2/RELEASE_ARM64_T8110` |
| parcheado | 27.3 `24C69` | `xnu-13432.62.1~10/RELEASE_ARM64_T8110` |

27.3 salió el 14 de diciembre de 2026 y 27.3.1 (`24C101`) el 21. **El fallo está corregido en
iOS publicado desde hace doce días.**

## El parche son dos instrucciones

En `com.apple.driver.AppleH11ANEInterface`, en el manejador de la propiedad `0x581` del parser
HWX dentro de `ZinRtDeserializeUtil::HandleOperationCommand`:

**27.0 — vulnerable**
```
0xfffffff008a42aa4   cbz   w19, 0xfffffff008a431ec
0xfffffff008a42aa8   str   w22, [x26, #0x84]      <- el valor del atacante, sin acotar
```

**27.3 — parcheado**
```
0xfffffff008a71d20   lsr   x8, x23, #34           <- NUEVO
0xfffffff008a71d24   cbnz  x8, 0xfffffff008a72adc <- NUEVO: rechazo
0xfffffff008a71d28   cbz   w19, 0xfffffff008a726f4
0xfffffff008a71d2c   str   w22, [x26, #0x84]
```

Las dos instrucciones nuevas se decodificaron a mano desde los bytes crudos (`0xD362FEE8` =
`UBFM x8, x23, immr=34, imms=63` = `LSR x8, x23, #34`; `0xB5006DC8` = `CBNZ x8`), no solo con
el desensamblador.

## Por qué eso es "rechazar IDs de plano por encima de 3"

A primera vista la comprobación chirría: se hace sobre `x23`, y `w23` es el **ID de propiedad**,
no el valor. La explicación está en cómo el iterador de comandos devuelve los dos juntos:

```
0xfffffff008a71978   bl    0xfffffff008a6f06c    ; el iterador devuelve un u64 empaquetado
0xfffffff008a7197c   mov   x23, x0               ; x23 = la palabra entera
0xfffffff008a71980   lsr   x22, x0, #0x20        ; x22 = x23 >> 32  -> EL VALOR
0xfffffff008a71984   cmp   w23, #0x624           ; w23 = bits 0-31  -> EL ID DE PROPIEDAD
```

`x23` empaqueta ID de propiedad en los bits 0‑31 y valor en los 32‑63. Entonces:

```
lsr x8, x23, #34  ≠ 0   ⟺   (valor >> 2) ≠ 0   ⟺   valor > 3
```

Deja pasar exactamente los planos 0, 1, 2 y 3, que son los válidos. Es la corrección descrita,
implementada como una comprobación de dos bits sobre la palabra empaquetada en vez de un `cmp`
sobre el valor extraído.

## Confirmación independiente: la cadena de error de Apple

El destino del rechazo, `0xfffffff008a72adc`, llama al registro de errores del kext con:

```
"%s: plane id %u out of range"
```

en `ZinComputeProgramStatus ZinRtDeserializeUtil::HandleOperationCommand(const ZinComputeProgramRT
*const, RtProcedureGraphNode *, RtOperationDescription *, ZinRtCommandIterator &)`,
imprimiendo `x22`, que es el valor ofensivo.

**Y a ese destino llega exactamente una rama en todo el kext**: el `cbnz` nuevo. Se comprobó
barriendo las 0x16d38c de `__TEXT_EXEC` en busca de `b`, `bl`, `b.cond`, `cbz` y `cbnz` que
apunten ahí. El rechazo es dedicado a esta comprobación y a ninguna otra.

## Qué significa

- El fallo **está presente y sin parchear** en 27.0 `24A437`, que es el build de este aparato.
- Está **corregido en iOS publicado** desde 27.3, disponible desde el 14 de diciembre de 2026.
- La ventana de este vector fue de unos tres meses, del 14 de septiembre al 14 de diciembre de
  2026, y hoy está cerrada para cualquiera que haya actualizado.

## Lo que este análisis NO afirma

No se comprobó si 27.3 corrigió además otras cosas en este kext; solo se siguió el manejador
del `0x581`. Y no se midió el alcance real del fallo en 27.0: saber que el valor entra sin acotar
no dice cuánto se puede escribir fuera de las tablas ni con qué control, que es una pregunta
distinta y más laboriosa.
