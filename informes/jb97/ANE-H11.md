# El fallo de ANE en el A15 (H11), build 24A437: lo que dice el kernelcache

Analisis estatico puro sobre `kernelcache.release.iphone14` de
`iPhone14,3_27.0_24A437_Restore.ipsw`. No se toco ningun aparato.

## Lo que esta confirmado

**El kext existe.** `com.apple.driver.AppleH11ANEInterface`, entrada de fileset en
`0xfffffff007440260`. `__TEXT_EXEC` en `0xfffffff0089091b0`, 0x14b128 bytes.

**La maquinaria de PlanarMap existe.** Entre las cadenas del kext estan
`site.RtRuntimePlanarMapOperationDescription` y `...DescriptionPrivate`, mas
`plane count overrun` y toda la familia de errores de planos.

**La propiedad 0x581 existe, una sola vez.** En el conmutador de propiedades del parser
HWX, en `0xfffffff008a42954`, dentro de una cadena de comparaciones sobre `w23` (el ID de
propiedad) con `w22` como valor:

    0xfffffff008a42938   cmp   w23, #0x500
    0xfffffff008a42940   cmp   w23, #0x501
    0xfffffff008a42954   cmp   w23, #0x581     <-- aqui
    0xfffffff008a42958   b.eq  0xfffffff008a42aa4
    0xfffffff008a4295c   cmp   w23, #0x582

**El manejador guarda el valor crudo.** En `0xfffffff008a42aa4`:

    cbz   w19, 0xfffffff008a431ec
    str   w22, [x26, #0x84]        <-- el ID de plano del atacante, sin acotar
    b     0xfffffff008a4361c

No hay comparacion de rango adyacente al almacenamiento. El valor entra tal cual en el
contexto en el offset 0x84.

**La cronologia encaja.** Terminus dice que Apple lo arreglo en iOS 27.3 beta 1
(`24C5037i`) rechazando IDs de plano por encima de 3 antes de llegar al codigo vulnerable.
24A437 es 27.0, anterior a eso. El fallo no esta parcheado en este aparato.

## Lo que NO esta confirmado, y por que importa

El campo `+0x84` se lee en 223 sitios del kext. Decidir cual de esos es el uso como indice
en las tablas de pila y monton, y si alguno acota, necesita analisis de flujo de datos a
nivel de IDA, no una busqueda de patrones. Eso no se hizo aqui.

Mas importante: **tener el fallo no es tener el exploit.** Un perfil de aparato que
Terminus pueda usar lleva 38 campos de `evidence` que este kernelcache no da solo:
`ane_planar_assignment_store`, `ane_planar_consumer_stack_frame_size`,
`ane_planar_context_planes`, `write_max_sink_planes`, `zero_sink_planes`, `hwx_cpu_subtype`
y el resto. Los nombres `ida_database`, `ida_full_analysis_function_count` e
`ida_full_analysis_status` en los perfiles publicados dicen de donde salieron: de sesiones
de IDA a mano.

Y salieron contra `AppleH16ANEInterface` (A19) o el conjunto H12 (A13). El A15 es H14: otro
kext, otros offsets. En `resources/` hay plantillas HWX para h12 y h18. Para h14 no hay
ninguna.

## Perfil derivado

`target_profile.py` si dio la mitad pequena, y es correcta: `static_kernel_base` =
`0xfffffff00700c000` coincide exactamente con lo que yo lei por separado de las ordenes de
carga del Mach-O. Esta en `iphone14,3-24a437-candidato.json`, con `status: candidate`.
Los perfiles que Terminus publica estan en `runtime-validated`.
