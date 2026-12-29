//
//  perfil_staging.c
//  Replica EXACTA de las dos puertas de Terminus krw.m:1490-1507, mas la alineacion
//  de krw.m:5143. No se ejecuta nada del aparato aqui: es aritmetica pura sobre el perfil
//  y el slide. GPL-3.0-or-later. Ver NOTICE.md.
//
#include "perfil_staging.h"

// krw.m:124-130, copiado sin cambios.
static int es_canonica(uint64_t address) {
    uint64_t normalized = address | 0x0f00000000000000ULL;
    return (normalized & 0xffff800000000000ULL) == 0xffff800000000000ULL;
}

int perfil_staging_evaluar(uint64_t slide, perfil_staging_t *o) {
    // Los 14 campos relevantes del perfil iphone14,3-24a437.
    o->slide              = slide;
    o->static_kernel_base = 0xfffffff00700c000ULL;
    o->image_size         = 0x3f40000ULL;
    o->trace_ring_base    = 0xfffffff00af0c280ULL;
    o->scratch_base       = 0xfffffff00af21280ULL;
    o->scratch_size       = 0x3000ULL;

    // --- Puerta codigo 14: krw.m:1493-1498, con los MISMOS __builtin_add_overflow.
    uint64_t ringRuntime = 0, scratch = 0, staticScratchEnd = 0;
    int ov = 0;
    ov |= __builtin_add_overflow(o->trace_ring_base, slide, &ringRuntime);
    ov |= __builtin_add_overflow(o->scratch_base,    slide, &scratch);
    ov |= __builtin_add_overflow(o->scratch_base, o->scratch_size, &staticScratchEnd);

    o->ring_runtime        = ringRuntime;
    o->scratch_runtime     = scratch;
    o->static_scratch_end  = staticScratchEnd;
    o->overflow14          = ov;
    o->canonical           = es_canonica(scratch);
    o->tam_ok              = (o->scratch_size >= 0x3000ULL);

    // La condicion de fallo de krw.m es: ov || !canonica || size<0x3000. Pasar es lo contrario.
    o->gate14_pass = (!ov && o->canonical && o->tam_ok) ? 1 : 0;

    // --- Puerta codigo 15: krw.m:1505-1509.
    uint64_t staticTop = o->static_kernel_base + o->image_size;
    o->static_top = staticTop;
    int falla15 =
        (o->trace_ring_base <  o->static_kernel_base) ||
        (o->trace_ring_base + 0x18000ULL > staticTop) ||
        (o->scratch_base    <  o->static_kernel_base) ||
        (staticScratchEnd   >  staticTop);
    o->gate15_pass = falla15 ? 0 : 1;

    // --- Alineacion: lo unico que krw.m exige de scratch_base (krw.m:5143, (& 7)==0).
    o->alineado8 = ((o->scratch_base & 7ULL) == 0) ? 1 : 0;

    o->todo_pasa = (o->gate14_pass && o->gate15_pass && o->alineado8) ? 1 : 0;
    return o->todo_pasa;
}
