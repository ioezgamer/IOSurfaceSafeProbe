//
//  perfil_staging.h
//  Puerta de validacion del perfil de aparato, replicada de Terminus krw.m:1490-1507.
//  GPL-3.0-or-later (logica derivada de Terminus). Ver NOTICE.md en esta misma carpeta.
//
//  Corre, SOBRE EL APARATO y con el slide VIVO, las mismas comprobaciones que Terminus
//  hace antes de tocar el ANE. NO dispara el fallo. NO toca el kernel. NO lee memoria.
//  Es aritmetica sobre los 14 campos del perfil y el slide recuperado: si algo no cuadra,
//  falla aqui, en espacio de usuario, igual que fallaria Terminus con el codigo 14 o 15.
//
#ifndef PERFIL_STAGING_H
#define PERFIL_STAGING_H

#include <stdint.h>

typedef struct {
    uint64_t slide;                 // el deslizamiento vivo que entra
    uint64_t static_kernel_base;    // perfil: 0xfffffff00700c000
    uint64_t image_size;            // perfil: 0x3f40000
    uint64_t trace_ring_base;       // perfil: 0xfffffff00af0c280
    uint64_t scratch_base;          // perfil: 0xfffffff00af21280
    uint64_t scratch_size;          // perfil: 0x3000

    uint64_t scratch_runtime;       // scratch_base + slide
    uint64_t ring_runtime;          // trace_ring_base + slide
    uint64_t static_top;            // static_kernel_base + image_size
    uint64_t static_scratch_end;    // scratch_base + scratch_size

    int overflow14;                 // 1 si alguna suma desbordo (fallaria codigo 14)
    int canonical;                  // IsCanonicalKernelAddress(scratch_runtime)
    int tam_ok;                     // scratch_size >= 0x3000
    int gate14_pass;               // la puerta "scratch address overflow", codigo 14
    int gate15_pass;               // la puerta "pinned ... outside measured BootKC", codigo 15
    int alineado8;                  // scratch_base alineado a 8 (lo unico que krw.m exige)
    int todo_pasa;                  // las dos puertas + alineacion
} perfil_staging_t;

/// Rellena out a partir del slide. Devuelve out->todo_pasa por comodidad.
/// Los campos del perfil son los de informes/terminus/iphone14,3-24a437.json.
int perfil_staging_evaluar(uint64_t slide, perfil_staging_t *out);

#endif
