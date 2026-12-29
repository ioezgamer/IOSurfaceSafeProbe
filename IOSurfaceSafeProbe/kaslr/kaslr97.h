//
//  kaslr97.h
//  JB97: puente entre la app y el resolutor de deslizamiento de KASLR de Terminus.
//  GPL-3.0-or-later. Ver NOTICE.md en esta misma carpeta.
//
#ifndef KASLR97_H
#define KASLR97_H

#import <Foundation/Foundation.h>
#import "IOSurfaceResearch.h"

/// JB97 "kaslr97": recupera el deslizamiento de KASLR del arranque actual.
///
/// No toca IOKit, no usa el fallo de ANE y no lee ningun perfil de aparato. Descomprime el
/// kernelcache exacto del build que la app trae empaquetado, se lo pasa al resolutor de
/// Terminus y publica el deslizamiento, la base estatica y la base en ejecucion.
///
/// El resolutor empuja la memoria a proposito hasta cerca de jetsam, de modo que la app puede
/// morir durante la corrida. Todo lo que se mide va a Documents/JB97-kaslr.log con fsync por
/// linea ANTES de llegar a la interfaz, para que una muerte por jetsam no se lleve el dato.
void iosurface_kaslr_terminus(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done);

#endif
