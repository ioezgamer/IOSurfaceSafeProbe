//
//  kaslr97.m
//  JB97: puente entre la app y el resolutor de deslizamiento de KASLR de Terminus.
//  GPL-3.0-or-later. El resolutor en si (kaslr_slide.c, leak.c y sus cabeceras) esta copiado
//  sin modificar de https://github.com/Revealer-team/Terminus; ver NOTICE.md.
//
//  QUE HACE ESTE FICHERO Y QUE NO. No implementa ningun fallo. Hace cuatro cosas: saca el
//  kernelcache empaquetado a un fichero, se lo nombra al resolutor, recoge su salida con
//  durabilidad frente a jetsam, y publica el resultado. Toda la fisica esta en kaslr_slide.c.
//
//  POR QUE EL LOG ES PROPIO Y NO isr_append_log. isr_append_log() es static en
//  IOSurfaceResearch.m y no se exporta. Este fichero repite el mismo patron (open O_APPEND,
//  write en bucle, fsync) en vez de tocar aquel, para no editar un fichero de 102.627 lineas
//  cuyas regiones anteriores tienen que seguir siendo reproducibles byte a byte.
//
//  POR QUE SE LIBERA EL BUFER ANTES DE RESOLVER. El resolutor reserva trozos anonimos
//  incompresibles a proposito para mantener vivo el escaneo de pageout, acercandose a jetsam
//  por voluntad propia. Tener 64 MiB de descompresion vivos durante eso adelanta la muerte sin
//  dar nada a cambio, asi que el bufer se escribe a disco y se suelta ANTES de llamar.
//

#import "kaslr97.h"
#import "kaslr_slide.h"

#import <UIKit/UIKit.h>

#include <compression.h>
#include <stdatomic.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

// Tamano exacto del kernelcache descomprimido de iPhone14,3 / 24A437, medido sobre la imagen
// extraida del IPSW. Si la descompresion no produce EXACTAMENTE esto, algo cambio y la corrida
// se para: un kernelcache a medias haria que el voto no cuadrara nunca y eso se leeria como
// "no encontrado" en vez de como lo que es, un fichero roto.
#define K97_KC_RAW_BYTES   67108864u
#define K97_KC_RESOURCE    @"kernelcache"
#define K97_KC_EXT         @"lzfse"
#define K97_LOG            @"JB97-kaslr.log"
// Lineas que van a la interfaz. Todas van al disco; la interfaz se corta aqui para que una
// rafaga del resolutor no ahogue la vista mientras la corrida sigue.
#define K97_UI_MAX         600

#pragma mark - Log durable

static NSString *k97_docs(NSString *name) {
    return [NSHomeDirectory() stringByAppendingPathComponent:
            [NSString stringWithFormat:@"Documents/%@", name]];
}

static void k97_disk(NSString *line) {
    if (!line) return;
    const char *cpath = [k97_docs(K97_LOG) fileSystemRepresentation];
    if (!cpath) return;
    int fd = open(cpath, O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd < 0) return;
    const char *bytes = [[line stringByAppendingString:@"\n"] UTF8String];
    if (bytes) {
        size_t len = strlen(bytes), off = 0;
        while (off < len) {
            ssize_t w = write(fd, bytes + off, len - off);
            if (w <= 0) break;
            off += (size_t)w;
        }
        fsync(fd);
    }
    close(fd);
}

#pragma mark - Contexto del callback del resolutor

typedef struct {
    void            *emit;      // (__bridge void *)ISRLogBlock, retenido por el llamador
    pthread_mutex_t  lk;
    long             seen;      // lineas totales que el resolutor emitio
    int              montado;   // 1 en cuanto llega la linea "[2] " de leak_setup
} K97Ctx;

// OJO, el comentario anterior aqui era falso y conviene no volver a creerselo. El resolutor
// registra de forma SINCRONA desde el hilo que llamo a kslide_resolve, que es este mismo bloque:
// todas las llamadas a printf/fprintf/perror de kaslr_slide.c estan dentro de kc_load o de
// kslide_main, y harvest(), park_thread() y sustain_thread() no registran nada. leak.c solo
// registra desde leak_setup, que corre tambien en ese hilo; leak_once no registra.
// El candado se queda como seguro por si upstream anade logs desde harvest, pero hoy no tiene
// contendiente. Y no ordena las escrituras al fichero: k97_disk se llama FUERA de la seccion
// critica, a proposito, para no sostener el candado durante un fsync.
static void k97_cb(void *context, const char *message) {
    K97Ctx *c = (K97Ctx *)context;
    if (!c || !message) return;
    NSString *s = [NSString stringWithUTF8String:message];
    if (!s) s = @"(linea del resolutor no decodificable como UTF-8)";
    s = [s stringByTrimmingCharactersInSet:[NSCharacterSet newlineCharacterSet]];
    if (s.length == 0) return;

    pthread_mutex_lock(&c->lk);
    long n = ++c->seen;
    // leak.c solo emite "[2] ..." cuando setxattr(com.apple.decmpfs), chflags(UF_COMPRESSED) y
    // el mmap han funcionado. Es la unica forma de distinguir despues un disparador cerrado de
    // un contenedor que rechazo el fichero, porque kslide_main colapsa los dos en el mismo
    // KSLideStatusTriggerUnavailable.
    if ([s hasPrefix:@"[2] "]) c->montado = 1;
    pthread_mutex_unlock(&c->lk);

    k97_disk([NSString stringWithFormat:@"RES|%ld|%@", n, s]);
    if (n <= K97_UI_MAX) {
        ISRLogBlock b = (__bridge ISRLogBlock)c->emit;
        if (b) b([NSString stringWithFormat:@"JB97: %@", s]);
    } else if (n == K97_UI_MAX + 1) {
        ISRLogBlock b = (__bridge ISRLogBlock)c->emit;
        if (b) b(@"JB97: (el resto de las lineas del resolutor va solo al fichero)");
    }
}

#pragma mark - La sonda

// Una sola corrida viva a la vez. NO es una precaucion teorica. El boton Detener de la vista
// llama a iosurface_research_stop(), que solo pone la bandera global g_isr_stop, y ni
// kaslr97.m ni kaslr_slide.c ni leak.c la consultan jamas: el resolutor no tiene via de
// cancelacion. Pero la vista baja running a NO en el acto, lo que vuelve a habilitar las 193
// tarjetas mientras kslide_resolve sigue dentro de sus 600 s. Una segunda pulsacion entraria en
// kslide_main, que hace free(votes); free(seen) y vuelve a calloc SIN tomar g_lock, mientras el
// hilo harvest de la primera corrida sigue indexando esos mismos dos bufers. Eso es un uso
// despues de liberar sobre arreglos de 2^22 y 2^18 entradas, y el usuario lo leeria como el
// jetsam que la propia sonda anuncia.
static atomic_flag k97_corriendo = ATOMIC_FLAG_INIT;

void iosurface_kaslr_terminus(ISRLogBlock _Nonnull log, ISRDoneBlock _Nonnull done) {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        if (atomic_flag_test_and_set(&k97_corriendo)) {
            log(@"JB97: ya hay una corrida de KASLR97 viva. Esta se ignora para no corromper sus votos.");
            done(@{ @"probe": @"JB97-kaslr97", @"verdict": @"KASLR97_YA_EN_MARCHA" });
            return;
        }

        NSMutableDictionary *results = [NSMutableDictionary dictionary];
        results[@"probe"] = @"JB97-kaslr97";

        // Sin esto la sonda no puede terminar con los ajustes de fabrica. Bloqueo automatico esta
        // en 30 s o 1 minuto, la corrida dura hasta 600, y en cuanto la pantalla se apaga iOS
        // manda la app a segundo plano y la suspende. Justo entonces squeeze() sostiene la huella
        // a 384 MiB del limite de jetsam, que es la primera candidata a morir. El usuario volveria
        // a una app rearrancada, con la vista vacia y solo las lineas del aseo en el fichero.
        dispatch_async(dispatch_get_main_queue(), ^{
            [UIApplication sharedApplication].idleTimerDisabled = YES;
        });

        // Salida unica. Todo camino de vuelta pasa por aqui: suelta la guardia de reentrada y
        // devuelve el temporizador de inactividad antes de entregar el resultado.
        void (^finish)(NSDictionary *) = ^(NSDictionary *res) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [UIApplication sharedApplication].idleTimerDisabled = NO;
            });
            atomic_flag_clear(&k97_corriendo);
            done(res);
        };

        // Un solo sitio por el que sale todo lo que se dice, para que nada llegue a la
        // interfaz sin haber pasado antes por el disco.
        void (^emit)(NSString *) = ^(NSString *line) {
            if (!line) return;
            k97_disk(line);
            log(line);
        };

        emit(@"JB97: ===== KASLR97: resolutor de deslizamiento sobre paginas de kernel liberadas =====");
        emit(@"JB97: no toca IOKit, no usa el fallo de ANE, no lee ningun perfil de aparato.");
        emit(@"JB97: el resolutor es de Terminus (GPL-3.0), copiado sin modificar. Ver kaslr/NOTICE.md.");
        emit(@"JB97: empuja la memoria a proposito cerca de jetsam. Si la app muere, el dato esta en Documents/JB97-kaslr.log.");
        emit(@"JB97: DEJA LA APP DELANTE Y LA PANTALLA ENCENDIDA unos 10 minutos. Si iOS la manda al fondo, jetsam se la lleva.");

        // ---- 1. El kernelcache empaquetado ----------------------------------------------
        NSString *src = [[NSBundle mainBundle] pathForResource:K97_KC_RESOURCE ofType:K97_KC_EXT];
        if (!src) {
            emit(@"JB97: FALLO: el recurso kernelcache.lzfse no esta en el bundle. La IPA se construyo sin el.");
            results[@"verdict"] = @"KASLR97_SIN_RECURSO";
            finish(results);
            return;
        }
        NSError *err = nil;
        NSDictionary *at = [[NSFileManager defaultManager] attributesOfItemAtPath:src error:&err];
        emit([NSString stringWithFormat:@"JB97: recurso empaquetado = %llu bytes comprimidos",
              (unsigned long long)[at fileSize]]);

        NSString *cacheDir = NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES).firstObject;
        if (!cacheDir) {
            emit(@"JB97: FALLO: sin directorio de caches donde dejar el kernelcache descomprimido.");
            results[@"verdict"] = @"KASLR97_SIN_CACHES";
            finish(results);
            return;
        }
        NSString *kcPath = [cacheDir stringByAppendingPathComponent:@"kernelcache"];

        // Reutiliza el de una corrida anterior solo si tiene el tamano EXACTO. Cualquier otro
        // tamano es un fichero a medias de una corrida que jetsam corto, y se rehace.
        unsigned long long have = 0;
        NSDictionary *prev = [[NSFileManager defaultManager] attributesOfItemAtPath:kcPath error:NULL];
        if (prev) have = [prev fileSize];

        if (have == (unsigned long long)K97_KC_RAW_BYTES) {
            emit(@"JB97: el kernelcache descomprimido ya estaba en caches con el tamano exacto. Se reutiliza.");
        } else {
            if (have) emit([NSString stringWithFormat:
                @"JB97: habia un kernelcache de %llu bytes, que no es el tamano esperado. Se rehace.", have]);
            // Esta descompresion NO es opcional y no se puede "simplificar" pasandole al
            // resolutor la ruta del recurso empaquetado. kc_try (kaslr_slide.c:142-147) busca la
            // firma "bvx" en los primeros 4096 bytes y luego decide con if (off): nuestra carga
            // util empieza con "bvx2" en el offset 0, asi que off vale 0, el if es falso, y el
            // fichero comprimido se trataria como Mach-O. magic no cuadraria y kc_try devolveria
            // -1. El puente le entrega siempre el Mach-O ya crudo.
            emit(@"JB97: descomprimiendo LZFSE... (64 MiB; tarda unos segundos)");

            NSData *comp = [NSData dataWithContentsOfFile:src options:NSDataReadingMappedIfSafe error:&err];
            if (!comp || comp.length == 0) {
                emit([NSString stringWithFormat:@"JB97: FALLO: no se pudo leer el recurso: %@", err.localizedDescription ?: @"(sin detalle)"]);
                results[@"verdict"] = @"KASLR97_RECURSO_ILEGIBLE";
                finish(results);
                return;
            }
            uint8_t *dst = (uint8_t *)malloc(K97_KC_RAW_BYTES);
            if (!dst) {
                emit(@"JB97: FALLO: sin memoria para los 64 MiB de la descompresion.");
                results[@"verdict"] = @"KASLR97_SIN_MEMORIA";
                finish(results);
                return;
            }
            size_t got = compression_decode_buffer(dst, K97_KC_RAW_BYTES,
                                                   (const uint8_t *)comp.bytes, comp.length,
                                                   NULL, COMPRESSION_LZFSE);
            if (got != (size_t)K97_KC_RAW_BYTES) {
                free(dst);
                emit([NSString stringWithFormat:
                      @"JB97: FALLO: la descompresion dio %zu bytes y se esperaban %u. No se sigue con un cache a medias.",
                      got, (unsigned)K97_KC_RAW_BYTES]);
                results[@"verdict"] = @"KASLR97_DESCOMPRESION_CORTA";
                results[@"vec97_bytes_descomprimidos"] = @((unsigned long long)got);
                finish(results);
                return;
            }
            // Escritura con fsync: si jetsam mata la app en la proxima corrida, el fichero ya
            // esta entero en disco y la reutilizacion de arriba lo aprovecha.
            int fd = open([kcPath fileSystemRepresentation], O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (fd < 0) {
                free(dst);
                emit([NSString stringWithFormat:@"JB97: FALLO: no se pudo abrir %@ para escribir: %s", kcPath, strerror(errno)]);
                results[@"verdict"] = @"KASLR97_ESCRITURA_IMPOSIBLE";
                finish(results);
                return;
            }
            size_t off = 0; int wrote_ok = 1;
            while (off < (size_t)K97_KC_RAW_BYTES) {
                ssize_t w = write(fd, dst + off, (size_t)K97_KC_RAW_BYTES - off);
                if (w <= 0) { wrote_ok = 0; break; }
                off += (size_t)w;
            }
            fsync(fd);
            close(fd);
            free(dst);   // ANTES de resolver: ver la cabecera de este fichero.
            if (!wrote_ok) {
                emit([NSString stringWithFormat:@"JB97: FALLO: solo se escribieron %zu bytes de %u.", off, (unsigned)K97_KC_RAW_BYTES]);
                results[@"verdict"] = @"KASLR97_ESCRITURA_CORTA";
                finish(results);
                return;
            }
            emit([NSString stringWithFormat:@"JB97: kernelcache descomprimido y sincronizado: %u bytes.", (unsigned)K97_KC_RAW_BYTES]);
        }

        results[@"vec97_kc_ruta"] = kcPath;
        results[@"vec97_kc_bytes"] = @((unsigned long long)K97_KC_RAW_BYTES);

        // ---- 2. El resolutor -------------------------------------------------------------
        // El resolutor solo usa workDir para el fichero de rasguno de leak.c, que lleva
        // com.apple.decmpfs con el flujo LZFSE truncado y UF_COMPRESSED. Ese fichero es un
        // disparador ARMADO: cualquier cosa que lo lea vuelve a sacar paginas de pila de kernel.
        // leak_teardown solo lo borra si la corrida termina, y la corrida busca justamente que
        // jetsam la mate. En Documents se acumularian uno por pid, visibles en Archivos, listos
        // para que QuickLook o un AirDrop los lea. Van a tmp, que iOS limpia.
        NSString *workDir = NSTemporaryDirectory();

        // Barrido de los que corridas anteriores dejaron en Documents cuando workDir era Documents.
        {
            NSString *docs = [NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];
            NSArray *hijos = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:docs error:NULL];
            int barridos = 0;
            for (NSString *f in hijos) {
                if ([f hasPrefix:@"lzfse_short_block."]) {
                    if ([[NSFileManager defaultManager] removeItemAtPath:[docs stringByAppendingPathComponent:f] error:NULL])
                        barridos++;
                }
            }
            if (barridos)
                emit([NSString stringWithFormat:@"JB97: barridos %d disparadores armados que corridas anteriores dejaron en Documents.", barridos]);
        }
        emit([NSString stringWithFormat:@"JB97: llamando al resolutor. cache=%@ dir=%@ tope=600 s", kcPath, workDir]);
        emit(@"JB97: el criterio es MIN_VOTES=12 palabras distintas sobre 2^18 ranuras, con el doble de apoyo que la segunda. Falla cerrado.");

        K97Ctx ctx;
        memset(&ctx, 0, sizeof ctx);
        // objc_precise_lifetime NO es decorativo. ctx.emit guarda el bloque como void * con un
        // __bridge, que NO transfiere propiedad y que ARC no ve. Sin este atributo ARC puede
        // liberar held justo despues de su ultima mencion sintactica, que es la linea de abajo,
        // y entonces k97_cb usaria un puntero colgante durante toda la corrida. El atributo
        // obliga a que el objeto viva hasta el final de su ambito, que incluye la llamada.
        __attribute__((objc_precise_lifetime)) ISRLogBlock held = [log copy];
        ctx.emit = (__bridge void *)held;
        pthread_mutex_init(&ctx.lk, NULL);

        KSLideResult res;
        memset(&res, 0, sizeof res);
        NSDate *t0 = [NSDate date];
        KSLideStatus st = kslide_resolve([kcPath fileSystemRepresentation],
                                         [workDir fileSystemRepresentation],
                                         600u, k97_cb, &ctx, &res);
        double secs = -[t0 timeIntervalSinceNow];
        // Seguro aqui y no antes: kaslr_slide.c hace pthread_join de su hilo de cosecha y
        // leak_teardown de los hilos del aseo, y pone su callback a NULL, todo antes de volver.
        ctx.emit = NULL;
        pthread_mutex_destroy(&ctx.lk);
        (void)held;   // mantiene viva la referencia fuerte hasta pasado el uso del callback

        const char *why = kslide_last_reason();
        NSString *reason = why ? [NSString stringWithUTF8String:why] : nil;
        if (!reason) reason = @"(sin motivo)";

        // ---- 3. El resultado -------------------------------------------------------------
        results[@"vec97_estado"] = @((long)st);
        results[@"vec97_motivo"] = reason;
        results[@"vec97_segundos"] = @((long)(secs + 0.5));
        results[@"vec97_lineas_resolutor"] = @(ctx.seen);
        results[@"vec97_disparador_montado"] = ctx.montado ? @"SI" : @"NO";

        emit([NSString stringWithFormat:@"JB97: el resolutor volvio en %ld s con %ld lineas. motivo=%@",
              (long)(secs + 0.5), ctx.seen, reason]);

        NSString *verdict;
        switch (st) {
            case KSLideStatusPass: {
                results[@"vec97_slide"]              = [NSString stringWithFormat:@"0x%016llX", (unsigned long long)res.slide];
                results[@"vec97_base_estatica"]      = [NSString stringWithFormat:@"0x%016llX", (unsigned long long)res.staticKernelBase];
                results[@"vec97_base_en_ejecucion"]  = [NSString stringWithFormat:@"0x%016llX", (unsigned long long)res.runtimeKernelBase];
                emit(@"JB97: ===== DESLIZAMIENTO RECUPERADO =====");
                emit([NSString stringWithFormat:@"JB97:   slide            = 0x%016llX", (unsigned long long)res.slide]);
                emit([NSString stringWithFormat:@"JB97:   base estatica    = 0x%016llX", (unsigned long long)res.staticKernelBase]);
                emit([NSString stringWithFormat:@"JB97:   base en ejecucion= 0x%016llX", (unsigned long long)res.runtimeKernelBase]);
                // Comprobacion propia, independiente del resolutor: la base en ejecucion tiene
                // que ser exactamente la estatica mas el deslizamiento. Si no, algo se publico
                // mal y se dice, en vez de dar por buena la terna.
                unsigned long long suma = (unsigned long long)res.staticKernelBase + (unsigned long long)res.slide;
                int coherente = (suma == (unsigned long long)res.runtimeKernelBase);
                results[@"vec97_coherencia_terna"] = coherente ? @"OK" : @"INCOHERENTE";
                emit([NSString stringWithFormat:@"JB97:   comprobacion estatica+slide==ejecucion: %@", coherente ? @"OK" : @"INCOHERENTE"]);
                // La base estatica medida fuera del aparato sobre esta misma imagen.
                int esperado = ((unsigned long long)res.staticKernelBase == 0xfffffff00700c000ULL);
                results[@"vec97_base_estatica_esperada"] = esperado ? @"COINCIDE" : @"NO_COINCIDE";
                emit([NSString stringWithFormat:
                      @"JB97:   base estatica contra la medida en el IPSW (0xFFFFFFF00700C000): %@",
                      esperado ? @"COINCIDE" : @"NO_COINCIDE"]);
                verdict = coherente && esperado ? @"KASLR97_PASS" : @"KASLR97_PASS_CON_SALVEDAD";
                break;
            }
            case KSLideStatusNotFound:
                emit(@"JB97: NO ENCONTRADO: el voto no llego a 12 palabras distintas con el doble de apoyo. Se puede reintentar; el aseo depende del estado de memoria.");
                verdict = @"KASLR97_NO_ENCONTRADO";
                break;
            case KSLideStatusKernelcacheUnavailable: {
                // Sin este unlink el rechazo es un callejon permanente: la reutilizacion de mas
                // arriba solo mira el TAMANO, de modo que un fichero de 67.108.864 bytes con el
                // contenido roto (una corrida que jetsam corto a mitad de escritura y que luego
                // quedo del tamano justo, o una purga parcial) se volveria a aceptar en cada
                // pulsacion y la sonda moriria igual para siempre. Borrarlo convierte el callejon
                // en un reintento que no cuesta un ciclo de CI.
                BOOL existe = [[NSFileManager defaultManager] fileExistsAtPath:kcPath];
                [[NSFileManager defaultManager] removeItemAtPath:kcPath error:NULL];
                if (!existe) {
                    emit(@"JB97: el kernelcache de caches ya no estaba (iOS purgo Library/Caches). Vuelve a pulsar y se rehace.");
                    verdict = @"KASLR97_CACHE_PURGADO";
                } else {
                    emit(@"JB97: el resolutor rechazo el kernelcache. Se ha borrado el de caches; la proxima pulsacion lo rehace desde el recurso empaquetado.");
                    verdict = @"KASLR97_KC_RECHAZADO";
                }
                break;
            }
            case KSLideStatusTriggerUnavailable:
                // kslide_main colapsa en este mismo estado dos cosas que no se parecen en nada:
                // que la divulgacion este cerrada, y que el contenedor haya rechazado el fichero
                // decmpfs antes de medir nada (open, setxattr, chflags o mmap, los tres caminos
                // que devuelven 2 desde leak_setup). Decirle al usuario "ya esta parcheado" en el
                // segundo caso le haria abandonar un vector que puede seguir vivo, y sin Mac no
                // tiene forma de distinguirlo. ctx.montado lo separa.
                if (ctx.montado) {
                    emit(@"JB97: el disparador no devuelve paginas: la divulgacion esta cerrada en este build. Es lo que se espera en 27.3 o posterior.");
                    verdict = @"KASLR97_DISPARADOR_CERRADO";
                } else {
                    emit(@"JB97: el contenedor rechazo el fichero decmpfs antes de poder medir nada. Esto NO dice si el fallo sigue abierto; es un problema de montaje.");
                    verdict = @"KASLR97_MONTAJE_RECHAZADO";
                }
                break;
            default:
                emit(@"JB97: error del resolutor.");
                verdict = @"KASLR97_ERROR";
                break;
        }

        results[@"verdict"] = verdict;
        emit([NSString stringWithFormat:@"JB97: VEREDICTO %@", verdict]);
        emit(@"JB97: el log completo, linea a linea y con fsync, esta en Documents/JB97-kaslr.log");
        emit(@"JB97: [OK] Completado.");
        finish(results);
    });
}
