import SwiftUI

struct ResearchView: View {
    @State private var log = ""
    @State private var running = false
    @State private var activeProbe: String? = nil
    @State private var results: [String: Any] = [:]
    @State private var showResults = false

    private let probes: [(id: String, name: String, icon: String, desc: String, action: (@escaping (String) -> Void, @escaping ([String: Any]) -> Void) -> Void)] = [
        ("race", "Race Condition", "bolt.trianglebadge.exclamationmark.fill",
         "Crea/destruye IOSurfaces concurrentemente para detectar reutilizacion de IDs",
         { log, done in iosurface_research_race({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("props", "Propiedades", "slider.horizontal.3",
         "Escanea dimensiones extremas y overflow de enteros en IOSurface",
         { log, done in iosurface_research_properties({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("refcount", "Refcount", "arrow.triangle.2.circlepath",
         "Prueba desbalances de conteo de referencias con multiples conexiones",
         { log, done in iosurface_research_refcount({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("sharing", "Compartir", "person.2.fill",
         "Destruye creador mientras referencias lookup siguen activas",
         { log, done in iosurface_research_sharing({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("mach", "Mach/IOKit", "cpu.fill",
         "Escanea selectores 0-32 en IOSurfaceRoot con patrones de entrada",
         { log, done in iosurface_research_mach({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 2
        ("timed_race", "Race Precisa", "timer",
         "UAF con timing nanosegundos — detecta datos residuales en IDs reciclados",
         { log, done in iosurface_research_timed_race({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("bufleak", "Buffer Leak", "memorychip.fill",
         "Escribe patrones en buffer, destruye, verifica si persisten en nuevas surfaces",
         { log, done in iosurface_research_buffer_leak({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("conn", "Conexiones IOKit", "link.circle.fill",
         "Prueba tipos de conexion 0-15, task ports alternativos, servicios relacionados",
         { log, done in iosurface_research_conn_types({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("boundary", "Limites Alloc", "ruler.fill",
         "Busqueda binaria de umbrales, mismatches bytesPerRow/allocSize, formatos",
         { log, done in iosurface_research_alloc_boundary({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 3
        ("agx", "AGX Deep Scan", "bolt.horizontal.fill",
         "Enumera servicios GPU, tipos de conexion y fuzzing de selectores en AGX",
         { log, done in iosurface_research_agx_scan({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("fmtrender", "Format Render", "paintbrush.fill",
         "Crea surfaces con formatos invalidos y renderiza via CoreGraphics",
         { log, done in iosurface_research_format_render({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("xref", "Cross-Reference", "arrow.triangle.swap",
         "Comparte surfaces entre conexiones con propiedades conflictivas",
         { log, done in iosurface_research_xref_attack({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 4
        ("fb", "Framebuffer", "rectangle.on.rectangle.angled",
         "Fuzzing de selectores en IOMobileFramebuffer — 8 tipos de conexion abiertos",
         { log, done in iosurface_research_framebuffer({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("mismatch", "Format Mismatch", "exclamationmark.triangle.fill",
         "Ataque de mismatch: bpe/formato IOSurface vs bitmap info de CoreGraphics",
         { log, done in iosurface_research_format_mismatch({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("infoleak", "Info Leak", "eye.trianglebadge.exclamationmark.fill",
         "Busca disclosure de punteros kernel, seeds, planos y entropia de direcciones",
         { log, done in iosurface_research_info_leak({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 5
        ("heapspray", "Heap Spray", "square.grid.3x3.fill",
         "Mide distribucion de direcciones y grooming de heap con IOSurfaces",
         { log, done in iosurface_research_heap_spray({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("uafwindow", "UAF Window", "clock.badge.exclamationmark.fill",
         "Detecta ventana UAF con timing nanosegundos y datos residuales",
         { log, done in iosurface_research_uaf_window({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("timingoracle", "Timing Oracle", "stopwatch.fill",
         "Side-channel de timing en operaciones kernel de IOSurface",
         { log, done in iosurface_research_timing_oracle({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 6
        ("fengshui", "Heap Feng Shui", "square.grid.3x3.topleft.filled",
         "Colocacion precisa de objetos con spray, grooming y sondeo cross-boundary",
         { log, done in iosurface_research_feng_shui({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("cachechannel", "Cache Channel", "antenna.radiowaves.left.and.right",
         "Canal encubierto via cache: señalizacion por eviccion y ratio hot/cold",
         { log, done in iosurface_research_cache_channel({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("deputy", "Confused Deputy", "person.badge.key.fill",
         "Inyeccion de IDs IOSurface en servicios IOKit — test de acceso sin validar",
         { log, done in iosurface_research_confused_deputy({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 7
        ("propinject", "Property Injection", "text.badge.plus",
         "Inyeccion de propiedades en diccionario kernel de IOSurface",
         { log, done in iosurface_research_property_inject({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("planeovlap", "Plane Overlap", "square.stack.3d.up.fill",
         "Planos solapados para lectura cross-plane y OOB read",
         { log, done in iosurface_research_plane_overlap({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("portrace", "Mach Port Race", "bolt.shield.fill",
         "Ataque de puertos Mach: lifecycle, reuso y race masivo 50 hilos",
         { log, done in iosurface_research_port_race({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 8
        ("phantom", "Phantom Plane", "rectangle.stack.badge.play.fill",
         "Escritura en planos fantasma de surfaces con format mismatch",
         { log, done in iosurface_research_phantom_plane({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("globalspy", "Global Spy", "eye.circle.fill",
         "Espionaje via IOSurfaceIsGlobal — acceso cross-lookup y tampering",
         { log, done in iosurface_research_global_spy({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("idoracle", "ID Oracle", "number.circle.fill",
         "Prediccion de IDs y ataque de referencia stale post-destroy",
         { log, done in iosurface_research_id_oracle({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 9
        ("cgoverflow", "CG Overflow", "rectangle.expand.vertical",
         "Amplificador de overflow CG: lectura maxima cross-plane y cross-surface",
         { log, done in iosurface_research_cg_overflow({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("spraycg", "Spray+CG Chain", "link.badge.plus",
         "Cadena heap spray + CG overflow para harvest de datos cross-surface",
         { log, done in iosurface_research_spray_cg_chain({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("globalovf", "Global+Overflow", "globe.badge.chevron.backward",
         "Combo global surface + CG overflow con analisis de entropia Shannon",
         { log, done in iosurface_research_global_overflow({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 10
        ("cgread", "CG Cross-Plane Read", "doc.text.magnifyingglass",
         "OOB read REAL: lee datos de plane1 via contexto CG en plane0",
         { log, done in iosurface_research_cg_crossplane_read({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("machijack", "Mach Port Hijack", "lock.open.rotation",
         "Secuestra surface via mach port: lectura y tamper desde segunda referencia",
         { log, done in iosurface_research_mach_hijack({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("toctou", "Global TOCTOU", "arrow.triangle.2.circlepath.circle.fill",
         "Race condition TOCTOU: spy modifica datos entre check y use del owner",
         { log, done in iosurface_research_global_toctou({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 11
        ("comprace", "Compositor TOCTOU", "display",
         "Race contra backboardd/render server via CALayer-backed IOSurface",
         { log, done in iosurface_research_compositor_race({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("syssniff", "System Sniff", "antenna.radiowaves.left.and.right",
         "Detecta acceso de daemons del sistema via use-count y bootstrap lookup",
         { log, done in iosurface_research_system_sniff({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("rendcorr", "Render Corrupt", "paintbrush.pointed.fill",
         "Surface dual-plane como input del compositor — busca leak cross-plane",
         { log, done in iosurface_research_render_corrupt({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 12
        ("compuaf", "UAF Compositor", "xmark.octagon.fill",
         "Libera surface mientras el compositor la usa — detecta acceso stale",
         { log, done in iosurface_research_compositor_uaf({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),

        ("harvest", "Kernel Harvest", "server.rack",
         "Extrae toda la metadata IOSurface buscando leaks de punteros kernel",
         { log, done in iosurface_research_kernel_harvest({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("chain", "Full Chain", "link.badge.plus",
         "Cadena completa: mach hijack + CG OOB + compositor TOCTOU combinados",
         { log, done in iosurface_research_full_chain({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 13
        ("uafrealloc", "UAF Realloc", "arrow.triangle.swap",
         "Release + reclaim memoria — escribe via ref dangling para corromper nueva surface",
         { log, done in iosurface_research_uaf_realloc({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("aslrdefeat", "ASLR Defeat", "eye.trianglebadge.exclamationmark.fill",
         "Recolecta direcciones base de multiples surfaces para calcular ASLR slide",
         { log, done in iosurface_research_aslr_defeat({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("rwprim", "R/W Primitive", "arrow.left.arrow.right.circle.fill",
         "Escritura dangling + lectura CG OOB para flujo de datos controlado cross-surface",
         { log, done in iosurface_research_rw_primitive({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 14
        ("kalloc", "Kalloc Overlap", "square.stack.3d.up.fill",
         "Libera IOSurface + spray objetos kernel para reclamar memoria — detecta overlap",
         { log, done in iosurface_research_kalloc_overlap({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("propcorrupt", "Property Corrupt", "doc.badge.gearshape.fill",
         "Estresa el diccionario de propiedades IOSurface en kernel — busca corrupcion OSDictionary",
         { log, done in iosurface_research_property_corrupt({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("portkspray", "Port Kernel Spray", "network.badge.shield.half.filled",
         "Spray ipc_port kernel objects para reclamar memoria IOSurface liberada",
         { log, done in iosurface_research_port_kernel_spray({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 15
        ("sizeconfuse", "Size Confusion", "arrow.up.left.and.arrow.down.right.circle.fill",
         "Override AllocSize en kernel dict — intenta lectura OOB mas alla del backing real",
         { log, done in iosurface_research_size_confusion({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("bproverflow", "BPR Overflow", "rectangle.expand.vertical",
         "Override BytesPerRow en kernel dict — usa CG para leer con stride corrupto",
         { log, done in iosurface_research_bpr_overflow({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("portpropchain", "Port+Prop Chain", "link.badge.plus",
         "Property override + mach port transfer + CG OOB — lectura kernel-adyacente",
         { log, done in iosurface_research_port_prop_chain({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 16
        ("stridekern", "Stride Kernel", "cpu.fill",
         "Stride confusion para leer memoria kernel-adyacente — escanea patrones de datos kernel",
         { log, done in iosurface_research_stride_kernel({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("xsurfcorrupt", "XSurf Corrupt", "arrow.triangle.swap",
         "Stride OOB write para corromper propiedades OSDictionary de surfaces adyacentes",
         { log, done in iosurface_research_xsurf_corrupt({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("fakeobject", "Fake Object", "hammer.fill",
         "Inyecta patrones de objetos kernel falsos via stride overflow en memoria adyacente",
         { log, done in iosurface_research_fake_object({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 17
        ("portmap", "Port Map", "map.fill",
         "Mapeo fino de estructura ipc_port en OOB — identifica campos kernel",
         { log, done in iosurface_research_port_map({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("portcorrupt", "Port Corrupt", "bolt.trianglebadge.exclamationmark.fill",
         "Corrupción de campos ipc_port via stride OOB — verifica via mach_port_get_refs",
         { log, done in iosurface_research_port_corrupt({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("krwchain", "K-R/W Chain", "link.circle.fill",
         "Cadena completa: spray + port locate + kobject read + redirect + R/W arbitrario",
         { log, done in iosurface_research_krw_chain({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 18
        ("megaspray", "Mega Spray", "drop.deferred.fill",
         "Grooming masivo del heap — 5 ciclos con 100 surfaces + 200 ports para adjacencia fiable",
         { log, done in iosurface_research_mega_spray({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("porthunt", "Port Hunt", "binoculars.fill",
         "Búsqueda iterativa de port — hasta 10 intentos spray+scan, mapeo completo de 256 bytes",
         { log, done in iosurface_research_port_hunt({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("kobjredir", "Kobject Redir", "arrow.triangle.turn.up.right.diamond.fill",
         "Kernel R/W completo — port locate iterativo + kobject redirect + verificación R/W",
         { log, done in iosurface_research_kobject_redirect({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 19
        ("dicthijack", "Dict Hijack", "book.closed.fill",
         "Stride OOB write para corromper propiedades de surfaces adyacentes — hijack diccionario kernel",
         { log, done in iosurface_research_dict_hijack({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("propfake", "Prop Fake", "wand.and.stars",
         "Escribe patrones AAAA via stride OOB — verifica si getters del target devuelven datos corruptos",
         { log, done in iosurface_research_prop_fake({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("kernread", "Kernel Read", "eye.trianglebadge.exclamationmark.fill",
         "Localiza metadata de surface en OOB — corrompe campos de tamaño — escanea punteros kernel",
         { log, done in iosurface_research_kernel_read({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 20
        ("zonespray", "Zone Spray", "circle.grid.cross.fill",
         "Spray propiedades en kalloc zones — free/reclaim — detecta contaminación cruzada entre zones",
         { log, done in iosurface_research_zone_spray({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("zonereclaim", "Zone Reclaim", "arrow.triangle.2.circlepath",
         "Destruye surface — spray OOL mach msgs en zona liberada — lee referencia stale para datos kernel",
         { log, done in iosurface_research_zone_reclaim({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("ptrleak", "Ptr Leak", "lock.open.trianglebadge.exclamationmark.fill",
         "Cadena completa: zone spray + reclaim + escaneo de punteros kernel 0xFFFFxxxxxxxx",
         { log, done in iosurface_research_ptr_leak({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 21
        ("sizesweep", "Size Sweep", "ruler.fill",
         "Barrido de 14 tamaños OOL (16B–2KB) para encontrar el bucket kalloc exacto que solapa con IOSurface",
         { log, done in iosurface_research_size_sweep({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("propspray", "Prop Spray", "arrow.triangle.swap",
         "Cross-spray con propiedades IOSurface como víctima y spray — mismo allocator, mismo bucket garantizado",
         { log, done in iosurface_research_prop_spray({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("idreuse", "ID Reuse", "arrow.2.squarepath",
         "Confusión por reutilización de ID — destruir y recrear hasta obtener mismo ID, verificar confusión de propiedades",
         { log, done in iosurface_research_id_reuse({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 22
        ("keyenum", "Key Enum", "list.bullet.rectangle.portrait.fill",
         "Enumera TODAS las claves internas de IOSurface — detecta valores tipo address expuestos via API",
         { log, done in iosurface_research_key_enum({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("keyoverride", "Key Override", "pencil.and.list.clipboard",
         "Sobrescribe claves internas — verifica si cambian base address, tamaño o mapeo de la superficie",
         { log, done in iosurface_research_key_override({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("addredir", "Addr Redirect", "arrow.uturn.right.circle.fill",
         "Intenta redirigir el mapeo de memoria via claves internas — busca kernel R/W primitiva",
         { log, done in iosurface_research_addr_redirect({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 23
        ("iokbrute", "IOKit Brute", "hammer.fill",
         "Fuerza bruta masiva — fuzzing de selectores 0-199 en IOSurfaceRootUserClient con inputs crafteados",
         { log, done in iosurface_research_iokit_brute({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("structovf", "Struct Overflow", "arrow.up.doc.fill",
         "Overflow de structs — envía inputs progresivamente más grandes a selectores del kernel, busca OOB",
         { log, done in iosurface_research_struct_overflow({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("raceexpl", "Race Exploit", "bolt.horizontal.fill",
         "Exploit de carrera — 8 hilos simultáneos: IOConnectCallMethod + create/destroy TOCTOU",
         { log, done in iosurface_research_race_exploit({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 24
        ("metalcrpt", "Metal Corrupt", "cpu.fill",
         "Corrupción Metal — pasa IOSurface como textura GPU, modifica stride durante render para OOB",
         { log, done in iosurface_research_metal_corrupt({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("agxdrv", "AGX Driver", "gamecontroller.fill",
         "Fuzzing GPU — selectores 0-99 en AGXAccelerator, IOGPU, IOMobileFramebuffer y más drivers",
         { log, done in iosurface_research_agx_driver({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("gpudma", "GPU DMA Race", "bolt.trianglebadge.exclamationmark.fill",
         "Carrera DMA — CPU escribe vs GPU lee simultáneamente en IOSurface compartido, busca torn reads",
         { log, done in iosurface_research_gpu_dma_race({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 25
        ("fbdeep", "FB Deep Fuzz", "display",
         "IOMobileFramebuffer tipo 4 — fuzzing intensivo sel 70-99, structs crafteados, MapMemory, captura outputs",
         { log, done in iosurface_research_fb_deep({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("jpegexp", "JPEG Exploit", "photo.fill",
         "AppleJPEGDriver — fuzzing en 5 tipos de conexión con markers JPEG + IOSurface IDs, MapMemory",
         { log, done in iosurface_research_jpeg_exploit({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("svcchain", "Service Chain", "link.circle.fill",
         "Cadena multi-servicio — pasa IOSurface por FB+JPEG, detecta corrupción cruzada y kernel leaks",
         { log, done in iosurface_research_service_chain({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 26
        ("vmremap", "VM Remap", "arrow.triangle.swap",
         "mach_vm_remap IOSurface pages, destroy surface, read freed memory, OOL spray, cross-write check",
         { log, done in iosurface_research_vm_remap({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("surfaccel", "Surf Accelerator", "bolt.horizontal.fill",
         "IOSurfaceAccelerator/Blitter — fuzzing hardware blit services, stride mismatch OOB",
         { log, done in iosurface_research_surf_accel({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("syscallstorm", "Syscall Storm", "tornado",
         "task_info ASLR leak, mach_make_memory_entry, vm_remap post-destroy, vm_region enum, OOB reads",
         { log, done in iosurface_research_syscall_storm({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 27
        ("oobscan", "OOB Heap Scanner", "magnifyingglass.circle.fill",
         "Lectura OOB sistemática 0-16MB mapeando heap layout, kernel ptrs, vtables adyacentes",
         { log, done in iosurface_research_oob_scanner({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("remapspray", "Remap Spray Oracle", "arrow.triangle.2.circlepath.circle.fill",
         "vm_remap + destroy + spray 500 surfaces — lee metadata de superficie nueva via UAF read",
         { log, done in iosurface_research_remap_spray({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("kslide", "Kernel Slide Calc", "function",
         "Calcula KASLR slide desde punteros filtrados + prueba mapear memoria de kernel",
         { log, done in iosurface_research_kslide({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 28
        ("ptrclass", "Pointer Classifier", "cpu.fill",
         "Clasifica 154 kernel ptrs filtrados, encuentra objetos IOSurface en heap, busca vtables",
         { log, done in iosurface_research_ptr_classifier({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("stridecorr", "Stride Corruption", "arrow.up.and.down.text.horizontal",
         "Explota confusión de stride para escritura OOB cross-surface + manipulación de geometría",
         { log, done in iosurface_research_stride_corrupt({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("arbread", "Arbitrary Read", "eye.trianglebadge.exclamationmark.fill",
         "Combina todas las primitivas para intentar lectura arbitraria de memoria kernel",
         { log, done in iosurface_research_arb_read({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 29
        ("vtblspray", "Vtable Spray", "cpu.fill",
         "Spray 200 surfaces, localiza vtables via OOB, intenta overwrite para confusión",
         { log, done in iosurface_research_vtbl_spray({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("refcorr", "Refcount Corrupt", "bolt.trianglebadge.exclamationmark.fill",
         "Busca header IOSurface via OOB, corrompe refcount para UAF controlado + reclaim",
         { log, done in iosurface_research_refcount_corrupt({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("pipekrw", "Pipe Kernel R/W", "arrow.left.arrow.right.circle.fill",
         "256 pipes como oráculos de heap kernel — localiza buffers via OOB para R/W primitiva",
         { log, done in iosurface_research_pipe_krw({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 30
        ("oolspray", "OOL Msg Spray", "envelope.fill",
         "Spray 1024 mach OOL messages, libera mitad, reclama con IOSurface para cross-contamination",
         { log, done in iosurface_research_ool_spray({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("ioconncall", "IOKit Method Fuzz", "hammer.fill",
         "Fuzzing de selectores 0-99 en IOSurface user client con inputs crafteados",
         { log, done in iosurface_research_ioconn_call({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("taskintro", "Task Introspection", "brain.filled.head.profile",
         "Harvest kernel info via task_info, vm_region, commpage, host_info, thread state",
         { log, done in iosurface_research_task_intro({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 31
        ("raceuaf", "Race Condition UAF", "bolt.trianglebadge.exclamationmark.fill",
         "4 threads racing SetValue/GetValue/RemoveValue — CVE-2023-32434 style UAF/type confusion",
         { log, done in iosurface_research_race_uaf({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("physmap", "Physical Memory Map", "cpu.fill",
         "100 single-page surfaces, sentinel cross-scan, vm_remap overlap para R/W físico",
         { log, done in iosurface_research_phys_map({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("exploitchain", "Full Exploit Chain", "lock.open.laptopcomputer",
         "Spray+OOB+AllocSize override+kernel scan+vm_remap — cadena completa de explotación",
         { log, done in iosurface_research_exploit_chain({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Round 32
        ("typeconfuse", "Type Confusion", "arrow.triangle.swap",
         "Property store type coercion — CFData↔CFNumber↔CFDictionary type confusion attack",
         { log, done in iosurface_research_type_confuse({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("structmethod", "Struct Method Call", "wrench.and.screwdriver.fill",
         "IOConnectCallStructMethod — struct-based IOKit methods con inputs crafteados",
         { log, done in iosurface_research_struct_method({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("lifecyclerace", "Lifecycle TOCTOU", "tornado",
         "Race create/lookup/free/use — TOCTOU en el objeto IOSurface mismo",
         { log, done in iosurface_research_lifecycle_race({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Tims-Cooked techniques
        ("stalepage", "Stale-Page Alias", "doc.on.doc",
         "Memory entry survives CFRelease — R/W en páginas recicladas (NO parcheado en 27.2)",
         { log, done in iosurface_stale_page_alias({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("notifyuaf", "Notify UAF Race", "bolt.trianglebadge.exclamationmark",
         "CVE-2026-112477 — SetSurfaceNotify + Create/Release race condition",
         { log, done in iosurface_notify_uaf_race({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Jailbreak exploitation phase
        ("kernspray", "Kernel Spray Alias", "cpu.fill",
         "Spray kernel objects en paginas recicladas — lee datos kernel via alias stale",
         { log, done in iosurface_kernel_spray_alias({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("ctrlcorrupt", "Controlled Corruption", "hammer.circle.fill",
         "Corrupcion controlada via alias stale — intenta OOB en propiedades IOSurface",
         { log, done in iosurface_controlled_corruption({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Kernel object spray vectors
        ("oolspray2", "OOL Spray Alias", "envelope.fill",
         "Spray mensajes Mach OOL en paginas recicladas — busca objetos kalloc kernel",
         { log, done in iosurface_ool_spray_alias({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("notifyuaf2", "Notify UAF+Alias", "bolt.shield.fill",
         "Combina notify UAF con alias stale — lee objeto kernel liberado",
         { log, done in iosurface_notify_uaf_alias({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("pipespray", "Pipe Spray Alias", "pipe.and.drop.fill",
         "Spray pipe buffers 16KB en paginas recicladas — busca datos kernel",
         { log, done in iosurface_pipe_spray_alias({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("normalias", "Normal Alias Spray", "rectangle.on.rectangle.angled",
         "Alias stale SIN PurpleGfxMem — paginas vm_allocate pueden compartir con kernel",
         { log, done in iosurface_normal_alias_spray({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("kallocoracle", "Kalloc Oracle", "wand.and.rays",
         "Spray propiedades IOSurface para forzar kalloc kernel — detecta heap layout",
         { log, done in iosurface_property_kalloc_oracle({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("kernharvest", "Kernel Info Harvest", "brain.head.profile.fill",
         "Recoleccion exhaustiva: commpage, task_info, host_info, vm_region scan",
         { log, done in iosurface_kernel_info_harvest({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // Aggressive kernel leak techniques
        ("excportleak", "Deep Thread+PAC Scan", "bolt.shield.fill",
         "Todos los registros ARM64 + NEON + PAC strip + OOL msg scan — sin crash",
         { log, done in iosurface_exc_port_leak({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("zonevoucher", "Voucher Heap Oracle", "server.rack",
         "Spray vouchers + IOSurfaces, mide deltas de memoria kernel — sin host_zone_info",
         { log, done in iosurface_zone_voucher_spray({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("threadportleak", "Thread+Port Leak", "cpu.fill",
         "thread_get_state residuo kernel + mach_port_space_info enumeracion",
         { log, done in iosurface_thread_port_leak({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("pacharvest", "PAC Harvest", "wand.and.stars",
         "16 threads + 10 scans + PAC strip masivo — mapa de direcciones kernel",
         { log, done in iosurface_pac_harvest({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("kallocoverflow", "Kalloc Overflow", "flame.fill",
         "Property overflow en boundaries de kalloc zones — busca leaks de datos kernel",
         { log, done in iosurface_kalloc_overflow({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("heapfengshui", "Heap Feng Shui", "square.grid.3x3.fill",
         "Grooming preciso heap kernel — IOSurface+voucher cross-zone type confusion",
         { log, done in iosurface_heap_fengshui({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("kptroracle", "KPtr Oracle", "target",
         "Correlacion kernel ptr leaked + IOSurface IDs — calcula offsets kernel",
         { log, done in iosurface_kptr_oracle({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("uafcalib", "UAF Calibrate", "antenna.radiowaves.left.and.right",
         "Calibra IOConnectCallAsyncMethod sel17/18 — encuentra forma de llamada correcta",
         { log, done in iosurface_sysctl_leak({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("uaftrigger", "UAF Trigger", "bolt.fill",
         "Registro→Desregistro→Re-registro: crea puntero colgante en IOSurfaceRoot",
         { log, done in iosurface_pixelbuf_scan({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("uafexploit0", "UAF Exploit", "flame.fill",
         "Heap spray + UAF dereference — intenta controlar memoria kernel liberada",
         { log, done in iosurface_pipe_primitive({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // JB23 - Clean new probe
        ("iokitenum", "IOKit Enumerator", "list.bullet.rectangle.portrait.fill",
         "Enumera TODOS los drivers IOKit accesibles desde sandbox — mapea superficie de ataque completa mas alla de IOSurface",
         { log, done in iosurface_iokit_enumerator({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // JB24 - M2Scaler deep fuzz
        ("m2scalerfuzz", "M2Scaler Fuzz", "bolt.shield.fill",
         "Deep fuzz AppleM2ScalerCSCDriver sel 12-19 — CVE-2026-43655 UAF race, memory map, cross-type confusion",
         { log, done in iosurface_m2scaler_fuzz({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // JB25 - CoreGraphics OOB write
        ("cgoobwrite", "CG OOB Write", "doc.richtext.fill",
         "CVE-2026-112611: PDF ShadingType 5 genera write primitivo en CoreGraphics — 4 bytes zero-write a direccion elegida",
         { log, done in iosurface_cg_oob_write({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // JB26 - CG exploit
        ("cgexploit", "CG Exploit", "exclamationmark.shield.fill",
         "CVE-2026-112611 exploit: heap spray + zero-write ISA corruption + multi-write + dyld cache targets",
         { log, done in iosurface_cg_exploit({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // JB27 - Security bypass
        ("secbypass", "Sec Bypass", "lock.open.fill",
         "Zero-write a sandbox/AMFI: dump segmentos, localizar punteros, test privilegios",
         { log, done in iosurface_sec_bypass({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // JB28 - Direct strike
        ("directstrike", "Direct Strike", "bolt.shield.fill",
         "Zero-write directo a sandbox strings + AMFI entitlements + csops flags",
         { log, done in iosurface_direct_strike({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // JB29 - ISA Swizzle
        ("isaswizzle", "ISA Swizzle", "arrow.triangle.swap",
         "ObjC ISA corruption -> fake class -> controlled objc_msgSend -> code exec",
         { log, done in iosurface_isa_swizzle({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // JB30 - GOT Redirect
        ("gotredirect", "GOT Redirect", "arrow.uturn.right.circle",
         "CVE-2026-112611 zero-write GOT entry -> redirect code flow to controlled page",
         { log, done in iosurface_got_redirect({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // JB31 - Shellcode Exec
        ("shellcodeexec", "Shellcode Exec", "terminal.fill",
         "mmap RW -> arm64 shellcode -> mprotect RX -> execute arbitrary code",
         { log, done in iosurface_shellcode_exec({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        // JB32 - JIT Code Exec
        ("jitexec", "ROP Infra", "cpu",
         "ROP chain infrastructure: gadgets + PAC + thread_create + fake stack",
         { log, done in iosurface_jit_exec({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("ropexec", "Exec Paths", "bolt.circle",
         "Safe exec paths: C fptr, ObjC IMP, swizzle, kernel ports, IOKit",
         { log, done in iosurface_rop_exec({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("kernmap", "Kernel Map", "memorychip",
         "IOSurface kernel shared mem + ObjC swizzle exec + info leak",
         { log, done in iosurface_kernel_map({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("syscallrd", "Syscall Redir", "arrow.triangle.turn.up.right.circle",
         "Syscall redirect via swizzle + IOKit probe + csops manipulation",
         { log, done in iosurface_syscall_redirect({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("kernrw", "Kernel R/W", "lock.open.rotation",
         "IOConnectMapMemory64 + struct plist input + property leak + heap spray",
         { log, done in iosurface_kernel_rw({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("objscan", "Obj Scan", "viewfinder",
         "IOSurfaceRef deep object scan + kernel ptr harvest + undoc properties",
         { log, done in iosurface_obj_scan({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("kleak", "K-Leak", "eye.trianglebadge.exclamationmark",
         "sysctl + proc_pidinfo + vm_region + OSSerialize + pipe/port spray",
         { log, done in iosurface_kleak({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("excleak", "Exc Leak", "exclamationmark.shield",
         "task_info + thread_info + exception ports + host_stats + mach_port_kobject",
         { log, done in iosurface_exc_leak({ msg in log(msg as String) }, { res in done(res as! [String: Any]) }) }),
        ("kaslr", "KASLR SC", "waveform.path.ecg",
         "NOOP test - diagnostico de crash",
         { log, done in iosurface_jb40_test({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("uaf41", "UAF Registry", "bolt.shield",
         "CVE-2026-112477: IOSurfaceRoot registry UAF — sel17/sel18 state machine + stale-read oracle",
         { log, done in iosurface_registry_uaf({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("uafexploit", "UAF Exploit", "flame",
         "JB42: Field mapping + refcnt decrement + output dump + kernel R/W primitives",
         { log, done in iosurface_registry_uaf_exploit({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("kptrleak", "KPTR Leak", "eye.trianglebadge.exclamationmark",
         "JB43: Kernel pointer leak — passive oracle + IOSurface shmem + OOL spray + task_info",
         { log, done in iosurface_kptr_leak({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("regexploit", "Reg Exploit v2", "bolt.trianglebadge.exclamationmark",
         "JB44: Registry selector fuzzing + property confusion + pipe oracle + timing",
         { log, done in iosurface_registry_exploit_v2({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("deepsel", "Deep Selector", "cpu",
         "JB45: Deep selector exploitation + timing KASLR + callback confusion",
         { log, done in iosurface_deep_selector_exploit({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("raceexploit", "Race Exploit", "bolt.horizontal.circle",
         "JB46: Multi-threaded race condition UAF exploitation via GCD",
         { log, done in iosurface_race_exploit({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("machspray", "Cross-Conn", "network",
         "JB47: Cross-connection UAF + refcount manipulation + output scan",
         { log, done in iosurface_mach_spray_exploit({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("xcrossext", "XCross-Ext", "arrow.triangle.branch",
         "JB48: Cross-connection data extraction + dangling ref + selector scan",
         { log, done in iosurface_xcross_extract({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("advextract", "Adv-Extract", "arrow.down.doc",
         "JB49: Advanced UAF data extraction — async readback + sel6-16 scan + refcount chain + size variation",
         { log, done in iosurface_adv_extract({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("aggmulti", "Aggressive MV", "bolt.shield.fill",
         "JB50: MapMemory + IOSurface shared mem + OOL port spray + property confusion",
         { log, done in iosurface_aggressive_multivec({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("shmemoracle", "SHMem Oracle", "memorychip.fill",
         "JB51: Property oracle + OOL spray fix + kernel write detect + PDF OOB + combined chain",
         { log, done in iosurface_shmem_kernel_oracle({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("fixedshmem", "Fixed SHMem", "wrench.and.screwdriver.fill",
         "JB52: Fixed UAF (arbitrary regId) + SHMem oracle + PDF OOB + property confusion",
         { log, done in iosurface_fixed_shmem_oracle({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("singleconnuaf", "SC-UAF Exploit", "flame.fill",
         "JB53: Single-conn UAF + field mapping + OOL reclaim + kernel write detect",
         { log, done in iosurface_singleconn_exploit({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("asynccallback", "Async Callback", "bolt.trianglebadge.exclamationmark.fill",
         "JB54: Async UAF callback + reverse reclaim + pipe zone + conn close exploit",
         { log, done in iosurface_async_callback_exploit({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("propcrossspray", "Prop Cross-Spray", "arrow.triangle.swap",
         "JB55: Property cross-spray + notif port + input size + conn type sweep",
         { log, done in iosurface_property_crossspray({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("zoneoracle", "Zone Oracle", "scope",
         "JB56: Zone oracle — trigger kernel ops, detect which fills UAF slot",
         { log, done in iosurface_zone_oracle({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("gptleak", "GPT Heap Leak", "lock.shield",
         "JB57: CVE-2026-112554 — GPT partition name over-read leaks kernel heap",
         { log, done in iosurface_gpt_leak({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("aggressiveexploit", "Aggressive Exploit", "flame",
         "JB58: DiskImages ObjC discovery + DASession mount + UAF type confusion",
         { log, done in iosurface_aggressive_exploit({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("gptmount", "GPT Mount", "externaldrive.fill.badge.exclamationmark",
         "JB59: CVE-2026-112554 — DIAttachParams GPT mount + kernel heap leak",
         { log, done in iosurface_gpt_mount({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("sandboxbypass", "Sandbox Bypass", "lock.open.fill",
         "JB60: Alternative GPT mount — DI1 legacy, bootstrap, IOKit, /dev direct",
         { log, done in iosurface_sandbox_bypass({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("deepdi", "Deep DiskImages", "externaldrive.fill.badge.questionmark",
         "JB61: DiskImages class methods + IORegistry KASLR pointer leak scan",
         { log, done in iosurface_deep_diskimages({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("directattach", "Direct Attach", "arrow.right.circle.fill",
         "JB62: DICommonAttach + RAM disk + DIDeviceHandle + DIBlockDevice paths",
         { log, done in iosurface_direct_attach({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("kptrleak63", "K-Ptr Leak63", "eye.slash.circle.fill",
         "JB63: UAF stale read + IODiskImage deep dive para leak de punteros kernel",
         { log, done in iosurface_kernel_ptrleak({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("oolspray64", "OOL Spray64", "square.grid.3x3.fill",
         "JB64: Zone reclaim via output buffer capture + OOL/cross-conn/pipe/port spray",
         { log, done in iosurface_ool_spray({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("kaslr65", "KASLR Bypass65", "lock.open.rotation",
         "JB65: KASLR bypass via task_info, thread_info, kobject, proc_info, IOSurface selectors",
         { log, done in iosurface_kaslr_bypass({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("sysctl66", "Sysctl+VMRegion66", "magnifyingglass.circle",
         "JB66: sysctl scan + vm_region walk + IOKit deep property scan + IOSurface readback",
         { log, done in iosurface_sysctl_vmregion({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("harvest67", "UAF Harvest67", "arrow.triangle.capsulepath",
         "JB67: UAF temporal read — kernel pointer harvest from freed slot + IOSurface create output scan",
         { log, done in iosurface_uaf_kptr_harvest({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("harvest68", "UAF HarvestV2-68", "arrow.3.trianglepath",
         "JB68: framework surface + serialized plist sel0 + multi-conn UAF + mach port spray",
         { log, done in iosurface_uaf_harvest_v2({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("shmem69", "ShmemTiming69", "clock.arrow.circlepath",
         "JB69: IOSurface shmem + timing side-channel + extended selector scan (sel2-23)",
         { log, done in iosurface_shmem_timing({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("propspray70", "PropSpray70", "arrow.triangle.swap",
         "JB70: UAF reclaim via IOSurface property spray with real surface",
         { log, done in iosurface_uaf_propspray({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("staleread71", "StaleRead71", "bolt.shield.fill",
         "JB71: KASLR bypass — 512x32B groom orphan reclaim stale-read (Blu3P1ll technique)",
         { log, done in iosurface_stale_read_kaslr({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("machmsg72", "MachMsg72", "envelope.badge.shield.half.filled.fill",
         "JB72: Async mach msg leak — read IOKit completion messages for kernel pointers",
         { log, done in iosurface_mach_msg_leak({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("notify73", "Notify73", "bell.badge.waveform.fill",
         "JB73: Notification trigger + selector output scan for kernel pointer leak",
         { log, done in iosurface_notify_trigger_leak({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("orphan74", "Orphan74", "arrow.triangle.branch", "JB74: Orphan reclaim + registry read + memory map for KASLR bypass",
         { log, done in iosurface_orphan_reclaim_leak({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("race75", "Race75", "bolt.horizontal.fill", "JB75: Concurrent UAF race — dispatch deregister+spray timing attack",
         { log, done in iosurface_concurrent_uaf_race({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("escape76", "Escape76", "lock.open.fill", "JB76: Sandbox escape — siriactionsd XPC bookmark resolution (hotd0g)",
         { log, done in iosurface_sandbox_escape_xpc({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("coremedia77", "CoreMedia77", "doc.text.magnifyingglass", "JB77: CoreMedia bytestream fd leak — mediaplaybackd XPC (CVE-2026-112706)",
         { log, done in iosurface_coremedia_fd_leak({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("sysexfil78", "SysExfil78", "externaldrive.fill.badge.person.crop", "JB78: System file exfiltration — kernelcache/dyld/sysinfo via CoreMedia fd leak",
         { log, done in iosurface_sysfile_exfil({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("crashkaslr79", "CrashKASLR79", "exclamationmark.triangle.fill", "JB79: Crash report KASLR extraction — read .ips files via CoreMedia fd leak",
         { log, done in iosurface_crash_kaslr({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("blu3jay80", "Blu3Jay80", "cpu.fill", "JB80: Blu3Jay74 KASLR bypass — zone defrag + UAF + 512x32-byte groom",
         { log, done in iosurface_blu3jay_kaslr({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("samezone81", "SameZone81", "square.grid.3x3.fill", "JB81: Same-zone UAF groom — reclaim with registry entries + conn close race",
         { log, done in iosurface_samezone_uaf({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("ioreg82", "IORegScan82", "list.bullet.rectangle", "JB82: IORegistry tree scan — find kernel pointers in IOService properties",
         { log, done in iosurface_ioreg_kptr_scan({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("kaslr83", "KASLR83", "cpu", "JB83: Multi-vector KASLR — MapMemory + sysctl + kobject + kernelcache",
         { log, done in iosurface_multi_kaslr_probe({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("kaslr84", "KASLR84", "memorychip", "JB84: Advanced KASLR — IOSurface MapMem + GPU shared + fd leak cache",
         { log, done in iosurface_advanced_kaslr({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("kaslr85", "KASLR85", "lock.shield", "JB85: KASLR via fd leak cache + vm_region + task_info flavors",
         { log, done in iosurface_kaslr_fdleak_vmregion({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("kaslr86", "KASLR86", "bolt.shield", "JB86: Timing side-channel + fd leak sysfiles + exception oracle",
         { log, done in iosurface_kaslr_timing_oracle({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("kaslr87", "KASLR87", "target", "JB87: Definitive KASLR — statistical timing + IOSurface kernel + mach_msg",
         { log, done in iosurface_kaslr_definitive({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("census88", "Census88", "list.bullet.rectangle", "JB88: Censo KASLR — identidad + walk sysctl completo + dirfd + matriz sandbox",
         { log, done in iosurface_kaslr_census({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("followup89", "Follow89", "scope", "JB89: Seguimiento — control filtro13 + sysctl por OID + IOServiceOpen + CrashReporter + kern.slide",
         { log, done in iosurface_kaslr_followup({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("surface90", "Surf90", "ruler", "JB90: Superficie — calibrar escaner + identidad conexion + controles sandbox + meta-sysctl + control denegacion + mapa selectores",
         { log, done in iosurface_kaslr_surface({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("recover91", "Rec91", "tray.and.arrow.down", "JB91: Recuperacion — escaner publicado + releer lo ya medido + blob entitlements + hojas sysctl con contenido + identidad por registro + controles sandbox",
         { log, done in iosurface_kaslr_recover({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("bytes93", "Bytes93", "doc.text.magnifyingglass", "JB93: Bytes - veneno y diferencia sobre IOSurfaceRoot: rejilla de aridad, determinismo con doble veneno, comparacion entre procesos, control positivo fuera de IOKit",
         { log, done in iosurface_kaslr_bytes({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("scaler94", "Scaler94", "ruler", "JB94: Scaler - doble veneno sobre el unico canal con bytes (AppleM2ScalerCSCDriver sel 11): W por union de 0xAA y 0x55, determinismo cruzado, sonda de existencia 0..31 sin el selector 1",
         { log, done in iosurface_scaler_bytes({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("aridad95", "Aridad95", "square.grid.3x3.topleft.filled", "JB95: Aridad - la union de cuatro mallas 2-D sobre la tabla de despacho del scaler (cada shim mira dos dimensiones e ignora dos). 226 celdas de linea base sin aridad nueva, luego busqueda real: acertar la aridad ejecuta el cuerpo. Cierra sobre una segunda conexion para ver si la tabla se movio",
         { log, done in iosurface_scaler_arity({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("lectura96", "Lectura96", "ruler.fill", "JB96: Lectura - tres cortes independientes sobre la tabla de despacho del scaler: discriminador de familia de shim por aridad en el selector 0, escalon de outB en los selectores 0, 5 y 11 con el escalar del 5, y clausura de los 28 puntos (k,m) con k+m<=6, inB=0 y outB=0 sobre ocho selectores. 630 celdas, cierre de las formas decisivas sobre conexion nueva",
         { log, done in iosurface_scaler_lectura({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
        ("kaslr97", "KASLR97", "key.horizontal.fill", "JB97: KASLR - resolutor de deslizamiento de Terminus sobre la divulgacion de paginas de kernel liberadas (libcompression + decmpfs). No toca IOKit ni el fallo de ANE. Descomprime el kernelcache exacto de 24A437 que la app trae empaquetado y vota 12 palabras distintas sobre 2^18 ranuras. Empuja la memoria cerca de jetsam: el log va a Documents/JB97-kaslr.log con fsync por linea",
         { log, done in iosurface_kaslr_terminus({ msg in log(msg as String) }, { res in done((res as? [String: Any]) ?? ["verdict": "bridge_nil"]) }) }),
    ]

    var body: some View {
        NavigationStack {
            ScrollView {
                LazyVStack(spacing: 16) {
                    headerSection
                    probeCards
                }
                .padding(.horizontal)
                .padding(.bottom, 30)
            }
            .background(Color(.systemGroupedBackground))
            .navigationTitle("IOSurface Research")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                if running {
                    ToolbarItem(placement: .topBarTrailing) {
                        Button {
                            iosurface_research_stop()
                            // JB97 no es cancelable. iosurface_research_stop() solo pone la
                            // bandera global g_isr_stop, y ni kaslr97.m ni kaslr_slide.c ni
                            // leak.c la consultan nunca: kslide_resolve no tiene via de
                            // cancelacion. Bajar running aqui reactivaria las 193 tarjetas con
                            // el resolutor vivo, y lanzar otra sonda encima de un aparato a
                            // 384 MiB del borde de jetsam con hasta 1900 hilos aparcados es la
                            // via mas corta a perder la corrida sin saber por que.
                            if activeProbe == "kaslr97" {
                                appendLog("[!] JB97 no se puede detener: el resolutor sigue hasta 600 s o hasta que jetsam lo corte. Cierra la app si quieres pararlo.")
                            } else {
                                running = false
                                activeProbe = nil
                                appendLog("[!] Detenido por usuario")
                            }
                        } label: {
                            Label("Detener", systemImage: "stop.circle.fill")
                                .foregroundStyle(.red)
                        }
                    }
                }
            }
        }
    }

    private var headerSection: some View {
        VStack(spacing: 12) {
            Image(systemName: "shield.lefthalf.filled.badge.checkmark")
                .font(.system(size: 44))
                .foregroundStyle(.purple)
            Text("Investigacion IOSurface")
                .font(.title2.weight(.bold))
            Text("Sondas de seguridad para iOS 27. Se ejecutan en TU aparato, sin red.\n\nNo todas son inocuas: algunas provocan a proposito usos de memoria despues de liberarla para ver como responde el kernel. Lo normal es que no pase nada o que la app se cierre, pero un panico de kernel reinicia el telefono. No se pierde nada guardado, porque ninguna escribe en disco.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 20)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 20))
        .padding(.top, 8)
    }

    private var probeCards: some View {
        LazyVStack(spacing: 10) {
            Text("Ronda 1 — Reconocimiento")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)

            ForEach(probes.prefix(5), id: \.id) { probe in
                probeCard(probe)
            }

            Text("Ronda 2 — Sondas Avanzadas")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.purple)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[5..<9], id: \.id) { probe in
                probeCard(probe)
            }

            Text("Ronda 3 — Vectores de Explotacion")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.red)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[9..<12], id: \.id) { probe in
                probeCard(probe)
            }

            Text("Ronda 4 — Explotacion Profunda")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.orange)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[12..<15], id: \.id) { probe in
                probeCard(probe)
            }

            Text("Ronda 5 — Primitivas de Explotacion")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.cyan)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[15..<18], id: \.id) { probe in
                probeCard(probe)
            }

            Text("Ronda 6 — Cadenas de Ataque")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.green)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[18..<21], id: \.id) { probe in
                probeCard(probe)
            }

            Text("Ronda 7 — Superficie de Ataque Kernel")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.red)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[21..<24], id: \.id) { probe in
                probeCard(probe)
            }

            Text("Ronda 8 — Explotacion de Vulnerabilidades")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.yellow)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[24..<27], id: \.id) { probe in
                probeCard(probe)
            }

            Text("Ronda 9 — Cadena CG Overflow")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.pink)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[27..<30], id: \.id) { probe in
                probeCard(probe)
            }

            Text("Ronda 10 — Explotacion Real")
                .font(.caption.weight(.semibold))
                .foregroundStyle(.red)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[30..<33], id: \.id) { probe in
                probeCard(probe)
            }

            // --- ROUND 11 ---
            Text("Round 11 — System Service TOCTOU")
                .font(.caption.bold())
                .foregroundStyle(.indigo)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[33..<36], id: \.id) { probe in
                probeCard(probe)
            }

            // --- ROUND 12 ---
            Text("Round 12 — Aggressive Exploitation")
                .font(.caption.bold())
                .foregroundStyle(.orange)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[36..<39], id: \.id) { probe in
                probeCard(probe)
            }

            // --- ROUND 13 ---
            Text("Round 13 — Real Exploit Primitives")
                .font(.caption.bold())
                .foregroundStyle(.red)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[39..<42], id: \.id) { probe in
                probeCard(probe)
            }

            // --- ROUND 14 ---
            Text("Round 14 — Kernel Boundary Attacks")
                .font(.caption.bold())
                .foregroundStyle(.pink)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[42..<45], id: \.id) { probe in
                probeCard(probe)
            }

            // --- ROUND 15 ---
            Text("Round 15 — Kernel R/W Hunt")
                .font(.caption.bold())
                .foregroundStyle(.purple)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[45..<48], id: \.id) { probe in
                probeCard(probe)
            }

            // --- ROUND 16 ---
            Text("Round 16 — Kernel R/W Weaponization")
                .font(.caption.bold())
                .foregroundStyle(.red)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[48..<51], id: \.id) { probe in
                probeCard(probe)
            }

            // --- ROUND 17 ---
            Text("Round 17 — Mach Port Structure Exploitation")
                .font(.caption.bold())
                .foregroundStyle(.orange)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[51..<54], id: \.id) { probe in
                probeCard(probe)
            }

            // --- ROUND 18 ---
            Text("Round 18 — Stable Heap Grooming")
                .font(.caption.bold())
                .foregroundStyle(.red)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[54..<57], id: \.id) { probe in
                probeCard(probe)
            }

            // --- ROUND 19 ---
            Text("Round 19 — Property Dictionary Hijack")
                .font(.caption.bold())
                .foregroundStyle(.cyan)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[57..<60], id: \.id) { probe in
                probeCard(probe)
            }

            // --- ROUND 20 ---
            Text("Round 20 — Kalloc Zone Reclaim")
                .font(.caption.bold())
                .foregroundStyle(.mint)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[60..<63], id: \.id) { probe in
                probeCard(probe)
            }

            // --- ROUND 21 ---
            Text("Round 21 — Kalloc Bucket Precision")
                .font(.caption.bold())
                .foregroundStyle(.orange)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[63..<66], id: \.id) { probe in
                probeCard(probe)
            }

            // --- ROUND 22 ---
            Text("Round 22 — Internal Key Exploitation")
                .font(.caption.bold())
                .foregroundStyle(.red)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[66..<69], id: \.id) { probe in
                probeCard(probe)
            }

            // --- ROUND 23 ---
            Text("Round 23 — IOKit Brute Force")
                .font(.caption.bold())
                .foregroundStyle(.purple)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[69..<72], id: \.id) { probe in
                probeCard(probe)
            }

            // --- ROUND 24 ---
            Text("Round 24 — GPU/Metal Exploitation")
                .font(.caption.bold())
                .foregroundStyle(.cyan)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[72..<75], id: \.id) { probe in
                probeCard(probe)
            }

            // --- ROUND 25 ---
            Text("Round 25 — Deep Service Exploitation")
                .font(.caption.bold())
                .foregroundStyle(.red)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[75..<78], id: \.id) { probe in
                probeCard(probe)
            }

            // --- ROUND 26 ---
            Text("Round 26 — Maximum Aggression")
                .font(.caption.bold())
                .foregroundStyle(.red)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[78..<81], id: \.id) { probe in
                probeCard(probe)
            }

            // --- ROUND 27 ---
            Text("Round 27 — Kernel Primitives")
                .font(.caption.bold())
                .foregroundStyle(.red)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[81..<84], id: \.id) { probe in
                probeCard(probe)
            }

            Text("Round 28 — Kernel R/W Construction")
                .font(.caption.bold())
                .foregroundStyle(.red)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[84..<87], id: \.id) { probe in
                probeCard(probe)
            }

            // --- ROUND 29 ---
            Text("Round 29 — Kernel Takeover")
                .font(.caption.bold())
                .foregroundStyle(.red)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[87..<90], id: \.id) { probe in
                probeCard(probe)
            }

            // --- ROUND 30 ---
            Text("Round 30 — Strategy Pivot")
                .font(.caption.bold())
                .foregroundStyle(.red)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[90..<93], id: \.id) { probe in
                probeCard(probe)
            }

            // --- ROUND 31 ---
            Text("Round 31 — Exploit Chain")
                .font(.caption.bold())
                .foregroundStyle(.red)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[93..<96], id: \.id) { probe in
                probeCard(probe)
            }

            // --- ROUND 32 ---
            Text("Round 32 — Bug Hunting")
                .font(.caption.bold())
                .foregroundStyle(.red)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[96..<probes.count - 19], id: \.id) { probe in
                probeCard(probe)
            }

            // --- JB40-JB64: UAF EXPLOIT CHAIN ---
            Text("JB40-JB70 — UAF Exploit Chain")
                .font(.caption.bold())
                .foregroundStyle(.green)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(.leading, 4)
                .padding(.top, 8)

            ForEach(probes[(probes.count - 31)...], id: \.id) { probe in
                probeCard(probe)
            }

            if !log.isEmpty { logSection }
        }
    }

    private func probeCard(_ probe: (id: String, name: String, icon: String, desc: String, action: (@escaping (String) -> Void, @escaping ([String: Any]) -> Void) -> Void)) -> some View {
        Button {
            runProbe(probe)
        } label: {
            HStack(spacing: 14) {
                Image(systemName: probe.icon)
                    .font(.title2)
                    .foregroundStyle(.purple)
                    .frame(width: 36)
                VStack(alignment: .leading, spacing: 3) {
                    Text(probe.name)
                        .font(.headline)
                        .foregroundStyle(.primary)
                    Text(probe.desc)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                }
                Spacer()
                if activeProbe == probe.id {
                    ProgressView()
                } else {
                    Image(systemName: "play.circle.fill")
                        .font(.title2)
                        .foregroundStyle(.purple.opacity(0.7))
                }
            }
            .padding(14)
            .background(
                RoundedRectangle(cornerRadius: 14)
                    .fill(activeProbe == probe.id
                          ? Color.purple.opacity(0.08)
                          : Color(.secondarySystemGroupedBackground))
            )
        }
        .disabled(running)
        .buttonStyle(.plain)
    }

    private var logSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Label("Log", systemImage: "terminal.fill")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                Button {
                    log = ""
                } label: {
                    Text("Limpiar")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            ScrollViewReader { proxy in
                ScrollView {
                    Text(log)
                        .font(.system(.caption2, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .id("logBottom")
                }
                .frame(height: 240)
                .onChange(of: log) { _ in
                    proxy.scrollTo("logBottom", anchor: .bottom)
                }
            }
        }
        .padding()
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 16))
    }

    private func appendLog(_ msg: String) {
        DispatchQueue.main.async {
            log += msg + "\n"
        }
    }

    private func runProbe(_ probe: (id: String, name: String, icon: String, desc: String, action: (@escaping (String) -> Void, @escaping ([String: Any]) -> Void) -> Void)) {
        running = true
        activeProbe = probe.id
        appendLog("=== \(probe.name) ===")
        probe.action(
            { msg in appendLog(msg) },
            { res in
                DispatchQueue.main.async {
                    running = false
                    activeProbe = nil
                    results = res
                    appendLog("[OK] Completado. Anomalias: \(res["anomalies"] ?? res["accepted_selectors"] ?? "N/A")")
                }
            }
        )
    }
}

#Preview {
    ResearchView()
}
