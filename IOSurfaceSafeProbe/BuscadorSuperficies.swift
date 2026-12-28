//
//  BuscadorSuperficies.swift
//  Busca por su cuenta TODAS las superficies temables del aparato.
//
//  POR QUE EXISTE. Los dos tweaks que funcionan de verdad en este aparato, el teclado del
//  marcador y la imagen de lanzamiento, se encontraron a mano, uno a uno. La investigacion de
//  cfprefsd explico por que funcionan: no son preferencias, son FICHEROS DE IMAGEN que iOS lee
//  directo del disco, y cfprefsd no manda ahi. Cualquier otra carpeta de imagenes escribible es,
//  por el mismo motivo, otro tweak posible.
//
//  Asi que en vez de seguir adivinando, esto recorre los contenedores concedidos y saca
//  las carpetas con imagenes dentro. Lo que encuentre es la lista de lo que se puede tematizar.
//
//  SOLO LEE. No escribe, no toca, no renombra. Es un mapa, no una herramienta de cambio.
//

import SwiftUI
import Foundation
import Darwin

@MainActor
final class BuscadorSuperficies: ObservableObject {

    /// Una carpeta con imagenes dentro.
    struct Superficie: Identifiable, Hashable {
        let id: String            // ruta de la carpeta
        let contenedor: String    // a que contenedor pertenece
        let ficheros: Int
        let bytes: Int
        let tipos: String         // "PNG", "KTX/AAPL", "JPEG", mezclas
        let escribible: Bool
        let muestra: String       // nombre de un fichero, para reconocerla
        /// Las dimensiones de la muestra, cuando se pueden leer.
        let ancho: Int
        let alto: Int
        /// A que app pertenece el contenedor. Sin esto el informe son rutas con un UUID y hay
        /// que adivinar de quien es cada una.
        let app: String
        let clase: Clase
    }

    /// Para que no se pueda pintar encima de algo que son datos del usuario.
    enum Clase: String {
        /// Superficie de apariencia: se puede tematizar.
        case tematizable
        /// Datos del usuario (sus fotos, sus documentos). NO se toca.
        case personal
        /// Cache de red: se vuelve a descargar sola, asi que tematizarla no dura nada.
        case cache
        /// No se sabe lo que es.
        case desconocida
        /// Ya la lleva otro apartado de esta app, o es de la app misma. NO se toca desde aqui:
        /// tematizar sobre lo que ya tematizo el apartado de lanzamiento guardaria como
        /// "original" la imagen YA cambiada, y entonces no quedaria ninguna copia del original
        /// de verdad. Y la carpeta de respaldos vive en el contenedor de esta app, que el
        /// buscador tambien recorre: pintar encima de ella destruiria las copias de todo.
        case gestionada

        var etiqueta: String {
            switch self {
            case .tematizable: return "TEMATIZABLE"
            case .personal:    return "TUS DATOS"
            case .cache:       return "cache de red"
            case .desconocida: return "sin clasificar"
            case .gestionada:  return "ya la lleva otro apartado"
            }
        }
        /// .desconocida SI se deja tocar, a proposito: el aparato tiene superficies utiles que
        /// ninguna lista de palabras va a reconocer, y dejarlas fuera seria renunciar a ellas.
        /// Lo que no puede pasar es que no se note: la fila y el dialogo dicen la clase, para
        /// que "sin clasificar" se lea antes de pulsar y no despues.
        var seDejaTocar: Bool { self == .tematizable || self == .desconocida }
    }

    /// Clasifica una carpeta por su ruta. Es conservador a proposito: ante la duda, "desconocida"
    /// y no "tematizable", porque lo que esta en juego es escribir encima de ficheros ajenos.
    nonisolated static func clasificar(_ ruta: String) -> Clase {
        let r = ruta.lowercased()
        // PRIMERO lo que ya lleva otro apartado o es de esta misma app. Va delante de todo
        // porque "splashboard" tambien casa la lista de tematizables de mas abajo, y ahi la
        // gestiona el apartado de imagen de lanzamiento con su propio respaldo.
        for s in ["superficie-respaldo", "eligibility-respaldo", "/lanzamiento-respaldo",
                  "/iosurfacesafeprobe", "com.ioezgamer", "/splashboard/snapshots",
                  "/telephonyui"] where r.contains(s) {
            return .gestionada
        }
        // Datos del usuario. Pintar encima de esto seria destruir sus fotos o sus documentos.
        // Sin barra final: la ruta que llega aqui es la de la carpeta HOJA, y
        // deletingLastPathComponent nunca deja barra al final, asi que "/drafts/" no casaba
        // .../Documents/Drafts, que es justo la carpeta que se ofrecia como superficie.
        for s in ["/documents/jpeg", "/thumbnails", "/document/thumbnails", "/dcim",
                  "/photos", "/camera", "/drafts", "/offlineimages", "/filestore",
                  "/media", "/attachments", "/adjuntos", "/received", "/downloads",
                  "/mensajes", "/documentos", "/scans", "/escaneos",
                  "/library/sms", "/recordings",
                  // El barrido del 27-12 saco estas cuatro familias como "sin clasificar", y
                  // .desconocida SI se deja tocar. Son datos del usuario, no apariencia:
                  "/n_backup", "/editor-projects", "/saved-histories", "/cloud_project_uploads",
                  // "/thumbs" sin la "nail": la misma app traia videos/thumbnails (que si se
                  // reconocia) y Support/<id>/thumbs (que no), siendo lo mismo.
                  "/thumbs",
                  // Media de las conversaciones, por id de chat, y fotos de perfil de contactos.
                  "/gallerymedia", "/spotlight-profile",
                  // Material de grabacion y montaje a medio hacer.
                  "/sampling/", "/autocut"] where r.contains(s) {
            return .personal
        }
        // Cache de red: se repuebla sola, asi que el tema no dura.
        for s in ["imagecache", "imagepipeline", "diskcache", "urlcache", "fscacheddata",
                  "kingfisher", "pindiskcache", "imagedownloader", "/cask/",
                  // La lista de ignorar lleva "/Library/WebKit", pero el cache de red vive en
                  // "/Library/Caches/WebKit", que no casa, y salia como candidato.
                  "networkcache", "/webkit/", "ssnap_image_cache",
                  "graphicscache", "/link presentation icons"] where r.contains(s) {
            return .cache
        }
        // Superficies de apariencia de verdad, las que salieron en el barrido de este aparato.
        for s in ["telephonyui", "splashboard", "/wallpaper", "/themes/", "/dial/", "/dialcustome",
                  "touch icons", "password icons", "/notoemoji", "/videofilter",
                  "/custom3davatar", "/effectspipe"] where r.contains(s) {
            return .tematizable
        }
        // Carpetas de emoji: se llaman por el numero de version y dentro hay U+XXXX.png.
        if r.range(of: "/documents/[0-9]+\\.[0-9]+$", options: .regularExpression) != nil {
            return .tematizable
        }
        return .desconocida
    }

    @Published private(set) var superficies: [Superficie] = []
    @Published private(set) var buscando = false
    @Published private(set) var progreso = 0.0
    @Published private(set) var estado = ""
    @Published private(set) var informe = ""

    /// Carpetas que NO interesan: son cache que iOS regenera, o datos de la app, no apariencia.
    /// Sin este filtro el informe sale con miles de entradas de caches de imagenes de red
    /// (fotos de perfil descargadas, miniaturas) que no son superficies del sistema.
    /// El contenedor de ESTA app. El buscador recorre /var/mobile/Containers/Data/Application
    /// entero, y el propio esta ahi dentro: sin esto, la carpeta de respaldos salia en la lista
    /// como una superficie mas (tiene PNG, es escribible, no casa ningun patron), y pintar
    /// encima de ella habria destruido las copias de todas las demas.
    private nonisolated static var contenedorPropio: String {
        let d = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first?.path ?? ""
        return (d as NSString).deletingLastPathComponent
    }

    private static let ignorar = [
        "/Library/Caches/com.apple.", "/tmp/", "/Library/HTTPStorages",
        "/Library/WebKit", "/Library/Cookies", "/.com.apple.mobile_container_manager",
        // Era "/Library/Application Support/Google" entero, para cortar ruido. Se llevaba por
        // delante Chrome/<id>/Snapshots, que es justo lo que el buscador de generados saco con
        // 6 puntos: 108 JPEG a 1284x2253 y 987 KB de media, compuestos aqui para esta pantalla.
        // El ruido que se queria cortar esta en las caches, no en las instantaneas.
        "/Library/Application Support/Google/Chrome/Default",
        "/Library/Application Support/GoogleAnalytics",
        "/Library/Caches/fsCachedData",
    ]

    /// Firmas de cabecera. Un fichero se cuenta por lo que ES, no por como se llama: en este
    /// aparato los .ktx de SplashBoard llevan cabecera AAPL y no la del formato KTX real.
    private nonisolated static func tipo(_ d: Data) -> String? {
        guard d.count >= 8 else { return nil }
        let b = [UInt8](d.prefix(8))
        if b[0] == 0x89, b[1] == 0x50, b[2] == 0x4E, b[3] == 0x47 { return "PNG" }
        if b[0] == 0xFF, b[1] == 0xD8, b[2] == 0xFF { return "JPEG" }
        if b[0] == 0x41, b[1] == 0x41, b[2] == 0x50, b[3] == 0x4C { return "KTX/AAPL" }
        if b[0] == 0xAB, b[1] == 0x4B, b[2] == 0x54, b[3] == 0x58 { return "KTX" }
        if b[0] == 0x42, b[1] == 0x4F, b[2] == 0x56, b[3] == 0x41 { return "CAR" }
        if b[0] == 0x47, b[1] == 0x49, b[2] == 0x46 { return "GIF" }
        // RIFF es un contenedor, no un formato: los .bank de audio tambien lo son y se contaban
        // como imagenes. El sello real del WEBP esta en los bytes 8..11.
        if b[0] == 0x52, b[1] == 0x49, b[2] == 0x46, b[3] == 0x46 {
            guard d.count >= 12 else { return nil }
            let w = [UInt8](d[8..<12])
            return (w == [0x57, 0x45, 0x42, 0x50]) ? "WEBP" : nil
        }
        return nil
    }

    /// Medidas de una cabecera AAPL (offsets 40 y 44) o de un PNG (offsets 16 y 20).
    private nonisolated static func medidas(_ d: Data, _ t: String) -> (Int, Int) {
        func be32(_ o: Int) -> Int {
            guard d.count >= o + 4 else { return 0 }
            return d.withUnsafeBytes { Int(UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: o, as: UInt32.self))) }
        }
        func le32(_ o: Int) -> Int {
            guard d.count >= o + 4 else { return 0 }
            return d.withUnsafeBytes { Int($0.loadUnaligned(fromByteOffset: o, as: UInt32.self)) }
        }
        if t == "PNG" { return (be32(16), be32(20)) }
        if t == "KTX/AAPL" { return (le32(40), le32(44)) }
        return (0, 0)
    }

    func buscar(contenedores: [String]?) {
        guard !buscando else { return }
        guard let cs = contenedores, !cs.isEmpty else {
            estado = "Primero hay que correr el barrido: de ahi salen los contenedores."
            return
        }
        buscando = true
        progreso = 0
        estado = "Buscando superficies..."
        superficies = []

        Task.detached(priority: .userInitiated) {
            let fm = FileManager.default
            var halladas: [Superficie] = []
            var cortados = 0

            let propio = Self.contenedorPropio
            for (i, c) in cs.enumerated() {
                if i % 5 == 0 {
                    let pct = Double(i) / Double(cs.count)
                    // `cuantas` se copia a una constante ANTES del Task, igual que pct, hechos y
                    // n. Antes el closure leia halladas.count directamente: al capturar una var
                    // local mutable, el hilo principal leia el array mientras este hilo le hacia
                    // append, y si el append ampliaba el buffer se leia memoria ya liberada.
                    // Es lo que los otros tres ficheros del proyecto ya evitaban.
                    let hechos = i, n = cs.count, cuantas = halladas.count
                    Task { @MainActor in
                        self.progreso = pct
                        self.estado = "Contenedor \(hechos) de \(n), \(cuantas) superficies"
                    }
                }
                // El contenedor de esta misma app se salta entero: dentro viven los respaldos
                // de todo lo demas, y salian en la lista como una superficie mas.
                if !propio.isEmpty, c.hasPrefix(propio) || propio.hasPrefix(c) { continue }
                // Se concede JUSTO ANTES de recorrer: el barrido enseno que las extensiones de
                // sandbox no se conservan todas.
                guard wq_grant(c) else { continue }
                // Se pregunta al gestor de contenedores de quien es, igual que hace el barrido.
                let quien = BarridoContenedores.identidadDe(c) ?? "(sin identificar)"

                guard let en = fm.enumerator(at: URL(fileURLWithPath: c),
                                             includingPropertiesForKeys: [.isDirectoryKey, .fileSizeKey],
                                             options: [.skipsHiddenFiles]) else { continue }
                // Agrupado por carpeta: lo que interesa es "esta carpeta tiene 48 PNG", no cada
                // fichero suelto.
                var porCarpeta: [String: (n: Int, bytes: Int, tipos: Set<String>,
                                          muestra: String, w: Int, h: Int)] = [:]
                var vistos = 0
                while let u = en.nextObject() as? URL {
                    vistos += 1
                    // Tope por contenedor. Sin el, una cache de WhatsApp con 80000 ficheros deja
                    // la busqueda corriendo minutos por UN solo contenedor.
                    if vistos > 4000 { cortados += 1; en.skipDescendants(); break }
                    let ruta = u.path
                    if Self.ignorar.contains(where: { ruta.contains($0) }) {
                        en.skipDescendants(); continue
                    }
                    guard (try? u.resourceValues(forKeys: [.isDirectoryKey]).isDirectory) == false
                    else { continue }

                    // Solo se leen los primeros 64 bytes para la firma: abrir enteros ficheros de
                    // 4 MB para mirar 8 bytes seria absurdo con miles de ellos.
                    guard let fh = FileHandle(forReadingAtPath: ruta) else { continue }
                    let cab = (try? fh.read(upToCount: 64)) ?? Data()
                    try? fh.close()
                    guard let t = Self.tipo(cab) else { continue }

                    let carpeta = u.deletingLastPathComponent().path
                    let tam = (try? u.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
                    let (w, h) = Self.medidas(cab, t)
                    if var e = porCarpeta[carpeta] {
                        e.n += 1; e.bytes += tam; e.tipos.insert(t)
                        if e.w == 0, w > 0 { e.w = w; e.h = h; e.muestra = u.lastPathComponent }
                        porCarpeta[carpeta] = e
                    } else {
                        porCarpeta[carpeta] = (1, tam, [t], u.lastPathComponent, w, h)
                    }
                }

                for (carpeta, e) in porCarpeta {
                    // Una carpeta con una sola imagen rara vez es una superficie del sistema;
                    // suele ser un dato suelto de la app. Se piden 3 o mas.
                    guard e.n >= 3 else { continue }
                    halladas.append(Superficie(
                        id: carpeta, contenedor: c, ficheros: e.n, bytes: e.bytes,
                        tipos: e.tipos.sorted().joined(separator: "+"),
                        escribible: access(carpeta, W_OK) == 0,
                        muestra: e.muestra, ancho: e.w, alto: e.h,
                        app: quien, clase: Self.clasificar(carpeta)))
                }
            }

            // Las escribibles primero, y dentro de ellas las de mas ficheros: lo aprovechable
            // arriba, sin tener que buscarlo.
            // Primero lo que de verdad sirve. Antes mandaba el numero de ficheros, y arriba del
            // todo salian las caches de red con miles de imagenes, que son justo las que no
            // interesan: lo util quedaba enterrado a mitad de lista.
            func orden(_ s: Superficie) -> Int {
                switch s.clase {
                case .tematizable: return 0
                case .desconocida: return 1
                case .gestionada:  return 2
                case .cache:       return 3
                case .personal:    return 4
                }
            }
            halladas.sort {
                if $0.escribible != $1.escribible { return $0.escribible }
                if orden($0) != orden($1) { return orden($0) < orden($1) }
                return $0.ficheros > $1.ficheros
            }

            let escribibles = halladas.filter { $0.escribible }
            var txt = "SUPERFICIES TEMABLES\n"
            let tema = halladas.filter { $0.clase == .tematizable && $0.escribible }
            txt += "\(halladas.count) carpetas con 3 o mas imagenes; \(escribibles.count) escribibles; "
            txt += "\(tema.count) son superficies de apariencia de verdad.\n"
            txt += "TUS DATOS = fotos o documentos tuyos, NO se tocan. cache de red = se vuelve a "
            txt += "descargar sola, asi que el tema no duraria.\n"
            txt += "Solo se ha LEIDO. Una carpeta escribible es un tweak POSIBLE, no uno probado.\n"
            if cortados > 0 {
                txt += "AVISO: \(cortados) contenedores se cortaron al llegar al tope de 4000 ficheros, "
                txt += "asi que NO se miraron enteros. Si falta una app que esperabas, es por esto.\n"
            }
            for s in halladas.prefix(400) {
                let med = s.ancho > 0 ? "  \(s.ancho)x\(s.alto)" : ""
                txt += "\n[\(s.clase.etiqueta)] \(s.escribible ? "escribible" : "solo lectura") "
                txt += "\(s.ficheros) \(s.tipos)\(med)\n"
                txt += "  \(s.app)\n  \(s.id)\n  ej: \(s.muestra)  (\(s.bytes / 1024) KB)\n"
            }
            if halladas.count > 400 { txt += "\n... y \(halladas.count - 400) mas\n" }

            await MainActor.run { [halladas, txt, escribibles] in
                self.superficies = halladas
                self.informe = txt
                self.buscando = false
                self.progreso = 1
                self.estado = "\(halladas.count) superficies, \(escribibles.count) escribibles."
            }
        }
    }
}
