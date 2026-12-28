//
//  BuscadorGenerados.swift
//  Busca caches GENERADOS POR EL APARATO, que es otra cosa que buscar carpetas con imagenes.
//
//  POR QUE EXISTE, y es una leccion que costo una prueba fallida. El buscador de superficies
//  saco 27 carpetas "de apariencia" y se tematizo la de los fondos de WhatsApp. No se vio nada:
//  el selector siguio mostrando los originales. Mirando los nombres de fichero de las 27, todas
//  resultaron ser lo mismo:
//
//      Chess.com piezas   d3e34532-9dbd-11f1-...-wps        paquete descargado
//      GloryFit esferas   dial_RH348_172x320_106984_0.png   paquete descargado
//      Zoom avatares      B9FDF455-941B-4EA5-...            descargado
//      Gmail emoji        Documents/26.3/U+1F61E.png        pack versionado
//      WhatsApp fondos    wallpaper_blue_stars_karol_g.jpg  campana
//
//  Contenido descargado. Y lo descargado el servidor lo repone o lo revalida, asi que pintarlo
//  encima no dura. Las DOS superficies que si funcionan en este aparato no se parecen en nada:
//
//      TelephonyUI-10                               lo dibuja el Telefono, indice de generacion
//      SplashBoard/Snapshots/<bundleid> - {DEFAULT GROUP}   lo hace SpringBoard, por app instalada
//
//  No se bajan de ningun lado: las fabrica el propio aparato y nadie las revalida contra un
//  manifiesto. Ese es el predictor de verdad, y no "es arte".
//
//  Asi que esto puntua cada carpeta por señales de haber sido GENERADA AQUI, y lo dice: cada
//  candidata viene con sus razones, para que se pueda discutir la puntuacion y no haya que
//  creersela.
//
//  SOLO LEE. No escribe, no toca, no renombra.
//

import SwiftUI
import Foundation
import Darwin

@MainActor
final class BuscadorGenerados: ObservableObject {

    struct Candidata: Identifiable, Hashable {
        let id: String          // ruta de la carpeta
        let app: String
        let ficheros: Int
        let bytes: Int
        let tipos: String
        let ancho: Int
        let alto: Int
        let escribible: Bool
        let puntos: Int
        let razones: [String]
        /// Para poder tematizar desde aqui hace falta la raiz del contenedor.
        let contenedor: String
        /// La clase del otro buscador. Sin esto, esta tarjeta podria acabar ofreciendo las
        /// fotos del usuario: la puntuacion de "generado aqui" no sabe nada de eso.
        let clase: BuscadorSuperficies.Clase
        /// Lo que delataba a los fondos de WhatsApp: 2145 KB entre 86 ficheros son 25 KB cada
        /// uno, que no es un fondo de pantalla sino su miniatura.
        var mediaKB: Int { ficheros > 0 ? (bytes / ficheros) / 1024 : 0 }
    }

    @Published private(set) var candidatas: [Candidata] = []
    @Published private(set) var buscando = false
    @Published private(set) var progreso = 0.0
    @Published private(set) var estado = ""
    @Published private(set) var informe = ""

    /// Se recorren por orden y con presupuesto PROPIO cada una. El buscador anterior gastaba un
    /// solo tope de 4000 por contenedor en el orden que el enumerador quisiera, y por eso 9
    /// contenedores se cortaron sin haber mirado Library/Caches siquiera.
    private static let raices = ["Library/Caches", "Library/Application Support",
                                 "Library", "Documents"]
    private static let topePorRaiz = 1500

    private static let descartar = ["/Library/Caches/fsCachedData", "/Library/HTTPStorages",
                                    "/Library/Cookies", "/Library/WebKit",
                                    "/.com.apple.mobile_container_manager"]

    // MARK: - Firmas

    private nonisolated static func tipo(_ d: Data) -> String? {
        guard d.count >= 12 else { return nil }
        let b = [UInt8](d.prefix(12))
        if b[0] == 0x89, b[1] == 0x50, b[2] == 0x4E, b[3] == 0x47 { return "PNG" }
        if b[0] == 0xFF, b[1] == 0xD8, b[2] == 0xFF { return "JPEG" }
        if b[0] == 0x41, b[1] == 0x41, b[2] == 0x50, b[3] == 0x4C { return "KTX/AAPL" }
        if b[0] == 0xAB, b[1] == 0x4B, b[2] == 0x54, b[3] == 0x58 { return "KTX" }
        if b[0] == 0x42, b[1] == 0x4F, b[2] == 0x56, b[3] == 0x41 { return "CAR" }
        if b[0] == 0x47, b[1] == 0x49, b[2] == 0x46 { return "GIF" }
        if b[0] == 0x52, b[1] == 0x49, b[2] == 0x46, b[3] == 0x46 {
            return [UInt8](d[8..<12]) == [0x57, 0x45, 0x42, 0x50] ? "WEBP" : nil
        }
        return nil
    }

    /// PNG y AAPL van en la cabecera. El JPEG NO, y esa falta fue justo la que dejo pasar las
    /// miniaturas de WhatsApp sin medidas: hay que recorrer los segmentos hasta el SOF.
    private nonisolated static func medidas(_ d: Data, _ t: String) -> (Int, Int) {
        func be16(_ o: Int) -> Int {
            guard d.count >= o + 2 else { return 0 }
            return Int(d[d.startIndex + o]) << 8 | Int(d[d.startIndex + o + 1])
        }
        func be32(_ o: Int) -> Int {
            guard d.count >= o + 4 else { return 0 }
            return d.withUnsafeBytes {
                Int(UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: o, as: UInt32.self)))
            }
        }
        func le32(_ o: Int) -> Int {
            guard d.count >= o + 4 else { return 0 }
            return d.withUnsafeBytes { Int($0.loadUnaligned(fromByteOffset: o, as: UInt32.self)) }
        }
        if t == "PNG" { return (be32(16), be32(20)) }
        if t == "KTX/AAPL" { return (le32(40), le32(44)) }
        guard t == "JPEG" else { return (0, 0) }
        var i = 2
        while i + 9 < d.count {
            guard d[d.startIndex + i] == 0xFF else { i += 1; continue }
            let m = d[d.startIndex + i + 1]
            // SOF0..SOF15 llevan las medidas; DHT(C4), JPG(C8) y DAC(CC) no, aunque caen dentro.
            if m >= 0xC0, m <= 0xCF, m != 0xC4, m != 0xC8, m != 0xCC {
                return (be16(i + 7), be16(i + 5))
            }
            if m == 0x01 || (m >= 0xD0 && m <= 0xD9) { i += 2; continue }
            let largo = be16(i + 2)
            if largo < 2 { return (0, 0) }
            i += 2 + largo
        }
        return (0, 0)
    }

    // MARK: - La puntuacion

    /// Mide la racha de hex mas larga, no si el nombre ENTERO lo es. Probado contra los nombres
    /// reales de este aparato: exigir el nombre entero dejaba escapar "d3e34532-...-wps" de
    /// Chess y "5B7F723F-...@3x.ktx" de SplashBoard, porque el sufijo rompia la condicion.
    private nonisolated static func pareceUUIDoHex(_ n: String) -> Bool {
        var mejor = 0, actual = 0
        for c in n where c != "-" {
            if c.isHexDigit { actual += 1; mejor = max(mejor, actual) } else { actual = 0 }
        }
        return mejor >= 24
    }

    /// Puntua y EXPLICA. Devolver las razones es lo que permite no fiarse de la puntuacion.
    nonisolated static func puntuar(ruta: String, nombres: [String],
                                    instalados: Set<String>,
                                    anchoPantalla: Int, altoPantalla: Int) -> (Int, [String]) {
        let r = ruta.lowercased()
        let hoja = (ruta as NSString).lastPathComponent
        var p = 0
        var razones: [String] = []

        // --- A favor: huellas de haberse fabricado en este aparato ---

        // Cuando una señal local fuerte dispara, los nombres UUID dejan de ser prueba de
        // descarga: un almacen generado aqui los usa igual, como hace SplashBoard con los
        // identificadores de escena. Sin esto la razon que se imprimia era sencillamente falsa.
        var huellaLocalFuerte = false

        // La firma mas fuerte, y la de SplashBoard: la carpeta lleva dentro el identificador de
        // una app que esta instalada AQUI. Eso no puede venir en un paquete de servidor.
        if let bid = instalados.filter({ !$0.isEmpty && hoja.contains($0) })
                                .max(by: { $0.count < $1.count }) {
            p += 4
            huellaLocalFuerte = true
            razones.append("lleva el bundle id de una app instalada (\(bid))")
        }
        // La de TelephonyUI: indice de generacion al final del nombre.
        if hoja.range(of: "[A-Za-z]+-[0-9]{1,3}$", options: .regularExpression) != nil {
            p += 3
            razones.append("termina en indice de generacion, como TelephonyUI-10")
        }
        if r.contains("snapshot") || r.contains("{default group}") || r.contains("sceneid:") {
            p += 3
            huellaLocalFuerte = true
            razones.append("es un almacen de instantaneas de escena")
        }
        // Arte compuesto PARA esta pantalla: o lo dice la escala, o lo dicen los pixeles.
        if nombres.contains(where: { $0.contains("@2x") || $0.contains("@3x") }) {
            p += 2
            razones.append("ficheros rotulados con la escala de pantalla (@2x/@3x)")
        }
        if anchoPantalla > 0,
           r.contains(String(anchoPantalla)) || r.contains(String(altoPantalla))
            || nombres.contains(where: { $0.contains(String(anchoPantalla))
                                      || $0.contains(String(altoPantalla)) }) {
            p += 2
            razones.append("lleva las medidas en pixeles de ESTA pantalla")
        }
        // Nombres con sentido propio de la app (other-1--hi-mask) en vez de identificadores.
        let conUUID = nombres.filter { pareceUUIDoHex($0) }.count
        if !nombres.isEmpty, conUUID == 0 {
            p += 1
            razones.append("los nombres son legibles, no identificadores")
        }

        // --- En contra: huellas de haber venido de un servidor ---

        for s in ["/zip/", "/bundle/", "/bundle-store/", "/node_modules/",
                  "/effects/", "/updated/", "/download",
                  "networkcache", "fscacheddata", "imagecache", "diskcache",
                  "/soundbanks", "imagepipeline"] where r.contains(s) {
            p -= 4
            razones.append("ruta de paquete o cache de red (\(s))")
            break
        }
        if !nombres.isEmpty, conUUID * 2 >= nombres.count {
            if huellaLocalFuerte {
                razones.append("nombres UUID, pero generados aqui: no cuentan como descarga")
            } else {
                p -= 3
                razones.append("la mayoria de los nombres son UUID o hex: paquete descargado")
            }
        }
        // Documents/26.3, Documents/27.0: pack versionado que se repone con la version.
        if hoja.range(of: "^[0-9]+\\.[0-9]+$", options: .regularExpression) != nil {
            p -= 3
            razones.append("la carpeta es un numero de version: pack que se repone")
        }
        return (p, razones)
    }

    // MARK: - El recorrido

    func buscar(contenedores: [String]?) {
        guard !buscando else { return }
        guard let cs = contenedores, !cs.isEmpty else {
            estado = "Primero hay que escanear contenedores, arriba."
            return
        }
        buscando = true
        progreso = 0
        estado = "Buscando caches generados..."
        candidatas = []

        // Se leen en el actor principal y se pasan como valores: UIScreen no se toca desde el
        // hilo de fondo.
        let escala = UIScreen.main.scale
        let px = Int(UIScreen.main.bounds.width * escala)
        let py = Int(UIScreen.main.bounds.height * escala)
        let propio = (FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)
            .first?.path as NSString?)?.deletingLastPathComponent ?? ""

        Task.detached(priority: .userInitiated) {
            let fm = FileManager.default
            var halladas: [Candidata] = []
            var identidades: Set<String> = []
            var cortadas = 0

            // Primera vuelta, barata: de quien es cada contenedor. Hace falta ANTES de puntuar,
            // porque la señal mas fuerte es "la carpeta nombra una app instalada".
            for c in cs {
                if c.contains("/InternalDaemon/") || c.contains("/PluginKitPlugin/") { continue }
                guard wq_grant(c), let q = BarridoContenedores.identidadDe(c) else { continue }
                identidades.insert(q)
            }
            let instalados = identidades

            for (i, c) in cs.enumerated() {
                if c.contains("/InternalDaemon/") || c.contains("/PluginKitPlugin/") { continue }
                if !propio.isEmpty, c.hasPrefix(propio) || propio.hasPrefix(c) { continue }
                if i % 10 == 0 {
                    let pct = Double(i) / Double(cs.count)
                    let hechos = i, n = cs.count, cuantas = halladas.count
                    Task { @MainActor in
                        self.progreso = pct
                        self.estado = "Contenedor \(hechos) de \(n), \(cuantas) candidatas"
                    }
                }
                guard wq_grant(c) else { continue }
                let quien = BarridoContenedores.identidadDe(c) ?? "(sin identificar)"

                for raiz in Self.raices {
                    let base = c + "/" + raiz
                    var st = stat()
                    guard wq_grant(base), lstat(base, &st) == 0 else { continue }
                    guard let en = fm.enumerator(at: URL(fileURLWithPath: base),
                                                 includingPropertiesForKeys: [.isDirectoryKey,
                                                                              .fileSizeKey],
                                                 options: [.skipsHiddenFiles]) else { continue }
                    var porCarpeta: [String: (n: Int, bytes: Int, tipos: Set<String>,
                                              nombres: [String], w: Int, h: Int)] = [:]
                    var vistos = 0
                    while let u = en.nextObject() as? URL {
                        vistos += 1
                        if vistos > Self.topePorRaiz { cortadas += 1; break }
                        let ruta = u.path
                        if Self.descartar.contains(where: { ruta.contains($0) }) {
                            en.skipDescendants(); continue
                        }
                        // Library ya cubre Caches y Application Support, que llevan presupuesto
                        // propio y se recorren antes. Sin esto salia todo duplicado y el
                        // presupuesto de Library se iba en repetir trabajo.
                        if raiz == "Library",
                           ruta.contains("/Library/Caches/")
                            || ruta.contains("/Library/Application Support/") {
                            en.skipDescendants(); continue
                        }
                        guard (try? u.resourceValues(forKeys: [.isDirectoryKey]).isDirectory)
                                == false else { continue }
                        guard let fh = FileHandle(forReadingAtPath: ruta) else { continue }
                        let cab = (try? fh.read(upToCount: 64)) ?? Data()
                        guard let t = Self.tipo(cab) else { try? fh.close(); continue }
                        let carpeta = u.deletingLastPathComponent().path
                        let tam = (try? u.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
                        var w = 0, h = 0
                        if porCarpeta[carpeta]?.w ?? 0 == 0 {
                            // El SOF del JPEG puede estar detras de un EXIF largo, asi que para
                            // ese caso hace falta mas que la cabecera.
                            var datos = cab
                            if t == "JPEG" {
                                try? fh.seek(toOffset: 0)
                                datos = (try? fh.read(upToCount: 65536)) ?? cab
                            }
                            (w, h) = Self.medidas(datos, t)
                        }
                        try? fh.close()
                        if var e = porCarpeta[carpeta] {
                            e.n += 1; e.bytes += tam; e.tipos.insert(t)
                            if e.nombres.count < 40 { e.nombres.append(u.lastPathComponent) }
                            if e.w == 0, w > 0 { e.w = w; e.h = h }
                            porCarpeta[carpeta] = e
                        } else {
                            porCarpeta[carpeta] = (1, tam, [t], [u.lastPathComponent], w, h)
                        }
                    }
                    for (carpeta, e) in porCarpeta {
                        guard e.n >= 2 else { continue }
                        // Datos del usuario fuera, sin discusion y antes de puntuar: que una
                        // carpeta la haya fabricado el aparato no la hace tocable si lo que
                        // tiene dentro son sus fotos.
                        let clase = BuscadorSuperficies.clasificar(carpeta)
                        guard clase != .personal else { continue }
                        let (p, razones) = Self.puntuar(ruta: carpeta, nombres: e.nombres,
                                                        instalados: instalados,
                                                        anchoPantalla: px, altoPantalla: py)
                        // Solo lo que tiene algo a favor. Sin este corte la lista vuelve a ser
                        // el barrido anterior entero.
                        guard p >= 2 else { continue }
                        halladas.append(Candidata(
                            id: carpeta, app: quien, ficheros: e.n, bytes: e.bytes,
                            tipos: e.tipos.sorted().joined(separator: "+"),
                            ancho: e.w, alto: e.h,
                            escribible: access(carpeta, W_OK) == 0,
                            puntos: p, razones: razones,
                            contenedor: c, clase: clase))
                    }
                }
            }

            halladas.sort {
                if $0.escribible != $1.escribible { return $0.escribible }
                if $0.puntos != $1.puntos { return $0.puntos > $1.puntos }
                return $0.ficheros > $1.ficheros
            }

            var txt = "CACHES GENERADOS POR EL APARATO\n"
            txt += "\(halladas.count) candidatas con señal de haberse fabricado aqui; "
            txt += "\(halladas.filter { $0.escribible }.count) escribibles.\n"
            txt += "La puntuacion suma huellas locales (bundle id de app instalada, indice de\n"
            txt += "generacion, instantaneas de escena, escala o pixeles de esta pantalla) y resta\n"
            txt += "huellas de descarga (rutas de paquete, nombres UUID, carpetas por version).\n"
            txt += "Cada una trae sus razones: la puntuacion se discute, no se cree.\n"
            txt += "La media por fichero esta para distinguir arte de MINIATURA, que es lo que\n"
            txt += "fallo con los fondos de WhatsApp: 25 KB no es un fondo a pantalla completa.\n"
            if cortadas > 0 {
                txt += "AVISO: \(cortadas) raices se cortaron en \(Self.topePorRaiz) ficheros.\n"
            }
            for s in halladas.prefix(60) {
                let med = s.ancho > 0 ? "  \(s.ancho)x\(s.alto)" : "  (sin medidas)"
                txt += "\n[\(s.puntos) puntos] \(s.escribible ? "escribible" : "solo lectura") "
                txt += "\(s.ficheros) \(s.tipos)\(med)  media \(s.mediaKB) KB\n"
                txt += "  \(s.app)\n  \(s.id)\n"
                for r in s.razones { txt += "    · \(r)\n" }
            }
            if halladas.count > 60 { txt += "\n... y \(halladas.count - 60) mas\n" }

            await MainActor.run { [halladas, txt] in
                self.candidatas = halladas
                self.informe = txt
                self.buscando = false
                self.progreso = 1
                self.estado = "\(halladas.count) candidatas; "
                    + "\(halladas.filter { $0.escribible }.count) escribibles."
            }
        }
    }
}
