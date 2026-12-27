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
    }

    @Published private(set) var superficies: [Superficie] = []
    @Published private(set) var buscando = false
    @Published private(set) var progreso = 0.0
    @Published private(set) var estado = ""
    @Published private(set) var informe = ""

    /// Carpetas que NO interesan: son cache que iOS regenera, o datos de la app, no apariencia.
    /// Sin este filtro el informe sale con miles de entradas de caches de imagenes de red
    /// (fotos de perfil descargadas, miniaturas) que no son superficies del sistema.
    private static let ignorar = [
        "/Library/Caches/com.apple.", "/tmp/", "/Library/HTTPStorages",
        "/Library/WebKit", "/Library/Cookies", "/.com.apple.mobile_container_manager",
        "/Library/Application Support/Google", "/Library/Caches/fsCachedData",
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
        if b.count >= 4, b[0] == 0x52, b[1] == 0x49, b[2] == 0x46, b[3] == 0x46 { return "WEBP" }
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
                // Se concede JUSTO ANTES de recorrer: el barrido enseno que las extensiones de
                // sandbox no se conservan todas.
                guard wq_grant(c) else { continue }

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
                        muestra: e.muestra, ancho: e.w, alto: e.h))
                }
            }

            // Las escribibles primero, y dentro de ellas las de mas ficheros: lo aprovechable
            // arriba, sin tener que buscarlo.
            halladas.sort {
                if $0.escribible != $1.escribible { return $0.escribible }
                return $0.ficheros > $1.ficheros
            }

            let escribibles = halladas.filter { $0.escribible }
            var txt = "SUPERFICIES TEMABLES\n"
            txt += "\(halladas.count) carpetas con 3 o mas imagenes; \(escribibles.count) escribibles.\n"
            txt += "Solo se ha LEIDO. Una carpeta escribible es un tweak POSIBLE, no uno probado.\n"
            if cortados > 0 {
                txt += "AVISO: \(cortados) contenedores se cortaron al llegar al tope de 4000 ficheros, "
                txt += "asi que NO se miraron enteros. Si falta una app que esperabas, es por esto.\n"
            }
            for s in halladas.prefix(400) {
                let med = s.ancho > 0 ? "  \(s.ancho)x\(s.alto)" : ""
                txt += "\n\(s.escribible ? "[ESCRIBIBLE]" : "[solo lectura]") \(s.ficheros) \(s.tipos)\(med)\n"
                txt += "  \(s.id)\n  ej: \(s.muestra)  (\(s.bytes / 1024) KB en total)\n"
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
