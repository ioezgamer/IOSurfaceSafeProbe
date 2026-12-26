//
//  AlcanceProbe.swift
//  Que alcanza de verdad la fuga de sandbox de esta app.
//
//  NO ESCRIBE NADA. Pide el token para cada ruta, comprueba que existe y mide lectura y
//  escritura por separado.
//
//  DOS COSAS MEDIDAS EN APARATO (iPhone14,3, 27.0, 24A437):
//
//  1. Las rutas de FUERA de contenedor no se conceden. /var/mobile/Library/Preferences,
//     /SpringBoard, /WebClips y /Caches dieron todas "token no concedido". Para esas hace falta
//     un segundo canal, el blobswap que usa Erosion, que esta app no lleva.
//
//  2. La fuga concede DIRECTORIOS HOJA, no padres de alto nivel. Una primera version de este
//     sondeo pidio /var/mobile/Containers/Data/Application y /var/containers/Shared/SystemGroup
//     y los dos fueron rechazados, pese a que CacheManager y GestaltManager trabajan ahi todos
//     los dias. No es que no haya alcance: es que piden otra cosa. CacheManager usa
//     wq_enumerate para el padre y concede <contenedor>/Library/Caches; GestaltManager concede
//     .../systemgroup.com.apple.mobilegestaltcache/Library/Caches. Este sondeo hace lo mismo.
//
//  Se deja una ruta de fuera de contenedor como testigo, para que el contraste se vea.
//

import Foundation
import Darwin

struct Alcance: Identifiable {
    let id: String
    let titulo: String
    var ruta: String
    let nota: String
    var concedido = false
    var existe = false
    var legible = false
    var escribible = false
    var detalle = ""
    /// Testigo: se espera que falle. Que falle no es un problema de la app.
    var esTestigo = false

    var utilizable: Bool { concedido && existe && legible && escribible }
}

@MainActor
final class AlcanceProbe: ObservableObject {

    private static let contenedores = "/var/mobile/Containers/Data/Application"

    @Published private(set) var resultados: [Alcance] = []
    @Published private(set) var sondeando = false
    @Published private(set) var resumen = ""
    @Published private(set) var bitacora = ""

    func sondear() {
        guard !sondeando else { return }
        guard wq_app_group() != nil else {
            resumen = "Sin contenedor de App Group: la fuga no puede operar."
            resultados = []
            return
        }
        sondeando = true
        resumen = ""

        Task.detached(priority: .userInitiated) {
            var salida: [Alcance] = []

            // El padre de los contenedores NO se concede: se enumera, como hace CacheManager.
            var contenedores = Alcance(
                id: "contenedores", titulo: "Contenedores de datos de apps",
                ruta: Self.contenedores,
                nota: "Se enumera, no se concede: es lo que hace CacheManager.")
            let lista = wq_enumerate(Self.contenedores, nil)
            if let l = lista, !l.isEmpty {
                contenedores.concedido = true
                contenedores.existe = true
                contenedores.legible = true
                contenedores.escribible = true
                contenedores.detalle = "\(l.count) contenedores enumerados."
            } else {
                contenedores.detalle = "wq_enumerate no devolvio nada."
            }
            salida.append(contenedores)

            // MobileGestalt: la hoja que concede GestaltManager, no SystemGroup a secas.
            salida.append(Self.medir(Alcance(
                id: "gestalt", titulo: "Cache de MobileGestalt",
                ruta: "/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches",
                nota: "De aqui salen los 22 tweaks que ya funcionan."), dir: true))

            // El contenedor del Telefono, y dentro el arte del teclado del codigo.
            if let tel = Self.contenedorDe("com.apple.mobilephone", lista) {
                salida.append(Self.medir(Alcance(
                    id: "telefono", titulo: "Caches de la app Telefono",
                    ruta: tel + "/Library/Caches",
                    nota: "Contenedor localizado por MCMMetadataIdentifier."), dir: true))

                var hallada: String? = nil
                for n in [10, 9, 8] {
                    let c = tel + "/Library/Caches/TelephonyUI-\(n)"
                    var st = stat()
                    if lstat(c, &st) == 0 { hallada = c; break }
                }
                if let c = hallada {
                    salida.append(Self.medir(Alcance(
                        id: "telephonyui", titulo: "Arte del teclado del codigo",
                        ruta: c,
                        nota: "PNG por tecla. Es cache: si se rompe se borra y iOS la rehace."), dir: true))
                } else {
                    var a = Alcance(id: "telephonyui", titulo: "Arte del teclado del codigo",
                                    ruta: tel + "/Library/Caches/TelephonyUI-8|9|10",
                                    nota: "PNG por tecla.")
                    a.detalle = "Ninguna de las tres carpetas existe todavia."
                    salida.append(a)
                }
            } else {
                var a = Alcance(id: "telefono", titulo: "Contenedor de la app Telefono",
                                ruta: Self.contenedores + "/...",
                                nota: "Se busca por MCMMetadataIdentifier.")
                a.detalle = "No se encontro entre los contenedores enumerados."
                salida.append(a)
            }

            var testigo = Alcance(
                id: "testigo", titulo: "Fuera de contenedor (testigo)",
                ruta: "/var/mobile/Library/Preferences",
                nota: "Se espera que falle: esta fuga no autoriza fuera de contenedor.")
            testigo.esTestigo = true
            salida.append(Self.medir(testigo, dir: true))

            let utiles = salida.filter { !$0.esTestigo && $0.utilizable }.count
            let total  = salida.filter { !$0.esTestigo }.count
            let log = wq_log_text()
            await MainActor.run { [salida, utiles, total, log] in
                self.resultados = salida
                self.sondeando = false
                self.bitacora = log
                self.resumen = utiles == 0
                    ? "Ninguna ruta quedo al alcance con escritura."
                    : "\(utiles) de \(total) rutas con lectura y escritura."
            }
        }
    }

    /// Busca el contenedor de un bundle id leyendo el plist de metadatos de cada uno.
    private nonisolated static func contenedorDe(_ bundleID: String, _ lista: [String]?) -> String? {
        guard let hijos = lista, !hijos.isEmpty else { return nil }
        for h in hijos {
            let base = h.hasPrefix("/") ? h : contenedores + "/" + h
            for rel in [".com.apple.mobile_container_manager.metadata.plist",
                        "Library/.com.apple.mobile_container_manager.metadata.plist"] {
                guard let d = FileManager.default.contents(atPath: base + "/" + rel),
                      let dic = (try? PropertyListSerialization.propertyList(
                        from: d, options: [], format: nil)) as? [String: Any],
                      let id = dic["MCMMetadataIdentifier"] as? String else { continue }
                if id == bundleID { return base }
            }
        }
        return nil
    }

    private nonisolated static func medir(_ entrada: Alcance, dir: Bool) -> Alcance {
        var r = entrada
        let paraToken = dir ? r.ruta : (r.ruta as NSString).deletingLastPathComponent
        r.concedido = wq_grant(paraToken)
        if !r.concedido {
            r.detalle = "Token no concedido."
            return r
        }
        var st = stat()
        guard lstat(r.ruta, &st) == 0 else {
            r.detalle = "Token concedido, pero la ruta no existe."
            return r
        }
        r.existe = true
        r.legible = access(r.ruta, R_OK) == 0
        r.escribible = access(r.ruta, W_OK) == 0

        if dir {
            let n = (try? FileManager.default.contentsOfDirectory(atPath: r.ruta))?.count
            r.detalle = n.map { "\($0) entradas." } ?? "No se pudo listar."
        } else {
            r.detalle = "\(st.st_size) bytes."
        }
        if !r.escribible { r.detalle += " Legible pero NO escribible." }
        return r
    }
}
