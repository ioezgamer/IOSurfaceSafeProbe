//
//  AlcanceProbe.swift
//  Que alcanza de verdad la fuga de sandbox de esta app.
//
//  NO ESCRIBE NADA. Pide el token para cada ruta, comprueba que existe y mide lectura y
//  escritura por separado.
//
//  MEDIDO EN APARATO (iPhone14,3, 27.0, 24A437): worse_query a secas concede token para rutas de
//  CONTENEDOR y NO para las de fuera. /var/mobile/Library/Preferences, /SpringBoard, /WebClips y
//  /Caches dieron todas "token no concedido". Por eso los 22 tweaks de MobileGestalt funcionan
//  (viven en SystemGroup, que es contenedor) y por eso .GlobalPreferences.plist no se puede
//  tocar desde aqui: para eso hace falta un segundo canal, el blobswap que usa Erosion, que
//  esta app no lleva.
//
//  Asi que este sondeo mira donde si hay alcance, y deja una ruta de fuera de contenedor como
//  testigo para que se vea el contraste en vez de esconderlo.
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

            salida.append(Self.medir(Alcance(
                id: "contenedores", titulo: "Contenedores de datos de apps",
                ruta: Self.contenedores,
                nota: "Donde CacheManager ya limpia caches."), dir: true))

            salida.append(Self.medir(Alcance(
                id: "systemgroup", titulo: "SystemGroup compartido",
                ruta: "/var/containers/Shared/SystemGroup",
                nota: "Donde vive MobileGestalt; de aqui salen los 22 tweaks que ya funcionan."), dir: true))

            salida.append(Self.medir(Alcance(
                id: "appgroup", titulo: "App Groups compartidos",
                ruta: "/var/mobile/Containers/Shared/AppGroup",
                nota: "Contenedores compartidos entre apps."), dir: true))

            // El contenedor del Telefono, donde vive el arte del teclado del codigo.
            if let tel = Self.contenedorDe("com.apple.mobilephone") {
                salida.append(Self.medir(Alcance(
                    id: "telefono", titulo: "Contenedor de la app Telefono",
                    ruta: tel,
                    nota: "Localizado por MCMMetadataIdentifier."), dir: true))

                var encontrada = false
                for n in [10, 9, 8] {
                    let c = tel + "/Library/Caches/TelephonyUI-\(n)"
                    var st = stat()
                    if lstat(c, &st) == 0 {
                        salida.append(Self.medir(Alcance(
                            id: "telephonyui", titulo: "Arte del teclado del codigo",
                            ruta: c,
                            nota: "PNG por tecla. Es una cache: si se rompe, se borra y iOS la rehace."), dir: true))
                        encontrada = true
                        break
                    }
                }
                if !encontrada {
                    var a = Alcance(id: "telephonyui", titulo: "Arte del teclado del codigo",
                                    ruta: tel + "/Library/Caches/TelephonyUI-8|9|10",
                                    nota: "PNG por tecla.")
                    a.detalle = "Ninguna de las tres carpetas existe todavia en este aparato."
                    salida.append(a)
                }
            } else {
                var a = Alcance(id: "telefono", titulo: "Contenedor de la app Telefono",
                                ruta: Self.contenedores + "/...",
                                nota: "Se busca por MCMMetadataIdentifier.")
                a.detalle = "No se encontro. Sin el, el teclado del codigo no es accesible."
                salida.append(a)
            }

            var testigo = Alcance(
                id: "testigo", titulo: "Fuera de contenedor (testigo)",
                ruta: "/var/mobile/Library/Preferences",
                nota: "Se espera que falle: esta fuga no autoriza rutas fuera de contenedor.")
            testigo.esTestigo = true
            salida.append(Self.medir(testigo, dir: true))

            let utiles = salida.filter { !$0.esTestigo && $0.utilizable }.count
            let total  = salida.filter { !$0.esTestigo }.count
            await MainActor.run { [salida, utiles, total] in
                self.resultados = salida
                self.sondeando = false
                self.resumen = utiles == 0
                    ? "Ninguna ruta quedo al alcance con escritura."
                    : "\(utiles) de \(total) rutas con lectura y escritura."
            }
        }
    }

    /// Busca el contenedor de un bundle id leyendo el plist de metadatos de cada uno.
    private nonisolated static func contenedorDe(_ bundleID: String) -> String? {
        guard wq_grant(contenedores) else { return nil }
        guard let hijos = try? FileManager.default.contentsOfDirectory(atPath: contenedores) else {
            return nil
        }
        for h in hijos {
            let base = contenedores + "/" + h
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
