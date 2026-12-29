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

struct AppHallada: Identifiable, Hashable {
    let id: String      // bundle id
    let ruta: String
    var caches = false  // Library/Caches existe y se concede
}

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
    @Published private(set) var escaneando = false
    @Published private(set) var progreso = 0.0
    @Published private(set) var progresoTexto = ""
    @Published private(set) var contenedoresCache: [String]? = nil
    /// Que apps de Apple hay entre los contenedores enumerados. Esto define la superficie real.
    @Published private(set) var appsApple: [AppHallada] = []
    /// El contenedor del Telefono, localizado por contenido (tiene TelephonyUI-N dentro).
    @Published private(set) var telefonoCache: String? = nil

    /// Rapido: no recorre inodos. Solo mide hojas que se pueden pedir directamente.
    private static var rutaCache: String {
        (FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)
            .first?.path ?? NSTemporaryDirectory()) + "/contenedores.plist"
    }

    init() { recuperarCache() }

    /// Los contenedores solo cambian al instalar o borrar apps. Recorrer 71 millones de inodos
    /// cada vez para redescubrir lo mismo es tirar minutos. Se guarda el resultado y en el
    /// arranque siguiente se revalida con lstat, que son 373 llamadas y tarda milisegundos.
    /// Si ha sobrevivido el 80% se da por bueno; si no, hace falta escanear otra vez.
    private func recuperarCache() {
        guard let d = FileManager.default.contents(atPath: Self.rutaCache),
              let dic = (try? PropertyListSerialization.propertyList(
                from: d, options: [], format: nil)) as? [String: Any],
              let lista = dic["contenedores"] as? [String], !lista.isEmpty else { return }

        let vivos = lista.filter { var st = stat(); return lstat($0, &st) == 0 }
        guard Double(vivos.count) >= Double(lista.count) * 0.8 else {
            progresoTexto = "El escaneo guardado ya no vale (\(vivos.count) de \(lista.count) siguen ahi). Hay que escanear de nuevo."
            return
        }
        contenedoresCache = vivos
        if let t = dic["telefono"] as? String {
            var st = stat()
            if lstat(t, &st) == 0 { telefonoCache = t }
        }
        progresoTexto = "\(vivos.count) contenedores recuperados del escaneo anterior"
            + (telefonoCache != nil ? ", Telefono incluido." : ".")
    }

    private func guardarCache(_ lista: [String]?, _ tel: String?) {
        guard let l = lista, !l.isEmpty else { return }
        var dic: [String: Any] = ["contenedores": l]
        if let t = tel { dic["telefono"] = t }
        guard let d = try? PropertyListSerialization.data(
            fromPropertyList: dic, format: .binary, options: 0) else { return }
        let dir = (Self.rutaCache as NSString).deletingLastPathComponent
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        try? d.write(to: URL(fileURLWithPath: Self.rutaCache))
    }

    /// Tira el escaneo guardado y obliga a recorrer inodos otra vez.
    func olvidarCache() {
        try? FileManager.default.removeItem(atPath: Self.rutaCache)
        contenedoresCache = nil
        telefonoCache = nil
        appsApple = []
        progresoTexto = "Escaneo guardado borrado."
    }

    func sondear() {
        guard !sondeando && !escaneando else { return }
        guard wq_app_group() != nil else {
            resumen = "Sin contenedor de App Group: la fuga no puede operar."
            resultados = []
            return
        }
        sondeando = true
        resumen = ""
        let cache = contenedoresCache
        let tel = telefonoCache

        Task.detached(priority: .userInitiated) {
            var salida: [Alcance] = []

            // CONTROL. Esta ruta funciona: de aqui salen los 22 tweaks de MobileGestalt.
            // Si esta fila sale roja, el sondeo esta mal, no el aparato.
            salida.append(Self.medir(Alcance(
                id: "gestalt", titulo: "Cache de MobileGestalt (control)",
                ruta: "/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches",
                nota: "Si esta sale roja, el fallo es del sondeo."), dir: true))

            if let tel = tel {
                salida.append(contentsOf: Self.filasTelefono(tel))
            } else if cache != nil {
                var a = Alcance(id: "telefono", titulo: "Contenedor de la app Telefono",
                                ruta: Self.contenedores + "/...",
                                nota: "Se busco por contenido: ningun contenedor tiene TelephonyUI-N.")
                a.detalle = "No localizado. Abre el marcador de Telefono y vuelve a escanear."
                salida.append(a)
            } else {
                var a = Alcance(id: "telefono", titulo: "Contenedor de la app Telefono",
                                ruta: Self.contenedores + "/...",
                                nota: "Hay que buscarlo recorriendo inodos: boton de abajo.")
                a.detalle = "Sin buscar todavia."
                salida.append(a)
            }

            // Facet situa el arte del teclado aqui, FUERA de contenedor. Se mide en vez de suponer.
            var caches = Alcance(
                id: "libcaches", titulo: "Teclado del CODIGO DE BLOQUEO (fuera de contenedor)",
                ruta: "/var/mobile/Library/Caches",
                nota: "Aqui vive el teclado del codigo. Facet y Cowabunga llegan con hotd0g. Se espera fallo.")
            caches.esTestigo = true
            salida.append(Self.medir(caches, dir: true))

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
                self.resumen = "\(utiles) de \(total) rutas con lectura y escritura."
            }
        }
    }

    /// Lento: recorre inodos para localizar el contenedor del Telefono. Minutos, con progreso.
    func escanearContenedores() {
        guard !sondeando && !escaneando else { return }
        escaneando = true
        progreso = 0
        progresoTexto = "Arrancando el recorrido de inodos..."

        Task.detached(priority: .userInitiated) {
            let lista = wq_enumerate(Self.contenedores) { hechos, total, hallados in
                let pct = total > 0 ? Double(hechos) / Double(total) : 0
                Task { @MainActor in
                    self.progreso = pct
                    self.progresoTexto = "\(Int(pct * 100))% de inodos, \(hallados) contenedores"
                }
            }
            // No se puede leer la identidad de los contenedores: getxattr resuelve una ruta
            // normal y eso exige recorrer /var/mobile/Containers/Data/Application, que no se
            // concede. wq_enumerate no lo necesita porque va por inodo con fsgetpath. Erosion
            // puede porque blobswap le concede /var/mobile/Containers al arrancar; esta app no.
            //
            // Asi que se busca por CONTENIDO, no por identidad: se pide la hoja Library/Caches
            // de cada contenedor y se mira cual tiene dentro una carpeta TelephonyUI-N. El que
            // la tenga ES el Telefono, sin necesidad de saber su bundle id.
            var conCaches = 0, conIdentidad = 0
            var telefono: String? = nil
            var apple: [AppHallada] = []
            if let l = lista {
                for (idx, h) in l.enumerated() {
                    if idx % 25 == 0 {
                        let pct = Double(idx) / Double(l.count)
                        let hechos = idx, total = l.count, vistos = conCaches
                        Task { @MainActor in
                            self.progreso = pct
                            self.progresoTexto = "Probando contenedor \(hechos) de \(total); \(vistos) con Caches"
                        }
                    }
                    let caches = h + "/Library/Caches"
                    guard wq_grant(caches) else { continue }
                    var st = stat()
                    guard lstat(caches, &st) == 0 else { continue }
                    conCaches += 1

                    // Identidad, si por casualidad se deja leer una vez concedida la hoja.
                    var id = Self.bundleDe(h) ?? Self.bundleDe(caches)
                    if id != nil { conIdentidad += 1 }

                    // Por contenido: TelephonyUI-N solo lo tiene el Telefono.
                    for n in [10, 9, 8] {
                        var s2 = stat()
                        if lstat(caches + "/TelephonyUI-\(n)", &s2) == 0 {
                            telefono = h
                            if id == nil { id = "com.apple.mobilephone (por contenido)" }
                            break
                        }
                    }
                    if let bid = id {
                        var a = AppHallada(id: bid, ruta: h)
                        a.caches = access(caches, W_OK) == 0
                        apple.append(a)
                    }
                }
                apple.sort { $0.id < $1.id }
            }
            let resumenEscaneo = "\(lista?.count ?? 0) contenedores; \(conCaches) con Library/Caches concedida; "
                + "\(conIdentidad) con identidad legible; "
                + (telefono != nil ? "TELEFONO LOCALIZADO por contenido." : "ninguno tiene TelephonyUI-N.")
            await MainActor.run { [apple, resumenEscaneo, telefono] in
                self.guardarCache(lista, telefono)
                self.contenedoresCache = lista
                self.telefonoCache = telefono
                self.appsApple = apple
                self.escaneando = false
                self.progreso = 1
                self.progresoTexto = resumenEscaneo
            }
            await MainActor.run { self.sondear() }
        }
    }

    private nonisolated static func filasTelefono(_ tel: String) -> [Alcance] {
        var out: [Alcance] = []
        out.append(medir(Alcance(
            id: "telefono", titulo: "Caches de la app Telefono",
            ruta: tel + "/Library/Caches",
            nota: "Contenedor localizado por contenido: es el unico con TelephonyUI dentro."), dir: true))

        var hallada: String? = nil
        for n in [10, 9, 8] {
            let c = tel + "/Library/Caches/TelephonyUI-\(n)"
            var st = stat()
            if lstat(c, &st) == 0 { hallada = c; break }
        }
        if let c = hallada {
            out.append(medir(Alcance(
                id: "telephonyui", titulo: "Teclado del MARCADOR (no el del codigo)",
                ruta: c,
                nota: "PNG por tecla del marcador de Telefono. Es cache: borrarla la rehace iOS."), dir: true))
        } else {
            var a = Alcance(id: "telephonyui", titulo: "Teclado del MARCADOR (no el del codigo)",
                            ruta: tel + "/Library/Caches/TelephonyUI-10|9|8",
                            nota: "PNG por tecla del marcador de Telefono.")
            a.detalle = "La carpeta no existe aun. Abre el marcador de Telefono y vuelve a sondear."
            out.append(a)
        }
        return out
    }

    /// Busca el contenedor de un bundle id leyendo el plist de metadatos de cada uno.
    /// El xattr PRIMERO. Se lee sin concesion sobre el contenedor, que es justo por lo que
    /// Erosion lo usa (InfoHelpers.swift). El plist de metadatos necesita acceso al contenedor
    /// y por eso un sondeo anterior no encontro el Telefono entre los 373: no es que no
    /// estuviera, es que no se podia leer su plist.
    /// En 27.2 y posteriores el nombre cambia a .identity; en 27.0 vale .identifier.
    private nonisolated static func bundleDe(_ base: String) -> String? {
        for clave in ["com.apple.containermanager.identifier",
                      "com.apple.containermanager.identity"] {
            var buf = [CChar](repeating: 0, count: 512)
            let n = getxattr(base, clave, &buf, 511, 0, 0)
            if n > 0 { return String(cString: buf) }
        }
        for rel in [".com.apple.mobile_container_manager.metadata.plist",
                    "Library/.com.apple.mobile_container_manager.metadata.plist"] {
            guard let d = FileManager.default.contents(atPath: base + "/" + rel),
                  let dic = (try? PropertyListSerialization.propertyList(
                    from: d, options: [], format: nil)) as? [String: Any],
                  let id = dic["MCMMetadataIdentifier"] as? String else { continue }
            return id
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
