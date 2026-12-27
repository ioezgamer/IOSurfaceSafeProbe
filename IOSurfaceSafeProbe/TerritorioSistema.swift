//
//  TerritorioSistema.swift
//  Mira dentro del territorio del SISTEMA, no de las apps. SOLO LEE.
//
//  POR QUE ESTO EXISTE. Todo lo que hemos hecho hasta ahora vive en
//  /var/mobile/Containers/Data/Application: contenedores de apps normales. Pero la fuga concede
//  extensiones de sandbox para otros cuatro prefijos que no hemos mirado nunca, y BarridoContenedores
//  los descarta a proposito en su linea 266 ("if c.contains("/InternalDaemon/") ||
//  c.contains("/PluginKitPlugin/") { continue }"). Esos cuatro son:
//
//    /var/containers/Shared/SystemGroup/<grupo>        los grupos de los demonios del sistema
//    /var/mobile/Containers/Data/InternalDaemon/<uuid>  los contenedores de los demonios
//    /var/mobile/Containers/Data/PluginKitPlugin/<uuid> las extensiones (teclados, widgets, compartir)
//    /var/containers/Data/System                        datos del sistema
//
//  Y el propio barrido anoto, sin seguir: "El barrido concedio lsd.iconscache con 1 entrada. Que sea
//  eso importa: es la via por la que IconChanger cambia iconos, aunque esa herramienta llega por
//  TrollStore con uid 0 y no por worse_query. Aqui solo se mira."
//
//  COMO SE ENUMERA SIN PERMISO. wq_enumerate fuerza numeros de inodo con fsgetpath, que NO pasa por
//  el sandbox: su propia cabecera dice "No token needed on dir itself". Asi que la lista de grupos y
//  de demonios se puede sacar entera, en vez de adivinar ocho nombres a mano como hasta ahora. El
//  permiso solo hace falta para ABRIR lo de dentro, y eso se pide carpeta por carpeta.
//
//  ESTO NO ESCRIBE NADA. Ni un byte. Enumera, pide permiso, mira el tipo de cada fichero por su
//  cabecera y cuenta. Lo que se haga despues con lo que aparezca es otra decision, y se toma leyendo
//  el informe, no a ciegas.
//

import SwiftUI
import Foundation
import Darwin

@MainActor
final class TerritorioSistema: ObservableObject {

    struct Zona: Identifiable {
        let id: String            // la ruta
        let raiz: String          // de cual de los cuatro prefijos viene
        let nombre: String        // el nombre del grupo o del contenedor
        let identidad: String     // a que demonio o extension pertenece, si se sabe
        let concedido: Bool       // el kernel dio la extension de sandbox?
        let legible: Bool
        let escribible: Bool
        let entradas: Int
        let interesante: String   // por que merece atencion, vacio si no
        let muestra: [String]     // hasta 12 nombres de dentro
    }

    @Published private(set) var corriendo = false
    @Published private(set) var progreso = 0.0
    @Published private(set) var estado = ""
    @Published private(set) var zonas: [Zona] = []
    @Published private(set) var informe = ""

    /// Los cuatro prefijos que la fuga concede y que nunca hemos recorrido.
    private static let raices = [
        "/var/containers/Shared/SystemGroup",
        "/var/mobile/Containers/Data/InternalDaemon",
        "/var/mobile/Containers/Data/PluginKitPlugin",
        "/var/containers/Data/System",
    ]

    /// Nombres que, si aparecen, hay que mirar con atencion. No es una lista para escribir: es una
    /// lista para LEER con cuidado, porque son sitios de los que un proceso del sistema lee.
    private static let fijarse: [(String, String)] = [
        ("lsd.iconscache",        "la cache de iconos de LaunchServices: que icono tiene cada app"),
        ("iconservices",          "servicio de iconos"),
        ("configurationprofiles", "perfiles de configuracion"),
        ("mobilegestaltcache",    "la cache de MobileGestalt (ya la usamos)"),
        ("installd",              "el instalador de apps"),
        ("lsd",                   "LaunchServices: que apps existen y como se llaman"),
        ("springboard",           "el escritorio"),
        ("backboard",             "la capa de pantalla y toques"),
        ("mobileactivationd",     "activacion del aparato"),
        ("nsurlstoragedresources","almacen de recursos de red"),
        ("keyboard",              "teclados"),
        ("wallpaper",             "fondos de pantalla"),
        ("assistant",             "Siri"),
        ("spotlight",             "busqueda"),
        ("bulletinboard",         "notificaciones"),
        ("dock",                  "el Dock"),
        ("appstored",             "la App Store"),
        ("itunesstored",          "la tienda"),
    ]

    /// Identifica el tipo de un fichero por su cabecera, no por la extension.
    private nonisolated static func tipo(_ r: String) -> String? {
        guard let f = FileHandle(forReadingAtPath: r) else { return nil }
        defer { try? f.close() }
        guard let d = try? f.read(upToCount: 16), d.count >= 8 else { return nil }
        let b = [UInt8](d)
        if b[0] == 0x89, b[1] == 0x50 { return "PNG" }
        if b[0] == 0xFF, b[1] == 0xD8 { return "JPEG" }
        if b[0] == 0x62, b[1] == 0x70, b[2] == 0x6C, b[3] == 0x69 { return "plist-bin" }
        if b[0] == 0x3C, b[1] == 0x3F, b[2] == 0x78 { return "plist-xml" }
        if b[0] == 0x53, b[1] == 0x51, b[2] == 0x4C { return "SQLite" }
        if b[0] == 0x42, b[1] == 0x4F, b[2] == 0x4D, b[3] == 0x53 { return "CAR" }   // BOMStore
        if b[0] == 0x41, b[1] == 0x41, b[2] == 0x50, b[3] == 0x4C { return "KTX/AAPL" }
        if b[0] == 0xCF, b[1] == 0xFA, b[2] == 0xED, b[3] == 0xFE { return "Mach-O" }
        return nil
    }

    func mirar() {
        guard !corriendo else { return }
        corriendo = true
        zonas = []; informe = ""; progreso = 0; estado = "Enumerando el territorio del sistema..."

        Task.detached(priority: .userInitiated) {
            var halladas: [Zona] = []
            let fm = FileManager.default

            for (ri, raiz) in Self.raices.enumerated() {
                await MainActor.run {
                    self.progreso = Double(ri) / Double(Self.raices.count)
                    self.estado = "Mirando \((raiz as NSString).lastPathComponent)..."
                }

                // fsgetpath NO pasa por el sandbox, asi que la lista sale entera sin permiso.
                // Hasta ahora los grupos de sistema eran ocho nombres adivinados a mano.
                var hijos = wq_enumerate(raiz, nil) ?? []
                // /var/containers/Data/System no tiene hijos-contenedor: es la zona en si.
                if hijos.isEmpty { hijos = [raiz] }

                for h in hijos.prefix(400) {
                    let nombre = (h as NSString).lastPathComponent
                    let ok = wq_grant(h)
                    var st = stat()
                    let existe = lstat(h, &st) == 0
                    let hijos2 = (try? fm.contentsOfDirectory(atPath: h)) ?? []
                    let legible = existe && !(hijos2.isEmpty && !ok)
                    let escribible = access(h, W_OK) == 0

                    // A quien pertenece. Los grupos ya lo dicen en el nombre; los contenedores con
                    // UUID hay que preguntarselo al gestor, igual que hace el barrido.
                    var quien = nombre
                    if nombre.count == 36, nombre.contains("-") {
                        quien = BarridoContenedores.identidadDe(h) ?? "(sin identificar)"
                    }

                    let bajo = (nombre + " " + quien).lowercased()
                    let porQue = Self.fijarse.first { bajo.contains($0.0) }?.1 ?? ""

                    // Una muestra de lo que hay dentro, con el tipo leido de la cabecera.
                    var muestra: [String] = []
                    for n in hijos2.sorted().prefix(12) {
                        let t = Self.tipo(h + "/" + n)
                        muestra.append(t == nil ? n : "\(n)  [\(t!)]")
                    }

                    guard existe || ok else { continue }
                    halladas.append(Zona(
                        id: h, raiz: (raiz as NSString).lastPathComponent, nombre: nombre,
                        identidad: quien, concedido: ok, legible: legible,
                        escribible: escribible, entradas: hijos2.count,
                        interesante: porQue, muestra: muestra))
                }
            }

            // Lo senalado primero, luego lo escribible, luego lo que tenga algo dentro.
            halladas.sort {
                if ($0.interesante.isEmpty) != ($1.interesante.isEmpty) { return !$0.interesante.isEmpty }
                if $0.escribible != $1.escribible { return $0.escribible }
                return $0.entradas > $1.entradas
            }

            var txt = "TERRITORIO DEL SISTEMA\n"
            txt += "\(halladas.count) zonas. SOLO SE HA LEIDO: esto no escribe ni un byte.\n"
            let conc = halladas.filter { $0.concedido }.count
            let esc = halladas.filter { $0.escribible }.count
            txt += "El kernel concedio permiso en \(conc); \(esc) admiten escritura.\n"
            txt += "Las zonas marcadas con * son sitios de los que un proceso del sistema LEE.\n"
            for r in Self.raices {
                let n = halladas.filter { $0.raiz == (r as NSString).lastPathComponent }.count
                txt += "  \(r): \(n)\n"
            }
            for z in halladas {
                txt += "\n\(z.interesante.isEmpty ? " " : "*") [\(z.concedido ? "concedido" : "NEGADO")]"
                txt += "\(z.escribible ? " escribible" : " solo lectura") \(z.entradas) entradas\n"
                txt += "  \(z.identidad)\n  \(z.id)\n"
                if !z.interesante.isEmpty { txt += "  -> \(z.interesante)\n" }
                for m in z.muestra { txt += "     \(m)\n" }
            }

            let fin = halladas
            await MainActor.run {
                self.zonas = fin
                self.informe = txt
                self.progreso = 1
                self.estado = "\(fin.count) zonas del sistema; \(esc) escribibles"
                self.corriendo = false
            }
        }
    }
}
