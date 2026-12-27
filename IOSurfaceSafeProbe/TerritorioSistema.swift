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
import CryptoKit
import Darwin

/// Claves cuyo valor no se pinta nunca en el informe. Va fuera de la clase a proposito: pinta() es
/// una funcion sincrona y sin aislamiento, y asi no depende de nada del actor principal.
///
/// POR QUE DOS LISTAS. La primera version llevaba "pin" en la lista de trozos, y "pin" aparece
/// dentro de "tyPINg" y de "apPINstallation": en el aparato del duenyo salieron tapados
/// allowAccessibilityTypingFeedback y allowAppInstallation, que no tienen nada de secreto. Tapar de
/// mas no es inofensivo: esconde justo el dato que se quiere leer. Asi que los trozos cortos y
/// ambiguos solo valen si la clave ENTERA es ese trozo.
fileprivate let trozosDelicados = ["password", "secret", "credential", "privatekey",
                                   "passcode", "sharedsecret", "apikey", "apitoken",
                                   "accesstoken", "refreshtoken", "clientsecret"]
fileprivate let clavesDelicadas: Set<String> = ["pin", "token", "key", "pwd", "pass", "auth"]

fileprivate func esDelicada(_ clave: String) -> Bool {
    let b = clave.lowercased()
    return clavesDelicadas.contains(b) || trozosDelicados.contains { b.contains($0) }
}


/// COMPRUEBA QUE UN .stub ES EL QUE DICE SER.
///
/// El nombre de fichero profile-<64 hex>.stub es el SHA-256 de los bytes UTF-8 del
/// PayloadIdentifier de PRIMER NIVEL del perfil. Eso no lo invento aqui: se verifico primero
/// contra una muestra publica real, y despues contra los 10 perfiles de este aparato en iOS 27.0,
/// donde cuadraron los 10. Es la primera vez que esa regla se comprueba en iOS 27.
///
/// PARA QUE SIRVE. Es la unica comprobacion de integridad que se puede hacer aqui sin escribir un
/// solo byte. Si un .stub NO cuadra con su nombre, es que alguien lo renombro o lo puso a mano: el
/// perfil que Ajustes ensenya no seria el que esta en disco. Y si cuadran todos, la lista de
/// perfiles de Ajustes es la lista de verdad, sin nada escondido detras.
///
/// Devuelve nil si el fichero no es un .stub con nombre de hash, para no opinar de lo que no es.
fileprivate func cuadraElStub(_ nombre: String, _ dic: [String: Any]) -> Bool? {
    guard nombre.hasPrefix("profile-"), nombre.hasSuffix(".stub") else { return nil }
    let hex = String(nombre.dropFirst(8).dropLast(5))
    guard hex.count == 64, hex.allSatisfy({ $0.isHexDigit }) else { return nil }
    guard let ident = dic["PayloadIdentifier"] as? String,
          let bytes = ident.data(using: .utf8) else { return nil }
    let suyo = SHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    return suyo == hex.lowercased()
}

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

    /// Un fichero concreto encontrado DENTRO de una zona, no la zona entera.
    /// El escaneo de zonas solo ve el esqueleto (Documents, Library, SystemData, tmp), que es
    /// identico en los 433 sitios y por eso no dice nada. Lo que distingue a un contenedor del
    /// siguiente esta dos o tres niveles mas abajo.
    struct Hallazgo: Identifiable {
        let id: String            // ruta completa
        let zona: String          // a quien pertenece
        let rel: String           // ruta relativa dentro de la zona
        let bytes: Int
        let tipo: String          // leido de la cabecera, no de la extension
        let escribible: Bool
        let uid: UInt32           // LA MEDIDA QUE DECIDE TODO, ver abajo
        let gid: UInt32
        let modo: UInt16
        let banderas: UInt32      // UF_IMMUTABLE y companyia
    }

    /// POR QUE uid/gid/modo. Apple lo dice con todas las letras: los permisos del sistema de
    /// ficheros son el acceso MAXIMO que una app puede llegar a tener SI ADEMAS su caja de arena lo
    /// permite. Son dos capas en Y, no en O. wq_grant levanta la mitad de caja de arena y no mueve
    /// ni un bit de la mitad POSIX. Asi que un fichero de root en modo 600 sigue cerrado para
    /// nosotros (uid 501) por mucho alcance que tengamos, y eso ya se ha medido en otro aparato con
    /// iOS 27.2: dentro de los grupos del sistema el metadata plist es uid 0 modo 600 y la app
    /// recibe errno 13. Pero NO todo el grupo es root:600 en ese mismo registro hay una escritura
    /// sin root que funciono. La unica forma de saber cual es cual aqui es mirarlo.
    private nonisolated static func modoTexto(_ m: UInt16) -> String {
        let p = m & 0o777
        var t = ""
        for i in [6, 3, 0] {
            let d = (p >> UInt16(i)) & 7
            t += (d & 4) != 0 ? "r" : "-"
            t += (d & 2) != 0 ? "w" : "-"
            t += (d & 1) != 0 ? "x" : "-"
        }
        return t
    }

    @Published private(set) var corriendo = false
    @Published private(set) var progreso = 0.0
    @Published private(set) var estado = ""
    @Published private(set) var zonas: [Zona] = []
    @Published private(set) var informe = ""
    @Published private(set) var hallazgos: [Hallazgo] = []
    @Published private(set) var informeHondo = ""
    @Published private(set) var informePerfiles = ""

    /// Los cuatro prefijos que la fuga concede y que nunca hemos recorrido.
    private static let raices = [
        "/var/containers/Shared/SystemGroup",
        "/var/mobile/Containers/Data/InternalDaemon",
        "/var/mobile/Containers/Data/PluginKitPlugin",
        "/var/containers/Data/System",
    ]

    /// POR QUE HACE FALTA ESTA LISTA. El primer informe del aparato dio
    /// "/var/containers/Shared/SystemGroup: 1 ... [NEGADO] 0 entradas". No es que el kernel cierre
    /// los grupos del sistema: es que wq_enumerate no devolvio ningun hijo para esa raiz y el
    /// escaneo se quedo probando la raiz pelada, que si esta negada. El barrido viejo si llego a
    /// systemgroup.com.apple.lsd.iconscache, y llego PIDIENDOLO POR NOMBRE. Asi que a la
    /// enumeracion por inodo se le suma la lista de nombres conocidos y lo que la propia raiz
    /// deje listar; las tres fuentes se unen y se quitan los repetidos.
    private static let gruposConocidos = [
        "systemgroup.com.apple.lsd.iconscache",
        "systemgroup.com.apple.configurationprofiles",
        "systemgroup.com.apple.mobilegestaltcache",
        "systemgroup.com.apple.osanalytics",
        "systemgroup.com.apple.mobileactivationd",
        "systemgroup.com.apple.nsurlstoragedresources",
        "systemgroup.com.apple.icloud.findmydevice.managed",
        "systemgroup.com.apple.lowpowermode",
    ]

    /// Zonas en las que SI merece la pena bajar nivel por nivel. No son todas: bajar en las 400
    /// extensiones costaria minutos y daria lo mismo cuatro veces. Son los sitios de los que un
    /// proceso del sistema lee de verdad.
    private static let hondo = [
        "lsd", "installd", "iconscache", "iconservices", "springboard", "dock",
        "configurationprofiles", "mobilegestaltcache", "backboard", "wallpaper",
        "keyboard", "bulletinboard", "appstored", "itunesstored", "spotlight",
        "nsurlstoragedresources", "mobileactivationd", "osanalytics",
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

                // Tres fuentes, unidas. Ninguna basta sola:
                //  1. fsgetpath por inodo, que no pasa por el sandbox pero fallo en SystemGroup.
                //  2. listar la raiz, que funciona cuando la raiz misma se deja conceder.
                //  3. los nombres conocidos, que es como el barrido viejo si llego a iconscache.
                var brutos: [String] = wq_enumerate(raiz, nil) ?? []
                if wq_grant(raiz), let dir = try? fm.contentsOfDirectory(atPath: raiz) {
                    brutos += dir.map { raiz + "/" + $0 }
                }
                if raiz.hasSuffix("SystemGroup") {
                    brutos += Self.gruposConocidos.map { raiz + "/" + $0 }
                }
                var vistos = Set<String>()
                var hijos: [String] = []
                for r in brutos {
                    let n = (r as NSString).standardizingPath
                    if vistos.insert(n).inserted { hijos.append(n) }
                }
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

    /// BAJAR NIVEL POR NIVEL. El escaneo de zonas se para en el primer nivel, que en un contenedor
    /// de iOS es siempre el mismo esqueleto: Documents, Library, SystemData, tmp. Por eso el primer
    /// informe daba 433 zonas practicamente identicas. Lo que de verdad distingue a com.apple.lsd
    /// de una extension de Instagram esta dos o tres niveles mas abajo, dentro de Library.
    ///
    /// SIGUE SIN ESCRIBIR NADA. Abre, mide, lee los primeros 16 bytes para saber que es, y cierra.
    /// La columna "escribible" sale de access(W_OK), que es una pregunta al kernel, no una promesa.
    func hurgar() {
        guard !corriendo else { return }
        corriendo = true
        hallazgos = []; informeHondo = ""; progreso = 0
        estado = "Bajando por las zonas que un proceso del sistema lee..."
        let zonasAhora = zonas

        Task.detached(priority: .userInitiated) {
            let fm = FileManager.default

            // A que zonas bajar. No a las 433: a las que algun proceso del sistema lee.
            var objetivos = zonasAhora.filter { z in
                if z.raiz == "SystemGroup" { return true }
                let bajo = (z.nombre + " " + z.identidad).lowercased()
                return Self.hondo.contains { bajo.contains($0) }
            }

            // Si no se ha corrido el escaneo de zonas, este boton se quedaba sin los dos destinos
            // que mas importan, com.apple.lsd y com.apple.installd, y bajaba solo a los grupos. Que
            // falten en silencio es peor que tardar: se enumeran aqui mismo.
            if zonasAhora.isEmpty {
                let raiz = "/var/mobile/Containers/Data/InternalDaemon"
                for c in (wq_enumerate(raiz, nil) ?? []).prefix(200) {
                    guard wq_grant(c), let quien = BarridoContenedores.identidadDe(c) else { continue }
                    let bajo = quien.lowercased()
                    guard Self.hondo.contains(where: { bajo.contains($0) }) else { continue }
                    objetivos.append(Zona(id: c, raiz: "InternalDaemon",
                                          nombre: (c as NSString).lastPathComponent,
                                          identidad: quien, concedido: true, legible: true,
                                          escribible: access(c, W_OK) == 0, entradas: 0,
                                          interesante: "", muestra: []))
                }
            }

            // Los grupos del sistema SIEMPRE por nombre, no solo cuando no hay nada mas: es la via
            // por la que el barrido viejo si llego a lsd.iconscache, y la enumeracion por inodo no
            // devuelve hijos para esa raiz.
            var yaEstan = Set(objetivos.map { ($0.id as NSString).standardizingPath })
            for g in Self.gruposConocidos {
                let r = "/var/containers/Shared/SystemGroup/" + g
                guard yaEstan.insert(r).inserted else { continue }
                objetivos.append(Zona(id: r, raiz: "SystemGroup", nombre: g, identidad: g,
                                      concedido: wq_grant(r), legible: false,
                                      escribible: access(r, W_OK) == 0, entradas: 0,
                                      interesante: "", muestra: []))
            }
            objetivos = Array(objetivos.prefix(40))

            var todo: [Hallazgo] = []
            var negadas: [String] = []

            for (i, z) in objetivos.enumerated() {
                await MainActor.run {
                    self.progreso = Double(i) / Double(max(1, objetivos.count))
                    self.estado = "Dentro de \(z.identidad)..."
                }

                var cola: [(String, Int)] = [(z.id, 0)]
                var deEstaZona = 0
                var abrio = false

                while !cola.isEmpty, deEstaZona < 300 {
                    let (dir, prof) = cola.removeFirst()
                    if prof > 6 { continue }
                    // El permiso no persiste: se renueva justo antes de listar, carpeta por carpeta.
                    _ = wq_grant(dir)
                    guard let hijos = try? fm.contentsOfDirectory(atPath: dir) else { continue }
                    abrio = true
                    for n in hijos.sorted() {
                        if deEstaZona >= 300 { break }
                        let r = dir + "/" + n
                        var st = stat()
                        guard lstat(r, &st) == 0 else { continue }
                        if (st.st_mode & S_IFMT) == S_IFDIR {
                            cola.append((r, prof + 1))          // lstat: los enlaces no se siguen
                        } else if (st.st_mode & S_IFMT) == S_IFREG {
                            deEstaZona += 1
                            let rel = String(r.dropFirst(min(r.count, z.id.count + 1)))
                            todo.append(Hallazgo(
                                id: r, zona: z.identidad, rel: rel, bytes: Int(st.st_size),
                                tipo: Self.tipo(r) ?? "", escribible: access(r, W_OK) == 0,
                                uid: st.st_uid, gid: st.st_gid,
                                modo: UInt16(st.st_mode & 0o7777), banderas: st.st_flags))
                        }
                    }
                }
                if !abrio { negadas.append(z.identidad + "  (" + z.id + ")") }
            }

            var txt = "DENTRO DEL TERRITORIO\n"
            txt += "\(objetivos.count) zonas recorridas nivel por nivel. "
            txt += "\(todo.count) ficheros. SOLO SE HA LEIDO.\n"
            let esc = todo.filter { $0.escribible }.count
            txt += "\(esc) de esos ficheros admiten escritura segun el kernel (access W_OK).\n"
            txt += "uid 501 somos nosotros (mobile). uid 0 es root: esos NO se pueden escribir, "
            txt += "por mucho alcance de caja de arena que tengamos.\n"
            if !negadas.isEmpty {
                txt += "\nNO SE PUDO ABRIR (\(negadas.count)):\n"
                for n in negadas.prefix(40) { txt += "  \(n)\n" }
            }

            // Agrupado por zona, y dentro de cada una lo escribible primero.
            let porZona = Dictionary(grouping: todo, by: { $0.zona })
            for zona in porZona.keys.sorted() {
                let fs = (porZona[zona] ?? []).sorted {
                    if $0.escribible != $1.escribible { return $0.escribible }
                    return $0.rel < $1.rel
                }
                txt += "\n=== \(zona)  (\(fs.count) ficheros, \(fs.filter { $0.escribible }.count) escribibles)\n"
                for f in fs.prefix(120) {
                    let kb = f.bytes >= 1024 ? "\(f.bytes / 1024) KB" : "\(f.bytes) B"
                    txt += "  \(f.escribible ? "W" : "-") \(kb.padding(toLength: 10, withPad: " ", startingAt: 0))"
                    txt += "uid=\(f.uid) gid=\(f.gid) \(Self.modoTexto(f.modo))"
                    txt += f.banderas != 0 ? " flags=\(String(f.banderas, radix: 16))" : "         "
                    txt += "  \(f.tipo.isEmpty ? "" : "[" + f.tipo + "] ")\(f.rel)\n"
                }
                if fs.count > 120 { txt += "  ... y \(fs.count - 120) mas\n" }
            }

            let fin = todo
            await MainActor.run {
                self.hallazgos = fin
                self.informeHondo = txt
                self.progreso = 1
                self.estado = "\(fin.count) ficheros del sistema a la vista; \(esc) escribibles"
                self.corriendo = false
            }
        }
    }

    // MARK: - Leer los perfiles de configuracion

    /// POR QUE. El barrido dio 23 ficheros escribibles dentro de
    /// systemgroup.com.apple.configurationprofiles, pero solo sus NOMBRES. Decidir que hacer con
    /// ProfileTruth.plist sabiendo unicamente que pesa 1 KB es adivinar. Esto los abre y los pinta.
    ///
    /// SIGUE SIN ESCRIBIR NADA. Abre en lectura, convierte el plist a texto y cierra.
    ///
    /// TAPA LO DELICADO. Son ficheros del aparato del duenyo y pueden llevar certificados, claves y
    /// datos personales. Los valores binarios salen como "<datos N bytes>" y las claves que suenan a
    /// secreto salen tapadas, para que el informe se pueda pegar sin soltar nada por el camino.
    static let rutaPerfiles =
        "/var/containers/Shared/SystemGroup/systemgroup.com.apple.configurationprofiles"
        + "/Library/ConfigurationProfiles"


    private nonisolated static func pinta(_ o: Any, _ nivel: Int, _ clave: String,
                                          _ sal: inout String, _ queda: inout Int) {
        if queda <= 0 { return }
        let sangria = String(repeating: "  ", count: min(nivel, 10))
        if !clave.isEmpty, esDelicada(clave) {
            sal += sangria + clave + " = <tapado>\n"; queda -= 1; return
        }
        switch o {
        case let d as [String: Any]:
            if !clave.isEmpty { sal += sangria + clave + ":\n" }
            for k in d.keys.sorted() {
                if queda <= 0 { break }
                Self.pinta(d[k] as Any, nivel + 1, k, &sal, &queda)
            }
        case let a as [Any]:
            if !clave.isEmpty { sal += sangria + clave + " [\(a.count)]:\n" }
            for (i, v) in a.enumerated() {
                if queda <= 0 || i >= 40 { break }
                Self.pinta(v, nivel + 1, "-", &sal, &queda)
            }
        case let d as Data:
            sal += sangria + clave + " = <datos \(d.count) bytes>\n"; queda -= 1
        case let s as String:
            let t = s.count > 180 ? String(s.prefix(180)) + "..." : s
            sal += sangria + clave + " = " + t.replacingOccurrences(of: "\n", with: " ") + "\n"
            queda -= 1
        default:
            sal += sangria + clave + " = \(o)\n"; queda -= 1
        }
    }

    func leerPerfiles() {
        guard !corriendo else { return }
        corriendo = true
        informePerfiles = ""; progreso = 0; estado = "Abriendo los perfiles de configuracion..."

        Task.detached(priority: .userInitiated) {
            let fm = FileManager.default
            var txt = "PERFILES DE CONFIGURACION\n"
            txt += "SOLO SE HA LEIDO. Los datos binarios y las claves delicadas van tapados.\n"
            txt += Self.rutaPerfiles + "\n"

            // El permiso se pide sobre el grupo y sobre cada carpeta, porque no persiste.
            _ = wq_grant("/var/containers/Shared/SystemGroup/systemgroup.com.apple.configurationprofiles")
            _ = wq_grant(Self.rutaPerfiles)

            var cola = [Self.rutaPerfiles]
            var ficheros: [String] = []
            while !cola.isEmpty, ficheros.count < 80 {
                let dir = cola.removeFirst()
                _ = wq_grant(dir)
                guard let hijos = try? fm.contentsOfDirectory(atPath: dir) else { continue }
                for n in hijos.sorted() {
                    let r = dir + "/" + n
                    var st = stat()
                    guard lstat(r, &st) == 0 else { continue }
                    if (st.st_mode & S_IFMT) == S_IFDIR { cola.append(r) }
                    else if (st.st_mode & S_IFMT) == S_IFREG { ficheros.append(r) }
                }
            }

            if ficheros.isEmpty {
                txt += "\nNO SE PUDO ABRIR LA CARPETA. El kernel no concedio, o la ruta no existe.\n"
            }

            for (i, r) in ficheros.enumerated() {
                await MainActor.run {
                    self.progreso = Double(i) / Double(max(1, ficheros.count))
                    self.estado = (r as NSString).lastPathComponent
                }
                let rel = String(r.dropFirst(min(r.count, Self.rutaPerfiles.count + 1)))
                var st = stat()
                _ = lstat(r, &st)
                _ = wq_grant((r as NSString).deletingLastPathComponent)
                txt += "\n--- \(rel)  (\(st.st_size) B, uid=\(st.st_uid) gid=\(st.st_gid) "
                txt += "\(Self.modoTexto(UInt16(st.st_mode & 0o7777)))"
                txt += access(r, W_OK) == 0 ? ", ESCRIBIBLE)\n" : ", solo lectura)\n"

                guard let d = fm.contents(atPath: r) else { txt += "   no se pudo leer\n"; continue }
                if let obj = try? PropertyListSerialization.propertyList(
                        from: d, options: [], format: nil) {
                    // El nombre del .stub es el sha256 de su PayloadIdentifier. Si no cuadra,
                    // alguien lo renombro o lo puso a mano. Es la unica comprobacion de
                    // integridad que hay aqui que no pasa por escribir nada.
                    if let dic = obj as? [String: Any],
                       let cuadra = cuadraElStub((r as NSString).lastPathComponent, dic) {
                        txt += cuadra
                            ? "   sha256 del nombre: CUADRA con su PayloadIdentifier\n"
                            : "   sha256 del nombre: *** NO CUADRA *** perfil renombrado o puesto a mano\n"
                    }
                    var cuerpo = ""
                    var queda = d.count > 20_000 ? 120 : 400   // los dos grandes se cortan, el resto entero
                    Self.pinta(obj, 0, "", &cuerpo, &queda)
                    txt += cuerpo.isEmpty ? "   (vacio)\n" : cuerpo
                    if queda <= 0 { txt += "   ... cortado\n" }
                } else {
                    let cab = [UInt8](d.prefix(32)).map { String(format: "%02x", $0) }.joined(separator: " ")
                    txt += "   no es un plist. primeros bytes: \(cab)\n"
                }
            }

            let fin = txt
            let n = ficheros.count
            await MainActor.run {
                self.informePerfiles = fin
                self.progreso = 1
                self.estado = "\(n) perfiles leidos"
                self.corriendo = false
            }
        }
    }
}
