//
//  BarridoContenedores.swift
//  Que hay de verdad dentro de los contenedores que esta fuga concede.
//
//  LO QUE MIDIO EL APARATO EN EL PRIMER BARRIDO, y que corrigio dos suposiciones mias:
//
//  1. La fuga NO se limita a Library/Caches. Sobre doce contenedores dieron concesion y
//     existencia: Library/Caches, Library/Preferences, Library, Documents y tmp, los cinco 12/12,
//     y Library/Application Support 5/12. Yo llevaba toda la sesion operando sobre "solo Caches".
//
//  2. La identidad de los contenedores NO hacia falta pedirsela a getxattr. Library/Caches/<bundleid>
//     es el directorio de cache estandar de una app, asi que cada contenedor se nombra a si mismo
//     desde dentro. Es el mismo truco que delato al Telefono por TelephonyUI, generalizado.
//     Samae identifica el Telefono asi (DialerThemeStore.swift:98-108) y Facet identifica CarPlay
//     asi (CarPlayWallpaperStore.swift:46-57).
//
//  OJO CON LA PALABRA "CONCEDE". El barrido anterior daba por bueno wq_grant + la ruta existe, que
//  no es lo mismo que poder escribir. Aqui se mide access(W_OK) aparte y se informa aparte. Lo
//  unico que se sabe escribible de verdad es TelephonyUI-10, porque se escribio y se verifico.
//
//  NO ESCRIBE NADA.
//

import Foundation
import Darwin

@MainActor
final class BarridoContenedores: ObservableObject {

    static let formas = ["Library/Caches", "Library/Preferences", "Library",
                         "Library/Application Support", "Documents", "tmp", ""]

    static let grupos = [
        "systemgroup.com.apple.mobilegestaltcache",
        "systemgroup.com.apple.configurationprofiles",
        "systemgroup.com.apple.osanalytics",
        "systemgroup.com.apple.mobileactivationd",
        "systemgroup.com.apple.nsurlstoragedresources",
        "systemgroup.com.apple.icloud.findmydevice.managed",
        "systemgroup.com.apple.lsd.iconscache",
        "systemgroup.com.apple.lowpowermode",
    ]

    /// Objetivos concretos que la investigacion senalo, para buscarlos por contenido.
    /// Cada uno dice que herramienta real lo escribe y por que mecanismo, para no repetir
    /// el error de dar por alcanzable algo que otro alcanza con otro escape.
    struct Objetivo {
        let sub: String
        let que: String
        let fuente: String
    }
    static let objetivos = [
        Objetivo(sub: "Library/SplashBoard/Snapshots",
                 que: "Imagen de lanzamiento y tarjeta del conmutador. MEDIDO: dos formas de carpeta, '<bid> - {DEFAULT GROUP}' y 'sceneID:<bid>-default'; .ktx con cabecera AAPL y TODOS de 3981336 bytes exactos",
                 fuente: "GestaltX, por worse_query"),
        Objetivo(sub: "Library/Caches/MappedImageCache/com.apple.CarPlayApp.wallpaper-images",
                 que: "Fondo de pantalla de CarPlay (.cpbitmap)",
                 fuente: "Facet, por hotd0g"),
        Objetivo(sub: "Library/Application Support/PRBPosterExtensionDataStore",
                 que: "Fondos y posters de PosterBoard",
                 fuente: "Samae, por hotd0g"),
    ]

    /// IDENTIDAD DE VERDAD. El barrido anterior la adivinaba por el nombre de carpeta dentro de
    /// Library/Caches, y se equivocaba: com.apple.dyld salio 60 veces porque esa carpeta la tienen
    /// TODAS las apps, y la heuristica cogia el nombre mas corto. Ya no hace falta adivinar: el
    /// aparato midio "identidad legible 12/12" sobre la RAIZ concedida, que es exactamente lo que
    /// decia GestaltX (GXContainerIdentity, GXCustomizationAccess.m:111-136). Se pregunta.
    /// nonisolated: la clase es @MainActor y esto se llama desde el hilo de fondo del barrido.
    /// Solo lee del disco, no toca estado publicado, asi que no necesita el actor.
    nonisolated static func identidadDe(_ raiz: String) -> String? {
        for clave in ["com.apple.containermanager.identity",
                      "com.apple.containermanager.identifier"] {
            let n = getxattr(raiz, clave, nil, 0, 0, XATTR_NOFOLLOW)
            guard n > 0 else { continue }
            var d = Data(count: n)
            let ok = d.withUnsafeMutableBytes { p -> Bool in
                getxattr(raiz, clave, p.baseAddress, n, 0, XATTR_NOFOLLOW) == n
            }
            guard ok else { continue }
            // El valor puede venir como cadena cruda o como plist binario.
            if let t = String(data: d, encoding: .utf8)?
                .trimmingCharacters(in: CharacterSet(charactersIn: "\0 \n")),
               t.contains("."), !t.hasPrefix("bplist") { return t }
            if let pl = try? PropertyListSerialization.propertyList(from: d, options: [], format: nil) {
                if let t = pl as? String { return t }
                if let dic = pl as? [String: Any] {
                    for k in ["MCMMetadataIdentifier", "identifier", "bundleIdentifier"] {
                        if let t = dic[k] as? String { return t }
                    }
                }
            }
        }
        // Plan B, el de Facet (CarPlayWallpaperStore.swift:62-66): el plist de metadatos que el
        // propio gestor de contenedores deja dentro.
        let meta = raiz + "/.com.apple.mobile_container_manager.metadata.plist"
        if let d = FileManager.default.contents(atPath: meta),
           let pl = (try? PropertyListSerialization.propertyList(
                from: d, options: [], format: nil)) as? [String: Any],
           let t = pl["MCMMetadataIdentifier"] as? String { return t }
        return nil
    }

    struct RutaApp: Identifiable, Hashable {
        let id: String
        let entradas: Int
        let escribible: Bool
    }

    struct AppIdentificada: Identifiable {
        let id: String
        let ruta: String
        var rutas: [RutaApp] = []
        var objetivos: [String] = []
    }

    struct Hallazgo: Identifiable {
        let id: String
        var enCuantos: Int
        var ficheros: Int
        var png: Int
        var ejemplo: String
        var duenyo: String = "?"   // sin esto no se sabe si la carpeta es tocable
    }

    @Published private(set) var corriendo = false
    @Published private(set) var progreso = 0.0
    @Published private(set) var estado = ""
    @Published private(set) var hallazgos: [Hallazgo] = []
    @Published private(set) var apps: [AppIdentificada] = []
    @Published private(set) var informe = ""

    func barrer(contenedores: [String]?) {
        guard !corriendo else { return }
        guard let lista = contenedores, !lista.isEmpty else {
            estado = "Primero hay que escanear contenedores en la tarjeta de alcance."
            return
        }
        corriendo = true
        progreso = 0
        estado = "Arrancando..."

        Task.detached(priority: .userInitiated) {
            let fm = FileManager.default

            // 1. Formas de ruta, midiendo concesion, existencia y escritura por separado.
            var formas: [String] = []
            for forma in Self.formas {
                var existe = 0, escribe = 0
                for c in lista.prefix(12) {
                    let r = forma.isEmpty ? c : c + "/" + forma
                    var st = stat()
                    guard wq_grant(r), lstat(r, &st) == 0 else { continue }
                    existe += 1
                    if access(r, W_OK) == 0 { escribe += 1 }
                }
                var conIdentidad = 0
                if forma.isEmpty {
                    // La investigacion dice que con el token sobre la RAIZ, getxattr identity
                    // SI funciona sobre esa misma ruta (GestaltX GXContainerIdentity). Antes
                    // fallaba porque se pedia sobre Library/Caches y habia que recorrer el padre.
                    // Se prueban los dos nombres: el viejo y el de 27.2+.
                    for c in lista.prefix(12) {
                        guard wq_grant(c) else { continue }
                        var buf = [CChar](repeating: 0, count: 512)
                        for clave in ["com.apple.containermanager.identity",
                                      "com.apple.containermanager.identifier"] {
                            if getxattr(c, clave, &buf, 511, 0, XATTR_NOFOLLOW) > 0 {
                                conIdentidad += 1
                                break
                            }
                        }
                    }
                }
                let nombre = forma.isEmpty ? "(raiz del contenedor)" : forma
                if existe > 0 {
                    var l = "\(nombre): existe \(existe)/12, escribible \(escribe)/12"
                    if forma.isEmpty { l += ", identidad legible \(conIdentidad)/12" }
                    formas.append(l)
                }
            }

            // 2. Grupos de sistema.
            var grupos: [String] = []
            for g in Self.grupos {
                for suf in ["/Library/Caches", "/Library/Preferences", "/Library", ""] {
                    let r = "/var/containers/Shared/SystemGroup/" + g + suf
                    var st = stat()
                    if wq_grant(r), lstat(r, &st) == 0 {
                        let n = (try? fm.contentsOfDirectory(atPath: r))?.count ?? 0
                        let w = access(r, W_OK) == 0 ? " escribible" : ""
                        grupos.append("\(g)\(suf.isEmpty ? " (raiz)" : suf)  [\(n)]\(w)")
                        // El barrido concedio lsd.iconscache con 1 entrada. Que sea eso importa:
                        // es la via por la que IconChanger cambia iconos, aunque esa herramienta
                        // llega por TrollStore con uid 0 y no por worse_query. Aqui solo se mira.
                        for h in ((try? fm.contentsOfDirectory(atPath: r)) ?? []).sorted().prefix(8) {
                            var st2 = stat()
                            let f = r + "/" + h
                            lstat(f, &st2)
                            if (st2.st_mode & S_IFMT) == S_IFDIR {
                                let d3 = ((try? fm.contentsOfDirectory(atPath: f)) ?? []).sorted()
                                grupos.append("      \(h)  dir [\(d3.count)]\(access(f, W_OK) == 0 ? " escribible" : "")")
                                for h3 in d3.prefix(6) {
                                    let f3 = f + "/" + h3
                                    var st5 = stat()
                                    lstat(f3, &st5)
                                    if (st5.st_mode & S_IFMT) == S_IFDIR {
                                        let d4 = ((try? fm.contentsOfDirectory(atPath: f3)) ?? []).sorted()
                                        grupos.append("          \(h3)/  dir [\(d4.count)]")
                                        for h4 in d4.prefix(4) { grupos.append("              \(h4)") }
                                    } else {
                                        let cab = (fm.contents(atPath: f3)?.prefix(8) ?? Data())
                                            .map { String(format: "%02X", $0) }.joined(separator: " ")
                                        grupos.append("          \(h3)  \(st5.st_size)B  [\(cab)]")
                                    }
                                }
                            } else {
                                grupos.append("      \(h)  \(st2.st_size)B")
                            }
                        }
                        break
                    }
                }
            }

            // 2b. ConfigurationProfiles. La investigacion lo senala como el unico grupo de
            //     sistema, aparte de MobileGestalt, con efecto visible inmediato: la clave
            //     LockScreenFootnote de SharedDeviceConfiguration.plist pone texto propio en la
            //     pantalla de bloqueo, y Erosion lo concede POR WORSE_QUERY (ConfigView.swift:115).
            //     Aqui NO se escribe nada: se mira que hay antes de decidir si se toca.
            var config: [String] = []
            do {
                let base = "/var/containers/Shared/SystemGroup/systemgroup.com.apple.configurationprofiles"
                for sub in ["/Library/ConfigurationProfiles", "/Library"] {
                    let r = base + sub
                    var st = stat()
                    guard wq_grant(r), lstat(r, &st) == 0 else {
                        config.append("\(sub): no concedido o no existe"); continue
                    }
                    let hijos = ((try? fm.contentsOfDirectory(atPath: r)) ?? []).sorted()
                    config.append("\(sub): \(hijos.count) entradas\(access(r, W_OK) == 0 ? ", escribible" : "")")
                    for h in hijos.prefix(14) { config.append("    \(h)") }
                    let sdc = r + "/SharedDeviceConfiguration.plist"
                    if let d = fm.contents(atPath: sdc),
                       let pl = (try? PropertyListSerialization.propertyList(
                            from: d, options: [], format: nil)) as? [String: Any] {
                        config.append("    SharedDeviceConfiguration.plist: \(d.count) bytes, claves:")
                        for k in pl.keys.sorted().prefix(12) { config.append("        \(k)") }
                        if pl.isEmpty { config.append("        (ninguna: plist vacio)") }
                    }
                }
            }

            // 3. Identidad por contenido + objetivos concretos.
            var mapa: [String: Hallazgo] = [:]
            var apps: [AppIdentificada] = []
            var identificados = 0
            var muestras = 0
            for (i, c) in lista.enumerated() {
                // LISTA NEGRA, de la investigacion y por el mismo motivo que ella da: aunque el
                // grant salga OK, estas raices no se tocan. com.apple.lsd bajo InternalDaemon es
                // la base de datos de LaunchServices (que apps existen, sus iconos y sus nombres),
                // puede quedar con UF_IMMUTABLE y entonces ni se borra; PluginKitPlugin son
                // extensiones. Este barrido solo lee, pero la guarda se pone aqui para que no
                // acabe en la lista que luego use algo que escriba.
                if c.contains("/InternalDaemon/") || c.contains("/PluginKitPlugin/") { continue }
                if i % 20 == 0 {
                    let pct = Double(i) / Double(lista.count)
                    let hechos = i, total = lista.count, ids = identificados
                    Task { @MainActor in
                        self.progreso = pct
                        self.estado = "Contenedor \(hechos) de \(total); \(ids) identificados"
                    }
                }
                let caches = c + "/Library/Caches"
                guard wq_grant(caches), let hijos = try? fm.contentsOfDirectory(atPath: caches) else { continue }

                var bid = wq_grant(c) ? Self.identidadDe(c) : nil
                if bid == nil {
                    // Ultimo recurso: el nombre de carpeta, pero descartando las que tienen TODAS
                    // las apps y que fueron las que estropearon la medicion anterior.
                    let comunes: Set<String> = ["com.apple.dyld", "com.apple.nsurlsessiond",
                                                "com.apple.WebKit.GPU", "com.apple.nsurlstoraged"]
                    for h in hijos where (h.hasPrefix("com.") || h.hasPrefix("org.") || h.hasPrefix("net."))
                        && !comunes.contains(h) && !h.contains("/") && h.split(separator: ".").count >= 3 {
                        if bid == nil || h.count < bid!.count { bid = h }
                    }
                    if bid != nil { bid! += " (por contenido, no por identidad)" }
                }
                if bid != nil { identificados += 1 }
                var a = AppIdentificada(id: bid ?? "sin identificar", ruta: c)

                for forma in ["Library/Caches", "Library/Preferences", "Documents"] {
                    let r = c + "/" + forma
                    var st = stat()
                    guard wq_grant(r), lstat(r, &st) == 0 else { continue }
                    a.rutas.append(RutaApp(id: forma,
                                           entradas: (try? fm.contentsOfDirectory(atPath: r))?.count ?? 0,
                                           escribible: access(r, W_OK) == 0))
                }
                for o in Self.objetivos {
                    let r = c + "/" + o.sub
                    var st = stat()
                    guard wq_grant(r), lstat(r, &st) == 0 else { continue }
                    let hs = ((try? fm.contentsOfDirectory(atPath: r)) ?? []).sorted()
                    a.objetivos.append("\(o.sub) [\(hs.count)]\(access(r, W_OK) == 0 ? " escribible" : "")")
                    // Solo en los primeros, para no inflar el informe: que hay DENTRO de verdad.
                    if muestras < 3 && !hs.isEmpty {
                        muestras += 1
                        for h in hs.prefix(3) {
                            let f = r + "/" + h
                            var st2 = stat()
                            guard lstat(f, &st2) == 0 else { continue }
                            if (st2.st_mode & S_IFMT) == S_IFDIR {
                                let d2 = ((try? fm.contentsOfDirectory(atPath: f)) ?? []).sorted()
                                a.objetivos.append("      dir \(h)/ [\(d2.count)]")
                                for h2 in d2.prefix(4) {
                                    let f2 = f + "/" + h2
                                    var st3 = stat()
                                    lstat(f2, &st3)
                                    let cab = (fm.contents(atPath: f2)?.prefix(8) ?? Data())
                                        .map { String(format: "%02X", $0) }.joined(separator: " ")
                                    a.objetivos.append("          \(h2)  \(st3.st_size)B  [\(cab)]")
                                }
                            } else {
                                let cab = (fm.contents(atPath: f)?.prefix(8) ?? Data())
                                    .map { String(format: "%02X", $0) }.joined(separator: " ")
                                a.objetivos.append("      \(h)  \(st2.st_size)B  [\(cab)]")
                            }
                        }
                    }
                }
                if bid != nil || !a.objetivos.isEmpty { apps.append(a) }

                for h in hijos {
                    var st = stat()
                    let sub = caches + "/" + h
                    guard lstat(sub, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else { continue }
                    if var y = mapa[h] { y.enCuantos += 1; mapa[h] = y } else {
                        let d = (try? fm.contentsOfDirectory(atPath: sub)) ?? []
                        mapa[h] = Hallazgo(id: h, enCuantos: 1, ficheros: d.count,
                                           png: d.filter { $0.hasSuffix(".png") }.count,
                                           ejemplo: sub, duenyo: bid ?? "sin identificar")
                    }
                }
            }

            apps.sort { (!$0.objetivos.isEmpty ? 0 : ($0.id.hasPrefix("com.apple.") ? 1 : 2), $0.id)
                      < (!$1.objetivos.isEmpty ? 0 : ($1.id.hasPrefix("com.apple.") ? 1 : 2), $1.id) }
            let orden = mapa.values.sorted {
                if $0.png != $1.png { return $0.png > $1.png }
                return $0.ficheros > $1.ficheros
            }

            var txt = "BARRIDO DE CONTENEDORES\n\(lista.count) contenedores, \(identificados) identificados\n\n"
            txt += "FORMAS DE RUTA:\n" + formas.map { "  " + $0 }.joined(separator: "\n") + "\n"
            txt += "\nCONFIGURATIONPROFILES (solo lectura; LockScreenFootnote vive aqui):\n"
            txt += config.map { "  " + $0 }.joined(separator: "\n") + "\n"
            txt += "\nGRUPOS DE SISTEMA:\n"
            txt += grupos.isEmpty ? "  ninguno\n" : grupos.map { "  " + $0 }.joined(separator: "\n") + "\n"

            let conObjetivo = apps.filter { !$0.objetivos.isEmpty }
            txt += "\nOBJETIVOS CONCRETOS ENCONTRADOS (\(conObjetivo.count)):\n"
            if conObjetivo.isEmpty { txt += "  ninguno\n" }
            for a in conObjetivo.prefix(50) {
                txt += "  \(a.id)\n"
                for o in a.objetivos { txt += "      \(o)\n" }
            }

            let deApple = apps.filter { $0.id.hasPrefix("com.apple.") }
            txt += "\nAPPS DE APPLE (\(deApple.count)). c/p/d = Caches, Preferences, Documents; w = escribible:\n"
            for a in deApple {
                let r = a.rutas.map { rr -> String in
                    let k = rr.id.hasSuffix("Caches") ? "c" : (rr.id.hasSuffix("Preferences") ? "p" : "d")
                    return "\(k)=\(rr.entradas)\(rr.escribible ? "w" : "")"
                }
                txt += "  \(a.id)  [\(r.joined(separator: " "))]\n"
            }

            txt += "\nCARPETAS CON MAS PNG (de quien es, y como se llaman los ficheros):\n"
            for h in orden.prefix(12) where h.png > 0 {
                txt += "  \(h.id)  f=\(h.ficheros) png=\(h.png)  <- \(h.duenyo)\n"
                let ns = ((try? fm.contentsOfDirectory(atPath: h.ejemplo)) ?? []).sorted()
                for n2 in ns.prefix(6) {
                    var st4 = stat()
                    lstat(h.ejemplo + "/" + n2, &st4)
                    txt += "      \(n2)  \(st4.st_size)B\n"
                }
                if ns.count > 6 { txt += "      ... y \(ns.count - 6) mas\n" }
            }

            await MainActor.run { [orden, txt, apps, identificados] in
                self.hallazgos = Array(orden)
                self.apps = apps
                self.informe = txt
                self.corriendo = false
                self.progreso = 1
                self.estado = "\(identificados) identificados; "
                    + "\(apps.filter { !$0.objetivos.isEmpty }.count) con objetivo concreto."
            }
        }
    }
}
