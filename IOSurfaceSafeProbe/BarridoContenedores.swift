//
//  BarridoContenedores.swift
//  Que hay dentro de las hojas de contenedor que esta fuga SI concede.
//
//  De donde sale: el teclado del marcador funciono escribiendo en
//  <contenedor Telefono>/Library/Caches/TelephonyUI-10. Ese contenedor se localizo por
//  CONTENIDO, buscando el nombre TelephonyUI, porque la identidad de los contenedores no se
//  puede leer (getxattr necesita recorrer el padre y el padre no se concede).
//
//  Asi que para encontrar mas objetivos hay que saber que NOMBRES buscar. Este barrido no
//  supone ninguno: recorre los 373 contenedores, pide su hoja Library/Caches, y cuenta que
//  nombres de carpeta aparecen dentro y en cuantos contenedores. Lo que salga es el catalogo
//  real de este aparato.
//
//  NO ESCRIBE NADA. Solo concede, lista y cuenta.
//

import Foundation
import Darwin

@MainActor
final class BarridoContenedores: ObservableObject {

    /// Formas de ruta hoja que se prueban dentro de un contenedor, para ver cuales autoriza
    /// la fuga. Solo se sabe de Library/Caches; el resto son candidatas a medir.
    static let formas = ["Library/Caches", "Library/Preferences", "Library",
                         "Documents", "tmp", "Library/Application Support"]

    /// Nombres de grupo de sistema que se prueban. Solo mobilegestaltcache esta confirmado;
    /// los demas son candidatos, y el que conceda sera un hallazgo, no una suposicion.
    static let grupos = [
        "systemgroup.com.apple.mobilegestaltcache",
        "systemgroup.com.apple.configurationprofiles",
        "systemgroup.com.apple.osanalytics",
        "systemgroup.com.apple.mobileactivationd",
        "systemgroup.com.apple.nsurlstoragedresources",
        "systemgroup.com.apple.icloud.findmydevice.managed",
        "systemgroup.com.apple.lowpowermode",
        "systemgroup.com.apple.coretelephony.identities",
    ]

    struct Hallazgo: Identifiable {
        let id: String        // nombre de la carpeta
        var enCuantos: Int    // en cuantos contenedores aparece
        var ficheros: Int     // ficheros sueltos contados en la primera aparicion
        var png: Int
        var ejemplo: String   // ruta completa de una aparicion
    }

    @Published private(set) var corriendo = false
    @Published private(set) var progreso = 0.0
    @Published private(set) var estado = ""
    @Published private(set) var hallazgos: [Hallazgo] = []
    @Published private(set) var formasOK: [String] = []
    @Published private(set) var gruposOK: [String] = []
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
            // 1. Que formas de ruta hoja concede la fuga, probadas sobre los primeros
            //    contenedores por si una sola fuera atipica.
            var formasBuenas: [String] = []
            for forma in Self.formas {
                var ok = 0
                for c in lista.prefix(12) {
                    let r = c + "/" + forma
                    var st = stat()
                    if wq_grant(r) && lstat(r, &st) == 0 { ok += 1 }
                }
                if ok > 0 { formasBuenas.append("\(forma)  (\(ok)/12)") }
            }

            // 2. Que grupos de sistema conceden.
            var gruposBuenos: [String] = []
            for g in Self.grupos {
                for sufijo in ["/Library/Caches", "/Library/Preferences", "/Library"] {
                    let r = "/var/containers/Shared/SystemGroup/" + g + sufijo
                    var st = stat()
                    if wq_grant(r) && lstat(r, &st) == 0 {
                        let n = (try? FileManager.default.contentsOfDirectory(atPath: r))?.count ?? 0
                        gruposBuenos.append("\(g)\(sufijo)  [\(n)]")
                        break
                    }
                }
            }

            // 3. El catalogo: que nombres de carpeta hay en las Library/Caches concedidas.
            let fm = FileManager.default
            var mapa: [String: Hallazgo] = [:]
            var conCaches = 0
            for (i, c) in lista.enumerated() {
                if i % 20 == 0 {
                    let pct = Double(i) / Double(lista.count)
                    let hechos = i, total = lista.count, vistos = conCaches
                    Task { @MainActor in
                        self.progreso = pct
                        self.estado = "Contenedor \(hechos) de \(total); \(vistos) con Caches"
                    }
                }
                let caches = c + "/Library/Caches"
                guard wq_grant(caches) else { continue }
                guard let hijos = try? fm.contentsOfDirectory(atPath: caches) else { continue }
                conCaches += 1
                for h in hijos {
                    var st = stat()
                    let sub = caches + "/" + h
                    guard lstat(sub, &st) == 0, (st.st_mode & S_IFMT) == S_IFDIR else { continue }
                    if var y = mapa[h] {
                        y.enCuantos += 1
                        mapa[h] = y
                    } else {
                        let dentro = (try? fm.contentsOfDirectory(atPath: sub)) ?? []
                        mapa[h] = Hallazgo(id: h, enCuantos: 1, ficheros: dentro.count,
                                           png: dentro.filter { $0.hasSuffix(".png") }.count,
                                           ejemplo: sub)
                    }
                }
            }

            // Lo interesante primero: con PNG, luego por rareza (lo que sale en pocos
            // contenedores suele ser de una app concreta, no una libreria comun).
            let orden = mapa.values.sorted {
                if ($0.png > 0) != ($1.png > 0) { return $0.png > 0 }
                if $0.enCuantos != $1.enCuantos { return $0.enCuantos < $1.enCuantos }
                return $0.id < $1.id
            }

            var txt = "BARRIDO DE CONTENEDORES\n"
            txt += "\(lista.count) contenedores, \(conCaches) con Library/Caches concedida\n\n"
            txt += "FORMAS DE RUTA HOJA QUE CONCEDE LA FUGA:\n"
            txt += formasBuenas.isEmpty ? "  ninguna\n" : formasBuenas.map { "  " + $0 }.joined(separator: "\n") + "\n"
            txt += "\nGRUPOS DE SISTEMA QUE CONCEDEN:\n"
            txt += gruposBuenos.isEmpty ? "  ninguno\n" : gruposBuenos.map { "  " + $0 }.joined(separator: "\n") + "\n"
            txt += "\nCARPETAS DENTRO DE Library/Caches (nombre, en cuantos contenedores, ficheros, png):\n"
            for h in orden.prefix(120) {
                txt += "  \(h.id)  x\(h.enCuantos)  f=\(h.ficheros)  png=\(h.png)\n"
            }
            if orden.count > 120 { txt += "  ... y \(orden.count - 120) mas\n" }

            await MainActor.run { [orden, formasBuenas, gruposBuenos, txt, conCaches] in
                self.hallazgos = Array(orden)
                self.formasOK = formasBuenas
                self.gruposOK = gruposBuenos
                self.informe = txt
                self.corriendo = false
                self.progreso = 1
                self.estado = "\(conCaches) contenedores con Caches; \(orden.count) nombres de carpeta distintos."
            }
        }
    }
}
