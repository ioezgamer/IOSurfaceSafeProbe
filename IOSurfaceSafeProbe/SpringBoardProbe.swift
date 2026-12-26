//
//  SpringBoardProbe.swift
//  Sondeo de lo que la fuga de sandbox alcanza de verdad en SpringBoard.
//
//  Esta clase NO ESCRIBE NADA. Pide el token para cada ruta, comprueba si existe, si se puede
//  leer y si se puede escribir, y publica el resultado tal cual. Sirve para que la pantalla de
//  tweaks ofrezca solo lo que este aparato admite, en vez de ofrecer una lista fija y fallar al
//  aplicarla.
//
//  La escritura de ficheros no da jailbreak. Con los permisos del usuario mobile se puede tocar
//  lo que vive en la particion de datos; lo que esta en el volumen de sistema sellado, no.
//

import Foundation
import Darwin

struct ObjetivoSB: Identifiable, Hashable {
    let id: String
    let ruta: String
    let controla: String
    let esDirectorio: Bool
}

struct SondeoSB: Identifiable {
    let id: String
    let objetivo: ObjetivoSB
    var concedido = false
    var existe = false
    var legible = false
    var escribible = false
    var tamano: Int64? = nil
    var entradas: Int? = nil
    var detalle = ""

    /// Solo cuenta como utilizable si el token se concedio Y el sistema deja escribir.
    var utilizable: Bool { concedido && existe && legible && escribible }
}

@MainActor
final class SpringBoardProbe: ObservableObject {

    static let objetivos: [ObjetivoSB] = [
        ObjetivoSB(id: "sb_dir", ruta: "/var/mobile/Library/SpringBoard",
                   controla: "Carpeta de estado de SpringBoard", esDirectorio: true),
        ObjetivoSB(id: "iconstate", ruta: "/var/mobile/Library/SpringBoard/IconState.plist",
                   controla: "Disposicion de iconos y del Dock", esDirectorio: false),
        ObjetivoSB(id: "webclips", ruta: "/var/mobile/Library/WebClips",
                   controla: "Accesos con icono y nombre propios", esDirectorio: true),
        ObjetivoSB(id: "iconcache", ruta: "/var/mobile/Library/Caches/com.apple.IconsCache",
                   controla: "Cache de iconos; borrarla fuerza relectura", esDirectorio: true),
        ObjetivoSB(id: "prefs_dir", ruta: "/var/mobile/Library/Preferences",
                   controla: "Preferencias por aplicacion", esDirectorio: true),
        ObjetivoSB(id: "sb_prefs", ruta: "/var/mobile/Library/Preferences/com.apple.springboard.plist",
                   controla: "Ajustes de SpringBoard", esDirectorio: false),
    ]

    @Published private(set) var resultados: [SondeoSB] = []
    @Published private(set) var sondeando = false
    @Published private(set) var resumen = ""

    func sondear() {
        guard !sondeando else { return }
        guard wq_app_group() != nil else {
            resumen = "Sin contenedor de App Group: la fuga no puede operar en esta instalacion."
            resultados = []
            return
        }
        sondeando = true
        resumen = ""

        Task.detached(priority: .userInitiated) { [objetivos = Self.objetivos] in
            var salida: [SondeoSB] = []
            for o in objetivos {
                salida.append(Self.medir(o))
            }
            let utiles = salida.filter { $0.utilizable }.count
            await MainActor.run { [salida, utiles] in
                self.resultados = salida
                self.sondeando = false
                self.resumen = utiles == 0
                    ? "Ninguna ruta de SpringBoard quedo al alcance con escritura."
                    : "\(utiles) de \(salida.count) rutas al alcance con lectura y escritura."
            }
        }
    }

    /// Una sola ruta. Nada de esto modifica el aparato.
    private nonisolated static func medir(_ o: ObjetivoSB) -> SondeoSB {
        var r = SondeoSB(id: o.id, objetivo: o)

        // El token hay que pedirlo sobre un directorio: para un fichero se pide el suyo.
        let paraToken = o.esDirectorio ? o.ruta : (o.ruta as NSString).deletingLastPathComponent
        r.concedido = wq_grant(paraToken)
        if !r.concedido {
            r.detalle = "El token de extension no se concedio para \(paraToken)."
            return r
        }

        var st = stat()
        guard lstat(o.ruta, &st) == 0 else {
            r.detalle = "No existe en esta instalacion de iOS, o el token no lo cubre."
            return r
        }
        r.existe = true
        r.legible = access(o.ruta, R_OK) == 0
        r.escribible = access(o.ruta, W_OK) == 0

        if o.esDirectorio {
            let n = (try? FileManager.default.contentsOfDirectory(atPath: o.ruta))?.count
            r.entradas = n
            r.detalle = n.map { "\($0) entradas." } ?? "No se pudo listar su contenido."
        } else {
            r.tamano = Int64(st.st_size)
            r.detalle = "\(st.st_size) bytes."
        }

        if r.existe && !r.escribible {
            r.detalle += " Legible pero NO escribible: el sandbox o los permisos lo impiden."
        }
        return r
    }
}
