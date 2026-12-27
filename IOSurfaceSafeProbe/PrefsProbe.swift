//
//  PrefsProbe.swift
//  Que hay dentro de los Library/Preferences de las apps, que es lo unico que queda.
//
//  POR QUE ESTO Y NO OTRA COSA. El barrido cerro los demas caminos, y conviene dejarlo escrito:
//
//  - SplashBoard/Snapshots (la imagen de lanzamiento): alcanzable, escribible en 62 apps, pero
//    NO se toca. Los .ktx miden TODOS 3981336 bytes exactos, que es una disposicion ASTC de
//    bloques fija, y el manifiesto que describe ese tamano vive en applicationState.db, bajo
//    /var/mobile/Library, que da -6. Escribir ahi deja el fichero y su descripcion en contradiccion
//    y quien los lee es SpringBoard. Sin ordenador, un bucle de respring es el aparato perdido.
//  - com.apple.IconsCache: concede y es escribible, pero el directorio de dentro esta VACIO. No
//    hay nada que sustituir y no se inventan nombres.
//  - spotlight-profile-v2, 109 PNG: es de net.whatsapp.WhatsApp, son fotos de contacto para
//    Spotlight. Ni es arte del sistema ni tiene sentido tocarlo.
//  - LockScreenFootnote: el fichero son 68 bytes con una clave, pero nadie documenta que proceso
//    lo lee ni cuando, y el consumidor es la pantalla de bloqueo.
//
//  Queda esto: las preferencias de cada app, que lee SOLO esa app. Mismo perfil de riesgo que el
//  teclado del marcador, que es el unico tweak que funciono. Y como con el teclado, primero se
//  mira lo que hay y despues se decide; no se escribe nada aqui.
//

import Foundation
import Darwin

@MainActor
final class PrefsProbe: ObservableObject {

    struct Fichero: Identifiable {
        let id: String          // nombre del plist
        let bytes: Int
        let claves: [(String, String, String)]   // clave, tipo, valor abreviado
    }
    struct AppPrefs: Identifiable {
        let id: String          // bundle id
        let ruta: String
        var ficheros: [Fichero] = []
    }

    @Published private(set) var corriendo = false
    @Published private(set) var progreso = 0.0
    @Published private(set) var estado = ""
    @Published private(set) var informe = ""

    /// Nombres de clave cuyo VALOR no se imprime nunca. Este explorador saco a la luz una
    /// contrasena de camara en claro (Dev_password), tokens de notificaciones, el id de una
    /// cuenta de Amazon y claves de atestacion, y el boton de copiar se lo llevaba todo al
    /// portapapeles. Lo que interesa de una preferencia es QUE EXISTE y de que tipo es; el
    /// valor de un secreto no aporta nada y convierte el informe en algo que no se puede
    /// ensenar a nadie.
    private nonisolated static let palabrasSecretas = [
        "password", "passwd", "pwd", "secret", "token", "apikey", "api_key",
        "auth", "credential", "session", "cookie", "private", "signature",
        "attestation", "licen", "deviceid", "device_id", "udid", "serial",
        "email", "phone", "username", "userid", "user_id", "account",
        // "_id" coge Dev_id, user_id, app_id y los *_identifier sin coger "video",
        // "width" ni "idiom", que no llevan guion bajo delante.
        "_id", "uuid", "guid", "key", "name", "nombre", "address", "location",
    ]

    /// Un valor tambien se tapa si PARECE un secreto aunque la clave no lo diga: cadenas
    /// largas sin espacios con pinta de token, y UUID.
    private nonisolated static func pareceSecreto(_ clave: String, _ s: String) -> Bool {
        let k = clave.lowercased()
        if palabrasSecretas.contains(where: { k.contains($0) }) { return true }
        // 16 y no 32: Dev_id media 20 caracteres y se colaba. Los valores que SI interesan
        // ("System", "Local", "Newest first", "Medium", "US") son cortos o llevan espacios.
        if s.count >= 16, !s.contains(" "), s.rangeOfCharacter(from: CharacterSet.alphanumerics) != nil {
            let hex = s.allSatisfy { $0.isHexDigit }
            let b64 = s.allSatisfy { $0.isLetter || $0.isNumber || "+/=-_".contains($0) }
            if hex || b64 { return true }
        }
        return false
    }

    private nonisolated static func tapar(_ s: String) -> String {
        s.isEmpty ? "(vacio)" : "(tapado, \(s.count) caracteres)"
    }

    /// Describe un valor sin volcarlo entero: lo que interesa es el TIPO y si es un interruptor.
    /// La clave se pasa para poder tapar el valor cuando parece un secreto.
    private nonisolated static func describe(_ v: Any, clave: String = "") -> (String, String) {
        if let b = v as? Bool, (v as? NSNumber)?.objCType.pointee == 0x63 {
            return ("bool", b ? "true" : "false")
        }
        switch v {
        case let n as NSNumber:
            let t = n.objCType.pointee
            if t == 0x63 || t == 0x42 { return ("bool", n.boolValue ? "true" : "false") }
            return ("num", "\(n)")
        case let s as String:
            if pareceSecreto(clave, s) { return ("str", tapar(s)) }
            return ("str", s.count > 48 ? String(s.prefix(48)) + "..." : s)
        case let d as Date:   return ("date", "\(d)")
        case let d as Data:   return ("data", "\(d.count)B")
        case let a as [Any]:  return ("array", "\(a.count) elementos")
        case let m as [String: Any]: return ("dict", "\(m.count) claves")
        default: return ("?", String(describing: type(of: v)))
        }
    }

    /// apps: pares (bundle id, ruta del contenedor) sacados del barrido.
    func mirar(_ apps: [(String, String)]) {
        guard !corriendo else { return }
        guard !apps.isEmpty else {
            estado = "Primero hay que correr el barrido: de ahi salen las apps y sus contenedores."
            return
        }
        corriendo = true
        progreso = 0
        estado = "Leyendo preferencias..."

        Task.detached(priority: .userInitiated) {
            let fm = FileManager.default
            var res: [AppPrefs] = []
            var total = 0, conInteruptores = 0

            for (i, par) in apps.enumerated() {
                if i % 10 == 0 {
                    let pct = Double(i) / Double(apps.count)
                    let hechas = i, n = apps.count
                    Task { @MainActor in
                        self.progreso = pct
                        self.estado = "App \(hechas) de \(n)"
                    }
                }
                let dir = par.1 + "/Library/Preferences"
                // Se concede JUSTO ANTES de leer. El barrido enseno que las extensiones de
                // sandbox no se conservan todas: al armar el informe al final, releer un
                // contenedor concedido al principio ya fallaba.
                guard wq_grant(dir) else { continue }
                guard let hijos = try? fm.contentsOfDirectory(atPath: dir) else { continue }
                var app = AppPrefs(id: par.0, ruta: par.1)
                for h in hijos.sorted() where h.hasSuffix(".plist") {
                    let f = dir + "/" + h
                    guard let d = fm.contents(atPath: f),
                          let pl = (try? PropertyListSerialization.propertyList(
                                from: d, options: [], format: nil)) as? [String: Any] else { continue }
                    var cs: [(String, String, String)] = []
                    for k in pl.keys.sorted() {
                        let (t, v) = Self.describe(pl[k]!, clave: k)
                        cs.append((k, t, v))
                        if t == "bool" { conInteruptores += 1 }
                    }
                    total += cs.count
                    app.ficheros.append(Fichero(id: h, bytes: d.count, claves: cs))
                }
                if !app.ficheros.isEmpty { res.append(app) }
            }
            res.sort { $0.id < $1.id }

            var txt = "PREFERENCIAS POR APP\n"
            txt += "\(res.count) apps con plists legibles, \(total) claves, \(conInteruptores) son interruptores\n"
            txt += "Lo lee SOLO la app duenya. Nada de esto se ha escrito.\n"
            txt += "Los valores que parecen secretos (contrasenyas, tokens, ids de cuenta, UUID)\n"
            txt += "salen TAPADOS: se dice que la clave existe y cuanto mide, no lo que vale.\n"
            txt += "Aun asi, mira el informe antes de ensenarselo a nadie.\n"
            for a in res {
                txt += "\n\(a.id)\n"
                for f in a.ficheros {
                    txt += "  \(f.id)  \(f.bytes)B  \(f.claves.count) claves\n"
                    for (k, t, v) in f.claves.prefix(40) {
                        txt += "      \(k) = \(v)   [\(t)]\n"
                    }
                    if f.claves.count > 40 { txt += "      ... y \(f.claves.count - 40) mas\n" }
                }
            }

            await MainActor.run { [txt, res, total, conInteruptores] in
                self.informe = txt
                self.corriendo = false
                self.progreso = 1
                self.estado = "\(res.count) apps, \(total) claves, \(conInteruptores) interruptores."
            }
        }
    }
}
