//
//  GlobalPrefsManager.swift
//  Tweaks reales sobre el dominio global del usuario.
//
//  Escribe en /private/var/mobile/Library/Preferences/.GlobalPreferences.plist, que SpringBoard
//  lee y que pertenece al usuario mobile. No hace falta kernel ni inyeccion: solo la fuga de
//  sandbox que la app ya usa.
//
//  SEMANTICA, que no es la obvia: una clave presente y a true esta activada; una clave AUSENTE
//  esta desactivada. Para apagar un tweak se BORRA la clave, no se pone a false.
//
//  PROTECCIONES. Escribir aqui toca un fichero vivo del sistema en un aparato de uso diario, asi
//  que:
//   - El respaldo es POR CLAVE, no del fichero entero. Restaurar un fichero entero pisaria los
//     ajustes que el usuario haya cambiado entre medias por otras vias.
//   - El respaldo vive junto al fichero objetivo, dentro del arbol del sistema, para que
//     sobreviva a que se borre y reinstale la app.
//   - Despues de cada escritura se RELEE y se comparan las claves tocadas. Si una no cuadra, se
//     dice y no se sigue.
//   - Solo se tocan las claves de este catalogo. Nunca se borra una clave que no pusimos.
//

import Foundation
import Darwin

enum GPValor: Equatable {
    case booleano
    case formatoHora   // AppleICUTimeFormatStrings = {"1": "HH:mm:ss"}

    var objeto: Any {
        switch self {
        case .booleano:    return true
        case .formatoHora: return ["1": "HH:mm:ss"]
        }
    }
}

struct GPTweak: Identifiable, Equatable {
    let id: String          // la clave literal del plist
    let titulo: String
    let detalle: String
    let valor: GPValor
    var grupo: String
}

struct GPEstado: Identifiable, Equatable {
    let tweak: GPTweak
    var activo: Bool        // como esta AHORA en el fichero
    var deseado: Bool       // como lo quiere el usuario
    var id: String { tweak.id }
    var cambiado: Bool { activo != deseado }
}

@MainActor
final class GlobalPrefsManager: ObservableObject {

    static let rutaPlist = "/private/var/mobile/Library/Preferences/.GlobalPreferences.plist"
    static let rutaDir   = "/private/var/mobile/Library/Preferences"
    /// Junto al objetivo, no en el contenedor de la app: asi sobrevive a reinstalarla.
    static let rutaRespaldo = "/private/var/mobile/Library/Preferences/.iosp-gp-backup.plist"

    /// Catalogo. Las claves salen del enum GPKey de Erosion, que es codigo que funciona hoy.
    /// Se dejan FUERA a proposito: SBSuppressDynamicIslandCompletely y
    /// SBShowAuthenticationEngineeringUI, marcadas como internal-only y por tanto inertes en un
    /// aparato de tienda; y todo el grupo Solarium, que su autor documenta como de iOS 26.
    static let catalogo: [GPTweak] = [
        GPTweak(id: "SBNeverBreadcrumb", titulo: "Sin migaja de vuelta",
                detalle: "Quita el 'volver a...' de la esquina de la barra de estado.",
                valor: .booleano, grupo: "Pantalla de inicio"),
        GPTweak(id: "SBDisableParallax", titulo: "Sin parallax",
                detalle: "Los iconos y el fondo dejan de moverse con el giroscopio.",
                valor: .booleano, grupo: "Pantalla de inicio"),
        GPTweak(id: "SBDisableIconFlyInAnimation", titulo: "Sin animacion de entrada",
                detalle: "Los iconos aparecen de golpe al desbloquear, sin volar.",
                valor: .booleano, grupo: "Pantalla de inicio"),
        GPTweak(id: "SBDisableClockIconSecondsHand", titulo: "Segundero del reloj quieto",
                detalle: "Congela el segundero del icono de la app Reloj.",
                valor: .booleano, grupo: "Pantalla de inicio"),

        GPTweak(id: "SBShowRSSI", titulo: "Senal en numero",
                detalle: "Cambia las barras de cobertura por el valor RSSI.",
                valor: .booleano, grupo: "Barra de estado"),
        GPTweak(id: "UIStatusBarShowBuildVersion", titulo: "Build en la barra",
                detalle: "Pone el numero de build en lugar del reloj.",
                valor: .booleano, grupo: "Barra de estado"),
        GPTweak(id: "AppleICUTimeFormatStrings", titulo: "Reloj con segundos",
                detalle: "El reloj del sistema pasa a HH:mm:ss.",
                valor: .formatoHora, grupo: "Barra de estado"),

        GPTweak(id: "SBDisableAutoDim", titulo: "Sin atenuado automatico",
                detalle: "La pantalla no se atenua sola antes de bloquearse.",
                valor: .booleano, grupo: "Bloqueo"),
        GPTweak(id: "SBDontDimOrLockOnAC", titulo: "Despierto mientras carga",
                detalle: "Ni atenua ni bloquea mientras esta enchufado.",
                valor: .booleano, grupo: "Bloqueo"),
        GPTweak(id: "SBDontLockAfterCrash", titulo: "No bloquear tras fallo",
                detalle: "Evita el bloqueo despues de un reinicio por fallo.",
                valor: .booleano, grupo: "Bloqueo"),

        GPTweak(id: "SBHideLowPowerAlerts", titulo: "Sin avisos de bateria",
                detalle: "No salen los avisos de bateria baja al 20% y al 10%.",
                valor: .booleano, grupo: "Sistema"),
        GPTweak(id: "MetalForceHudEnabled", titulo: "HUD de Metal",
                detalle: "Muestra el medidor de rendimiento de Metal sobre las apps.",
                valor: .booleano, grupo: "Sistema"),
    ]

    @Published private(set) var estados: [GPEstado] = []
    @Published private(set) var alcanzable = false
    @Published private(set) var cargando = false
    @Published private(set) var aplicando = false
    @Published private(set) var mensaje = ""
    @Published private(set) var hayRespaldo = false

    var pendientes: Int { estados.filter(\.cambiado).count }

    // MARK: - Lectura

    func cargar() {
        guard !cargando else { return }
        guard wq_app_group() != nil else {
            mensaje = "Sin contenedor de App Group: la fuga no puede operar."
            alcanzable = false
            return
        }
        cargando = true
        mensaje = ""

        Task.detached(priority: .userInitiated) {
            let concedido = wq_grant(Self.rutaDir)
            let actual = concedido ? Self.leerPlist(Self.rutaPlist) : nil
            let respaldo = concedido ? Self.leerPlist(Self.rutaRespaldo) : nil

            let nuevos: [GPEstado] = Self.catalogo.map { t in
                let puesto = Self.estaActivo(actual, t)
                return GPEstado(tweak: t, activo: puesto, deseado: puesto)
            }

            await MainActor.run {
                self.cargando = false
                self.alcanzable = concedido && actual != nil
                self.estados = nuevos
                self.hayRespaldo = (respaldo?.isEmpty == false)
                if !concedido {
                    self.mensaje = "El token no cubre \(Self.rutaDir)."
                } else if actual == nil {
                    self.mensaje = "No se pudo leer \(Self.rutaPlist)."
                } else {
                    let n = nuevos.filter(\.activo).count
                    self.mensaje = "Leido. \(n) de \(nuevos.count) activos ahora mismo."
                }
            }
        }
    }

    func alternar(_ id: String) {
        guard let i = estados.firstIndex(where: { $0.id == id }) else { return }
        estados[i].deseado.toggle()
    }

    func descartar() {
        for i in estados.indices { estados[i].deseado = estados[i].activo }
    }

    // MARK: - Escritura

    func aplicar() {
        guard !aplicando, pendientes > 0 else { return }
        aplicando = true
        let cambios = estados.filter(\.cambiado)
        mensaje = "Aplicando \(cambios.count)..."

        Task.detached(priority: .userInitiated) {
            let r = Self.escribir(cambios: cambios)
            await MainActor.run {
                self.aplicando = false
                self.mensaje = r.texto
                if r.ok { self.cargar() }
            }
        }
    }

    /// Deja cada clave del catalogo como estaba antes de que la app la tocara.
    func revertirTodo() {
        guard !aplicando else { return }
        aplicando = true
        mensaje = "Revirtiendo..."

        Task.detached(priority: .userInitiated) {
            let r = Self.revertir()
            await MainActor.run {
                self.aplicando = false
                self.mensaje = r.texto
                if r.ok { self.cargar() }
            }
        }
    }

    // MARK: - Trabajo de fichero

    private nonisolated static func leerPlist(_ ruta: String) -> [String: Any]? {
        guard let d = FileManager.default.contents(atPath: ruta) else { return nil }
        return (try? PropertyListSerialization.propertyList(
            from: d, options: [], format: nil)) as? [String: Any]
    }

    private nonisolated static func estaActivo(_ dic: [String: Any]?, _ t: GPTweak) -> Bool {
        guard let v = dic?[t.id] else { return false }
        switch t.valor {
        case .booleano:    return (v as? Bool) == true
        case .formatoHora: return (v as? [String: Any])?["1"] != nil
        }
    }

    /// Escritura con relectura obligatoria. Intenta tmp+rename; si el sandbox no lo cubre, cae a
    /// truncar y escribir, que es lo que hacen Facet y Erosion, y verifica igual.
    private nonisolated static func escribirPlist(_ dic: [String: Any], _ ruta: String) -> Bool {
        guard let datos = try? PropertyListSerialization.data(
            fromPropertyList: dic, format: .xml, options: 0) else { return false }

        let tmp = ruta + ".iosp-tmp"
        if FileManager.default.createFile(atPath: tmp, contents: nil),
           let h = FileHandle(forWritingAtPath: tmp) {
            try? h.write(contentsOf: datos)
            fsync(h.fileDescriptor)
            try? h.close()
            if rename(tmp, ruta) == 0 { return true }
        }
        unlink(tmp)

        let fd = open(ruta, O_WRONLY | O_TRUNC)
        guard fd >= 0 else { return false }
        let escrito = datos.withUnsafeBytes { write(fd, $0.baseAddress, datos.count) }
        fsync(fd)
        close(fd)
        return escrito == datos.count
    }

    private nonisolated static func escribir(cambios: [GPEstado]) -> (ok: Bool, texto: String) {
        guard wq_grant(rutaDir) else { return (false, "El token no cubre el directorio.") }
        guard var dic = leerPlist(rutaPlist) else { return (false, "No se pudo leer el plist.") }

        // Respaldo por clave. Array vacio = la clave no existia. Un elemento = su valor exacto.
        var respaldo = leerPlist(rutaRespaldo) ?? [:]
        for c in cambios where respaldo[c.tweak.id] == nil {
            respaldo[c.tweak.id] = dic[c.tweak.id].map { [$0] } ?? []
        }
        guard escribirPlist(respaldo, rutaRespaldo) else {
            return (false, "No se pudo guardar el respaldo. No se escribe nada.")
        }

        for c in cambios {
            if c.deseado { dic[c.tweak.id] = c.tweak.valor.objeto }
            else { dic.removeValue(forKey: c.tweak.id) }
        }
        guard escribirPlist(dic, rutaPlist) else { return (false, "Fallo la escritura del plist.") }

        // Relectura obligatoria: comprobar clave a clave que quedo como se pidio.
        guard let releido = leerPlist(rutaPlist) else {
            return (false, "Escrito pero NO se pudo releer para verificar.")
        }
        var malas: [String] = []
        for c in cambios where estaActivo(releido, c.tweak) != c.deseado {
            malas.append(c.tweak.id)
        }
        if !malas.isEmpty {
            return (false, "Verificacion fallida en: \(malas.joined(separator: ", ")).")
        }
        return (true, "\(cambios.count) aplicados y verificados. Haz respring para verlos.")
    }

    private nonisolated static func revertir() -> (ok: Bool, texto: String) {
        guard wq_grant(rutaDir) else { return (false, "El token no cubre el directorio.") }
        guard let respaldo = leerPlist(rutaRespaldo), !respaldo.isEmpty else {
            return (false, "No hay respaldo: la app no ha tocado ninguna clave todavia.")
        }
        guard var dic = leerPlist(rutaPlist) else { return (false, "No se pudo leer el plist.") }

        // Solo claves del catalogo: nunca se toca nada que no pusieramos nosotros.
        let mias = Set(catalogo.map(\.id))
        var n = 0
        for (k, v) in respaldo where mias.contains(k) {
            if let arr = v as? [Any], let antes = arr.first { dic[k] = antes }
            else { dic.removeValue(forKey: k) }
            n += 1
        }
        guard escribirPlist(dic, rutaPlist) else { return (false, "Fallo la escritura al revertir.") }
        unlink(rutaRespaldo)
        return (true, "\(n) claves devueltas a su estado anterior. Haz respring.")
    }
}
