//
//  NotaBloqueo.swift
//  SOLO LEE. Aqui hubo un escritor y se quito. Dejo escrito por que, porque el error fue mio.
//
//  LO QUE ENCONTRE. El barrido abrio los 23 ficheros escribibles de configurationprofiles y uno
//  era SharedDeviceConfiguration.plist: 68 bytes, uid=501, escribible, con una sola clave dentro,
//  LockScreenFootnote, vacia. Parecia el sitio perfecto para la primera escritura: un plist de una
//  clave, sin tamanyos ni desplazamientos que puedan mentir, y lo peor que podia pasar era que la
//  nota no saliera. Escribi el escritor y lo mande.
//
//  POR QUE ESTABA MAL. La investigacion que corria en paralelo devolvio dos cosas que lo tumban:
//
//  1. EL PREMIO ES CASI SEGURO CERO. La carga LockScreenMessage, que es la que pone ese texto,
//     dice en la propia ficha de Apple "Requires supervision: iOS". Este aparato NO esta
//     supervisado: su CloudConfigurationDetails.plist dice IsSupervised = 0. Escribir la clave no
//     convierte al aparato en supervisado, asi que lo mas probable es que el texto no salga nunca.
//
//  2. EL PRECIO NO ES CERO, Y NO SE PAGA EN LA MISMA MONEDA. leminlimez, autor de Nugget, avisa
//     por escrito sobre ESTE FICHERO que al restaurarlo "you could get the device stuck on a
//     bugged setup screen" y que "this may mess with existing configuration profiles". Atascado en
//     el Asistente de Configuracion es un telefono sin Ajustes. En un iPhone14,3 sin ordenador y
//     fuera de la lista de restauracion por aire de Apple (support.apple.com/121133 empieza en el
//     15 Pro), de ahi no se sale guardando los datos.
//
//  EL FALLO DE RAZONAMIENTO, QUE ES LO QUE IMPORTA. Juzgue el riesgo por la FORMA del fichero
//  (68 bytes, una clave, que podria salir mal) en vez de por QUIEN LO LEE. Lo lee profiled, y lo
//  lee el Asistente de Configuracion. El tamanyo de un fichero no dice nada del radio de lo que
//  depende de el. Un plist de una clave que lee el arranque es mas peligroso que uno de 800 KB
//  que nadie mira.
//
//  QUE QUEDA. Leer. Saber que hay puesto y si se alcanza es informacion real y no cuesta nada.
//  La escritura vuelve el dia que haya una fuente que diga que SpringBoard pinta esa nota en un
//  aparato sin supervisar, y no antes.
//

import SwiftUI
import Foundation
import Darwin

@MainActor
final class NotaBloqueo: ObservableObject {

    static let grupo =
        "/var/containers/Shared/SystemGroup/systemgroup.com.apple.configurationprofiles"
    static let carpeta = grupo + "/Library/ConfigurationProfiles"
    static let ruta = carpeta + "/SharedDeviceConfiguration.plist"
    static let clave = "LockScreenFootnote"

    @Published private(set) var estado = ""
    @Published private(set) var puesto = ""          // lo que hay ahora en el aparato
    @Published private(set) var alcanzable = false

    /// VACIO A PROPOSITO. Aqui habia `init() { mirar() }`, y eso resulto ser el problema.
    ///
    /// El init de un @StateObject lo ejecuta SwiftUI al instalar la vista, en el hilo
    /// principal, o sea justo al tocar la pestana. Y mirar() empezaba por concede(), que son
    /// dos wq_grant: cada uno con createDirectory, flock, renameatx_np, symlinkat y una ida y
    /// vuelta por XPC a containermanagerd. Con el contenedor frio de una instalacion nueva eso
    /// tarda, y un hilo principal parado demasiado tiempo lo mata el vigilante de iOS con
    /// SIGKILL, que no se puede capturar.
    ///
    /// Encaja con lo que dijo el rastro: se escribio "=== arranque ===" y NADA mas. Ni
    /// "body: entra", ni ninguna linea "MUERE POR". Si hubiera sido un fallo del codigo, uno
    /// de los seis manejadores habria escrito. El silencio es la prueba: lo mato el sistema.
    ///
    /// Y explica por que una build iba y la siguiente no sin haber tocado este fichero: contra
    /// un vigilante no hay determinismo, solo un reloj que unas veces se pasa y otras no.
    init() {}

    private nonisolated static func concede() {
        _ = wq_grant(grupo)
        _ = wq_grant(carpeta)
    }

    /// Lee el fichero y cuenta que hay. No escribe. Todo lo que bloquea (la concesion y la
    /// lectura) corre FUERA del hilo principal; aqui solo se publica el resultado.
    func mirar() async {
        let ruta = Self.ruta, clave = Self.clave
        Rastro.pon("NotaBloqueo.mirar: empieza (wq_grant fuera del principal)")
        let r = await Task.detached(priority: .userInitiated) { () -> (Bool, String, String) in
            Self.concede()
            var st = stat()
            guard lstat(ruta, &st) == 0,
                  let d = FileManager.default.contents(atPath: ruta) else {
                return (false, "No se llega al fichero. El kernel no concedio, o no existe.", "")
            }
            let w = access(ruta, W_OK) == 0
            let dic = (try? PropertyListSerialization.propertyList(from: d, options: [],
                                                                   format: nil)) as? [String: Any]
            let e = w
                ? "\(st.st_size) B, uid=\(st.st_uid), se puede escribir."
                : "\(st.st_size) B, uid=\(st.st_uid), SOLO LECTURA."
            return (w, e, (dic?[clave] as? String) ?? "")
        }.value
        Rastro.pon("NotaBloqueo.mirar: termina")
        alcanzable = r.0
        estado = r.1
        puesto = r.2
    }


}
