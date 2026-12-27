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

    init() { mirar() }

    private nonisolated static func concede() {
        _ = wq_grant(grupo)
        _ = wq_grant(carpeta)
    }

    /// Lee el fichero y cuenta que hay. No escribe.
    func mirar() {
        Self.concede()
        var st = stat()
        guard lstat(Self.ruta, &st) == 0, let d = FileManager.default.contents(atPath: Self.ruta) else {
            alcanzable = false
            estado = "No se llega al fichero. El kernel no concedio, o no existe."
            return
        }
        alcanzable = access(Self.ruta, W_OK) == 0
        let dic = (try? PropertyListSerialization.propertyList(from: d, options: [], format: nil))
                    as? [String: Any]
        puesto = (dic?[Self.clave] as? String) ?? ""
        estado = alcanzable
            ? "\(st.st_size) B, uid=\(st.st_uid), se puede escribir."
            : "\(st.st_size) B, uid=\(st.st_uid), SOLO LECTURA."
    }


}
