//
//  NotaBloqueo.swift
//  Pone un texto en la pantalla de bloqueo escribiendo UN fichero del sistema. SI ESCRIBE.
//
//  POR QUE ESTE Y NO OTRO. El barrido del aparato dio 23 ficheros escribibles dentro de
//  systemgroup.com.apple.configurationprofiles, y al abrirlos uno resulto ser esto:
//
//      SharedDeviceConfiguration.plist  (68 B, uid=501 gid=-2 rw-r--r--, ESCRIBIBLE)
//        LockScreenFootnote =
//
//  Sesenta y ocho bytes. Una sola clave. Ya existe, vacia. Es nuestra (uid 501). Y la nota al pie
//  de la pantalla de bloqueo es, normalmente, cosa de un perfil de configuracion con el aparato
//  SUPERVISADO, que este no lo esta: CloudConfigurationDetails.plist dice IsSupervised = 0.
//
//  POR QUE ES EL PRIMER SITIO SEGURO DONDE ESCRIBIR. El criterio no es "cual da mas" sino "cual,
//  si sale mal, sale mal de forma fea e inofensiva":
//    - Es un plist de una clave, no un formato binario sin documentar como la cache de iconos.
//    - No lleva tamanyos ni desplazamientos que puedan mentir y hacer que alguien lea fuera.
//    - Lo peor que puede pasar es que la nota no salga.
//    - Se deshace escribiendo la cadena vacia, que es justo como estaba.
//  Comparalo con la cache de iconos, que ademas resulto ser de root en modo 600 y ni se abre.
//
//  LA COPIA VA PRIMERO Y MANDA. Si no se puede guardar el original, NO SE ESCRIBE NADA. Esa regla
//  ya nos hizo falta en GestaltManager y no se repite el error de escribir sin vuelta atras.
//
//  Y SE CONSERVA EL FORMATO. El fichero es un plist BINARIO. Se vuelve a escribir en binario, no en
//  XML, porque cambiar el formato de un fichero que lee un proceso del sistema es cambiarlo mas de
//  lo que se pretende.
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

    nonisolated static var rutaCopia: String {
        (FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)
            .first?.path ?? NSTemporaryDirectory()) + "/nota-respaldo/SharedDeviceConfiguration.plist"
    }

    @Published private(set) var trabajando = false
    @Published private(set) var estado = ""
    @Published private(set) var puesto = ""          // lo que hay ahora en el aparato
    @Published private(set) var alcanzable = false
    @Published private(set) var hayCopia = false

    init() { mirar() }

    private nonisolated static func concede() {
        _ = wq_grant(grupo)
        _ = wq_grant(carpeta)
    }

    /// Lee el fichero y cuenta que hay. No escribe.
    func mirar() {
        Self.concede()
        hayCopia = FileManager.default.fileExists(atPath: Self.rutaCopia)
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

    /// Escribe el texto en la nota. Copia primero; si la copia falla, no escribe nada.
    func poner(_ texto: String) {
        guard !trabajando else { return }
        trabajando = true
        estado = "Escribiendo..."
        let quiero = String(texto.prefix(200))

        Task.detached(priority: .userInitiated) {
            let fm = FileManager.default
            Self.concede()

            guard let original = fm.contents(atPath: Self.ruta) else {
                await self.acabar("No se pudo leer el original. No se ha escrito nada.")
                return
            }

            // 1. La copia manda. Sin copia no se toca el fichero.
            if !fm.fileExists(atPath: Self.rutaCopia) {
                let dirCopia = (Self.rutaCopia as NSString).deletingLastPathComponent
                try? fm.createDirectory(atPath: dirCopia, withIntermediateDirectories: true)
                guard (try? original.write(to: URL(fileURLWithPath: Self.rutaCopia))) != nil else {
                    await self.acabar("SIN COPIA: no se pudo guardar el original. No se escribe nada.")
                    return
                }
            }

            // 2. Se conserva el formato del fichero, que es binario.
            var formato = PropertyListSerialization.PropertyListFormat.binary
            guard var dic = (try? PropertyListSerialization.propertyList(
                    from: original, options: [], format: &formato)) as? [String: Any] else {
                await self.acabar("El original no es un plist que se pueda leer. No se escribe nada.")
                return
            }
            dic[Self.clave] = quiero
            guard let nuevo = try? PropertyListSerialization.data(
                    fromPropertyList: dic, format: formato, options: 0) else {
                await self.acabar("No se pudo componer el plist. No se escribe nada.")
                return
            }

            // 3. Temporal + fsync + rename, en la MISMA carpeta. Nunca escritura en el sitio.
            let tmp = Self.ruta + ".iosp-tmp"
            unlink(tmp)
            guard fm.createFile(atPath: tmp, contents: nuevo),
                  let fh = FileHandle(forWritingAtPath: tmp) else {
                unlink(tmp)
                await self.acabar("No se pudo crear el temporal. El original sigue intacto.")
                return
            }
            try? fh.synchronize(); try? fh.close()
            guard rename(tmp, Self.ruta) == 0 else {
                let e = String(cString: strerror(errno))
                unlink(tmp)
                await self.acabar("El kernel no dejo cambiarlo: \(e). El original sigue intacto.")
                return
            }

            // 4. Se vuelve a leer. Si no coincide, se deshace en el acto.
            let leido = fm.contents(atPath: Self.ruta).flatMap {
                (try? PropertyListSerialization.propertyList(from: $0, options: [], format: nil))
                    as? [String: Any]
            }?[Self.clave] as? String
            if leido != quiero {
                try? original.write(to: URL(fileURLWithPath: Self.ruta))
                await self.acabar("Se escribio pero al releer no coincide. Deshecho.")
                return
            }
            await self.acabar("Puesto. Hace falta BLOQUEAR Y DESBLOQUEAR la pantalla, o reiniciar.")
        }
    }

    /// Devuelve el fichero a como estaba, byte a byte.
    func quitar() {
        guard !trabajando else { return }
        trabajando = true
        estado = "Deshaciendo..."
        Task.detached(priority: .userInitiated) {
            let fm = FileManager.default
            Self.concede()
            guard let copia = fm.contents(atPath: Self.rutaCopia) else {
                await self.acabar("No hay copia guardada. No se toca nada.")
                return
            }
            let tmp = Self.ruta + ".iosp-rst"
            unlink(tmp)
            guard fm.createFile(atPath: tmp, contents: copia),
                  let fh = FileHandle(forWritingAtPath: tmp) else {
                unlink(tmp); await self.acabar("No se pudo crear el temporal."); return
            }
            try? fh.synchronize(); try? fh.close()
            guard rename(tmp, Self.ruta) == 0 else {
                let e = String(cString: strerror(errno))
                unlink(tmp); await self.acabar("No se pudo devolver: \(e)"); return
            }
            await self.acabar("Devuelto a como estaba.")
        }
    }

    private func acabar(_ msg: String) {
        trabajando = false
        estado = msg
        mirar()
    }
}
