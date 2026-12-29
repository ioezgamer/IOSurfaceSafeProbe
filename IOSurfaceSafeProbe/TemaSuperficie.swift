//
//  TemaSuperficie.swift
//  Tematiza CUALQUIER superficie que encuentre el buscador, no una lista fija de cuatro.
//
//  POR QUE ASI. El buscador encontro en este aparato, entre otras: la esfera del reloj que lleva
//  emparejado (720x1340, con los digitos sueltos de hora, pulso y pasos), 174 fondos de pantalla
//  de WhatsApp, 164 emoji nombrados por codigo Unicode, 99 iconos de webs y 205 LUT de filtros
//  de camara. Escribir un tweak a medida para cada una seria empezar de cero cada vez; y manana
//  el buscador encontrara otra cosa.
//
//  Asi que esto es uno solo que vale para todas: coge los ficheros de una carpeta, les pinta
//  encima la imagen elegida respetando el formato y las medidas de cada original, y guarda copia
//  de todo para poder volver.
//
//  LA MAQUINARIA DE SEGURIDAD ES LA MISMA que ya funciona en el teclado y en la imagen de
//  lanzamiento, y no se relaja en ningun punto:
//    - Copia byte a byte ANTES de tocar nada.
//    - Ningun fichero se escribe si no existe su copia.
//    - Escritura a un temporal del mismo directorio y rename encima, nunca truncar y escribir.
//    - Relectura y comparacion; si lo que quedo en disco no es lo que se quiso escribir, se
//      devuelve la copia en el acto.
//    - El permiso de sandbox se pide justo antes de cada tanda, porque la tabla es un LRU de 192
//      y el propio buscador la vacia al recorrer los 371 contenedores.
//
//  Y una regla que no se salta: las carpetas clasificadas como datos del usuario (sus fotos, sus
//  documentos) NO se dejan elegir. Pintar encima de 1854 fotos suyas seria destruirlas.
//

import SwiftUI
import UIKit
import Foundation
import Darwin

@MainActor
final class TemaSuperficie: ObservableObject {

    @Published private(set) var trabajando = false
    @Published private(set) var mensaje = ""

    private var respaldoBase: String {
        (FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)
            .first?.path ?? NSTemporaryDirectory()) + "/superficie-respaldo"
    }

    /// Huella de la ruta ENTERA. Antes la carpeta se nombraba con String(clave.suffix(180)), y
    /// suffix tira los caracteres de DELANTE: los primeros 76 son
    /// /var/mobile/Containers/Data/Application/<UUID>, que es lo UNICO que distingue un
    /// contenedor de otro. En cuanto la parte relativa pasaba de 104 caracteres, dos superficies
    /// de apps distintas con el mismo arbol relativo compartian carpeta de copia, y entonces la
    /// de la segunda se daba por hecha (no se copiaba su original) y al devolver se le metian
    /// dentro los bytes de la primera.
    private nonisolated static func huella(_ s: String) -> String {
        var h: UInt64 = 0xcbf29ce484222325              // FNV-1a, estable entre arranques
        for b in Array(s.utf8) {
            h = (h ^ UInt64(b)) &* 0x100000001b3
        }
        return String(h, radix: 16)
    }

    private func dirCopia(_ s: BuscadorSuperficies.Superficie) -> String {
        // La huella distingue; la cola legible es solo para poder mirar la carpeta y entenderla.
        let cola = s.id.replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: " ", with: "-")
        return respaldoBase + "/" + Self.huella(s.id) + "-" + String(cola.suffix(60))
    }

    /// Dentro de cada carpeta de copia se apunta de QUE superficie es. Sin esto, una carpeta de
    /// respaldo no sabe a donde pertenece y nada impide usarla con otra.
    private func fichaDe(_ dir: String) -> String { dir + "/_de-donde-salio.txt" }

    private func respaldoEsDe(_ dir: String, _ s: BuscadorSuperficies.Superficie) -> Bool {
        guard let d = try? String(contentsOfFile: fichaDe(dir), encoding: .utf8) else { return false }
        return d.trimmingCharacters(in: .whitespacesAndNewlines) == s.id
    }

    /// Un respaldo cuenta solo si existe, es de ESTA superficie y tiene algo dentro. Antes bastaba
    /// con que el directorio existiera, y se crea antes de copiar nada: en cualquier carpeta cuyos
    /// ficheros no se sepan medir quedaba creado y vacio, y el boton "Devolver los originales"
    /// aparecia prometiendo una vuelta que no tenia con que.
    func tieneRespaldo(_ s: BuscadorSuperficies.Superficie) -> Bool {
        let d = dirCopia(s)
        guard respaldoEsDe(d, s),
              let hijos = try? FileManager.default.contentsOfDirectory(atPath: d) else { return false }
        return hijos.contains { $0 != "_de-donde-salio.txt" }
    }

    /// Medidas de un PNG o de un JPEG. Hace falta porque cada fichero de la carpeta puede tener
    /// las suyas: en la esfera del reloj conviven imagenes de 720x1340 con digitos de 7x10.
    private nonisolated static func medidas(_ d: Data) -> (Int, Int)? {
        guard d.count > 24 else { return nil }
        func be32(_ o: Int) -> Int {
            guard o + 4 <= d.count else { return -1 }
            return d.withUnsafeBytes {
                Int(UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: o, as: UInt32.self)))
            }
        }
        func valido(_ w: Int, _ h: Int) -> (Int, Int)? {
            (w > 0 && h > 0 && w < 20000 && h < 20000) ? (w, h) : nil
        }

        // PNG. Se comprueba la firma ENTERA (8 bytes), no dos, y se RECORREN los trozos hasta dar
        // con IHDR en vez de darlo por sentado en el desplazamiento 16: los PNG que Xcode procesa
        // para iOS llevan delante un trozo CgBI, y entonces en el 16 hay basura que pasaba por
        // medidas. Lo mismo valdria para cualquier PNG con un trozo antes del cabecero.
        if Array(d.prefix(8)) == [137, 80, 78, 71, 13, 10, 26, 10] {
            var i = 8
            while i + 8 <= d.count {
                let largo = be32(i)
                guard largo >= 0, largo < d.count else { return nil }
                let tipo = [UInt8](d[(i + 4)..<min(i + 8, d.count)])
                if tipo == [73, 72, 68, 82] {                 // "IHDR"
                    return valido(be32(i + 8), be32(i + 12))
                }
                i += 12 + largo                               // largo + tipo + cuerpo + CRC
            }
            return nil
        }

        // JPEG. El paseo de marcadores tiene que saltarse los que NO llevan cuerpo, porque de lo
        // contrario lee como longitud lo que son datos y se desincroniza: un 0xFF de relleno (la
        // norma permite ponerlos antes de un marcador), TEM (0x01), los de reinicio (D0-D7), SOI
        // y EOI. Con uno solo de esos por delante del SOF las medidas salian disparatadas.
        if d[0] == 0xFF, d[1] == 0xD8 {
            var i = 2
            let n = d.count
            while i + 1 < n {
                guard d[i] == 0xFF else { i += 1; continue }
                let m = d[i + 1]
                if m == 0xFF { i += 1; continue }                       // relleno
                if m == 0x01 || (m >= 0xD0 && m <= 0xD9) { i += 2; continue }  // sin cuerpo
                if m == 0xDA { return nil }                             // empiezan los datos
                // SOF0..SOF15, menos los que no son SOF (DHT C4, JPG C8, DAC CC).
                if m >= 0xC0, m <= 0xCF, m != 0xC4, m != 0xC8, m != 0xCC {
                    guard i + 8 < n else { return nil }
                    return valido(Int(d[i + 7]) << 8 | Int(d[i + 8]),
                                  Int(d[i + 5]) << 8 | Int(d[i + 6]))
                }
                guard i + 3 < n else { return nil }
                let largo = Int(d[i + 2]) << 8 | Int(d[i + 3])
                guard largo > 1 else { return nil }
                i += 2 + largo
            }
        }
        return nil
    }

    /// Compone la imagen al tamano pedido, llenando o encajando, y la devuelve en el MISMO
    /// formato que el original: un PNG donde habia PNG y un JPEG donde habia JPEG. Escribir un
    /// PNG donde la app espera un JPEG es la forma mas facil de que no lo dibuje.
    private nonisolated static func componer(_ foto: UIImage, w: Int, h: Int,
                                             encajar: Bool, jpeg: Bool) -> Data? {
        guard w > 0, h > 0, w * h <= 50_000_000 else { return nil }
        let r = CGRect(x: 0, y: 0, width: w, height: h)
        let fmt = UIGraphicsImageRendererFormat.default()
        fmt.scale = 1
        fmt.opaque = jpeg                 // un JPEG no tiene transparencia
        // Estos dos guard salian desde DENTRO del renderer, que ya habia creado el lienzo. Una
        // foto ilegible no devolvia nil: devolvia un lienzo vacio, o sea un JPEG NEGRO, y se
        // escribia encima del original igual que si fuera bueno. Un fallo de lectura no puede
        // acabar en pintura, asi que ahora se comprueba ANTES y no se compone nada.
        guard let cg = foto.cgImage, cg.width > 0, cg.height > 0 else { return nil }
        let fw = CGFloat(cg.width), fh = CGFloat(cg.height)
        let img = UIGraphicsImageRenderer(size: r.size, format: fmt).image { ctx in
            if !jpeg { UIColor.clear.setFill() } else { UIColor.black.setFill() }
            ctx.fill(r)
            let e = encajar ? min(r.width / fw, r.height / fh) : max(r.width / fw, r.height / fh)
            let dw = fw * e, dh = fh * e
            let dst = CGRect(x: r.midX - dw / 2, y: r.midY - dh / 2, width: dw, height: dh)
            let c = ctx.cgContext
            c.saveGState()
            c.translateBy(x: 0, y: r.height)
            c.scaleBy(x: 1, y: -1)
            c.draw(cg, in: CGRect(x: dst.minX, y: r.height - dst.maxY,
                                  width: dst.width, height: dst.height))
            c.restoreGState()
        }
        return jpeg ? img.jpegData(compressionQuality: 0.9) : img.pngData()
    }

    /// Pinta la foto sobre todos los ficheros de la superficie.
    func aplicar(_ s: BuscadorSuperficies.Superficie, foto: UIImage, encajar: Bool) {
        guard !trabajando else { return }
        guard s.clase.seDejaTocar else {
            mensaje = "Esa carpeta esta clasificada como \(s.clase.etiqueta). No se toca."
            return
        }
        guard s.escribible else {
            mensaje = "Esa carpeta es de solo lectura."
            return
        }
        trabajando = true
        let fm = FileManager.default
        let dir = dirCopia(s)

        Task { @MainActor in
            defer { trabajando = false }
            // El permiso se pide AHORA: el buscador recorre 371 contenedores y la tabla de
            // concesiones es un LRU de 192, asi que la del escaneo puede estar ya expulsada.
            guard wq_grant(s.id) else {
                mensaje = "El permiso de sandbox para esa carpeta ya no esta. Vuelve a buscar."
                return
            }
            guard (try? fm.createDirectory(atPath: dir, withIntermediateDirectories: true)) != nil,
                  let hijos = try? fm.contentsOfDirectory(atPath: s.id) else {
                mensaje = "No se pudo preparar la copia. No se ha tocado nada."
                return
            }

            // Si ya hay una carpeta de respaldo, tiene que ser de ESTA superficie. Si no lo es,
            // es una colision y se para: reutilizarla haria pasar los originales de otra por los
            // de esta.
            if fm.fileExists(atPath: fichaDe(dir)), !respaldoEsDe(dir, s) {
                mensaje = "La carpeta de respaldo no es de esta superficie. No se toca nada."
                return
            }
            try? s.id.write(toFile: fichaDe(dir), atomically: true, encoding: .utf8)

            // PRIMERA PASADA: copiar. Nada se escribe hasta que esto termine entero.
            var utiles: [(ruta: String, copia: String, w: Int, h: Int, jpeg: Bool)] = []
            // Se dejan fuera los ocultos (el buscador los salta con skipsHiddenFiles, asi que
            // tematizarlos seria pintar sobre lo que no se conto ni se enseno) y los temporales
            // propios, para que un .iosp-tmp huerfano de un intento anterior no se tome por un
            // original y acabe siendo el "respaldo".
            let candidatos = hijos.sorted().filter {
                !$0.hasPrefix(".") && !$0.hasSuffix(".iosp-tmp") && !$0.hasSuffix(".iosp-rst")
            }
            for (i, hijo) in candidatos.enumerated() {
                if i % 25 == 0 {
                    mensaje = "Copiando originales: \(i) de \(candidatos.count)..."
                    try? await Task.sleep(nanoseconds: 1_000_000)
                    // La concesion de sandbox se renueva: la tabla es un LRU de 192 y entre dos
                    // tandas puede haber corrido otra cosa que la expulse.
                    _ = wq_grant(s.id)
                }
                let ruta = s.id + "/" + hijo
                // lstat y no fileExists: fileExists SIGUE el enlace simbolico, asi que un enlace
                // pasaba el filtro, se copiaba el contenido del destino y el rename sustituia el
                // enlace por un fichero suelto. Eso no lo deshace ninguna restauracion.
                var st = stat()
                guard lstat(ruta, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG else { continue }
                guard let d = fm.contents(atPath: ruta), !d.isEmpty,
                      let (w, h) = Self.medidas(d) else { continue }
                let jpeg = d.count > 1 && d[0] == 0xFF && d[1] == 0xD8
                // El nombre de la copia es el del original, SIN transformar. Antes se cambiaba
                // "/" por "__", que sobre un nombre de entrada de directorio no hace nada porque
                // nunca lleva "/", y la vuelta aplicaba la inversa igualmente: todo fichero cuyo
                // nombre ya contenia "__" se devolvia a una ruta que no existe. En este aparato
                // los hay a cientos (FBImageDownloader-..., FBIconCacheKey-...).
                let copia = dir + "/" + hijo
                if !fm.fileExists(atPath: copia) {
                    guard (try? (d as NSData).write(toFile: copia, options: .atomic)) != nil else {
                        mensaje = "No se pudo copiar \(hijo). No se ha tocado NADA."
                        return
                    }
                }
                utiles.append((ruta, copia, w, h, jpeg))
            }
            guard !utiles.isEmpty else {
                mensaje = "Ninguna imagen con medidas legibles. No se toca nada."
                return
            }

            // SEGUNDA PASADA: escribir, solo sobre lo que tiene copia.
            var hechas = 0
            var fallos: [String] = []
            for (i, u) in utiles.enumerated() {
                if i % 10 == 0 {
                    mensaje = "Pintando: \(i) de \(utiles.count)..."
                    try? await Task.sleep(nanoseconds: 1_000_000)
                    _ = wq_grant(s.id)
                }
                guard fm.fileExists(atPath: u.copia) else {
                    fallos.append((u.ruta as NSString).lastPathComponent); continue
                }
                // Se comprueba que lo compuesto es de verdad del formato que toca antes de que
                // toque el disco. componer() puede devolver datos cortos o de otro tipo, y sin
                // esto se escribian igual: la relectura de mas abajo compara con lo escrito, no
                // con el original, asi que habria dado por buena una imagen rota.
                guard let nueva = Self.componer(foto, w: u.w, h: u.h,
                                                encajar: encajar, jpeg: u.jpeg),
                      nueva.count > 64,
                      Self.medidas(nueva) != nil else {
                    fallos.append((u.ruta as NSString).lastPathComponent); continue
                }
                let tmp = u.ruta + ".iosp-tmp"
                try? fm.removeItem(atPath: tmp)
                guard fm.createFile(atPath: tmp, contents: nil),
                      let th = FileHandle(forWritingAtPath: tmp) else {
                    try? fm.removeItem(atPath: tmp)
                    fallos.append((u.ruta as NSString).lastPathComponent); continue
                }
                do {
                    try th.write(contentsOf: nueva)
                    fsync(th.fileDescriptor)
                    try th.close()
                } catch {
                    try? th.close(); try? fm.removeItem(atPath: tmp)
                    fallos.append((u.ruta as NSString).lastPathComponent); continue
                }
                guard rename(tmp, u.ruta) == 0 else {
                    try? fm.removeItem(atPath: tmp)
                    fallos.append((u.ruta as NSString).lastPathComponent); continue
                }
                // Relectura: si lo que quedo no es lo que se escribio, vuelve la copia YA.
                guard let comp = fm.contents(atPath: u.ruta), comp == nueva else {
                    if let c = fm.contents(atPath: u.copia) {
                        try? (c as NSData).write(toFile: u.ruta, options: .atomic)
                    }
                    fallos.append((u.ruta as NSString).lastPathComponent); continue
                }
                hechas += 1
            }

            if hechas == 0 {
                mensaje = "No se cambio ninguna imagen. \(fallos.count) fallaron. La copia se conserva."
            } else if fallos.isEmpty {
                mensaje = "\(hechas) imagenes cambiadas. Abre la app para verlo. Devolver las restaura byte a byte."
            } else {
                mensaje = "\(hechas) cambiadas, \(fallos.count) sin tocar. Ninguna quedo a medias."
            }
        }
    }

    /// Devuelve la superficie a su contenido original.
    func restaurar(_ s: BuscadorSuperficies.Superficie) {
        guard !trabajando else { return }
        let fm = FileManager.default
        let dir = dirCopia(s)
        // La copia tiene que ser de ESTA superficie. Sin esta comprobacion, una carpeta de
        // respaldo que hubiera quedado de otra le metia sus bytes dentro a esta.
        guard respaldoEsDe(dir, s) else {
            mensaje = "No hay copia de esta superficie."
            return
        }
        guard let todo = try? fm.contentsOfDirectory(atPath: dir) else {
            mensaje = "No se pudo leer la carpeta de respaldo."
            return
        }
        let copias = todo.filter { $0 != "_de-donde-salio.txt" }
        guard !copias.isEmpty else {
            mensaje = "La copia de esta superficie esta vacia."
            return
        }
        trabajando = true
        Task { @MainActor in
            defer { trabajando = false }
            guard wq_grant(s.id) else {
                mensaje = "El permiso de sandbox ya no esta. Vuelve a buscar y reintenta."
                return
            }
            var vueltas = 0
            for (i, c) in copias.sorted().enumerated() {
                if i % 10 == 0 {
                    mensaje = "Devolviendo: \(i) de \(copias.count)..."
                    try? await Task.sleep(nanoseconds: 1_000_000)
                }
                // Dentro del bucle, no antes: la tabla de concesiones es un LRU de 192 y este
                // bucle hace cientos de operaciones. Pedir una ruta ya concedida solo la mueve
                // al final de la cola, asi que es barato. Este es el camino de vuelta, el que
                // tiene que funcionar cuando todo lo demas ha salido mal.
                _ = wq_grant(s.id)
                // El nombre, tal cual. Ver el comentario de la ida.
                let destino = s.id + "/" + c
                guard let d = fm.contents(atPath: dir + "/" + c), !d.isEmpty,
                      fm.fileExists(atPath: destino) else { continue }
                // Atomico tambien de vuelta. El camino de retorno es el que tiene que funcionar
                // cuando todo lo demas ha salido mal.
                let tmp = destino + ".iosp-rst"
                try? fm.removeItem(atPath: tmp)
                guard fm.createFile(atPath: tmp, contents: nil),
                      let th = FileHandle(forWritingAtPath: tmp) else { continue }
                do {
                    try th.write(contentsOf: d)
                    fsync(th.fileDescriptor)
                    try th.close()
                } catch { try? th.close(); try? fm.removeItem(atPath: tmp); continue }
                guard rename(tmp, destino) == 0 else { try? fm.removeItem(atPath: tmp); continue }
                vueltas += 1
            }
            if vueltas == 0 {
                mensaje = "No se devolvio ninguna. La copia se conserva: vuelve a intentarlo."
            } else if vueltas < copias.count {
                mensaje = "Devueltas \(vueltas) de \(copias.count). La copia se conserva porque faltan."
            } else {
                try? fm.removeItem(atPath: dir)
                mensaje = "\(vueltas) imagenes devueltas a su contenido original."
            }
        }
    }
}
