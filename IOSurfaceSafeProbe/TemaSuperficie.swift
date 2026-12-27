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

    /// Una carpeta por superficie, nombrada por su ruta aplanada. Dos superficies distintas no
    /// pueden pisarse la copia.
    private func dirCopia(_ s: BuscadorSuperficies.Superficie) -> String {
        let clave = s.id
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: " ", with: "-")
        return respaldoBase + "/" + String(clave.suffix(180))
    }

    func tieneRespaldo(_ s: BuscadorSuperficies.Superficie) -> Bool {
        FileManager.default.fileExists(atPath: dirCopia(s))
    }

    /// Medidas de un PNG o de un JPEG. Hace falta porque cada fichero de la carpeta puede tener
    /// las suyas: en la esfera del reloj conviven imagenes de 720x1340 con digitos de 7x10.
    private nonisolated static func medidas(_ d: Data) -> (Int, Int)? {
        guard d.count > 24 else { return nil }
        let b = [UInt8](d.prefix(2))
        if b[0] == 0x89, b[1] == 0x50 {                       // PNG
            func be32(_ o: Int) -> Int {
                d.withUnsafeBytes { Int(UInt32(bigEndian: $0.loadUnaligned(fromByteOffset: o, as: UInt32.self))) }
            }
            let w = be32(16), h = be32(20)
            return (w > 0 && h > 0 && w < 20000 && h < 20000) ? (w, h) : nil
        }
        if b[0] == 0xFF, b[1] == 0xD8 {                       // JPEG: hay que recorrer los marcadores
            var i = 2
            let n = d.count
            while i + 9 < n {
                guard d[i] == 0xFF else { i += 1; continue }
                let m = d[i + 1]
                // SOF0..SOF15, menos los que no llevan medidas (DHT C4, JPG C8, DAC CC).
                if m >= 0xC0, m <= 0xCF, m != 0xC4, m != 0xC8, m != 0xCC {
                    let h = Int(d[i + 5]) << 8 | Int(d[i + 6])
                    let w = Int(d[i + 7]) << 8 | Int(d[i + 8])
                    return (w > 0 && h > 0 && w < 20000 && h < 20000) ? (w, h) : nil
                }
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
        let img = UIGraphicsImageRenderer(size: r.size, format: fmt).image { ctx in
            guard let cg = foto.cgImage else { return }
            let fw = CGFloat(cg.width), fh = CGFloat(cg.height)
            guard fw > 0, fh > 0 else { return }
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

            // PRIMERA PASADA: copiar. Nada se escribe hasta que esto termine entero.
            var utiles: [(ruta: String, copia: String, w: Int, h: Int, jpeg: Bool)] = []
            for (i, hijo) in hijos.sorted().enumerated() {
                if i % 25 == 0 {
                    mensaje = "Copiando originales: \(i) de \(hijos.count)..."
                    try? await Task.sleep(nanoseconds: 1_000_000)
                }
                let ruta = s.id + "/" + hijo
                var esDir: ObjCBool = false
                guard fm.fileExists(atPath: ruta, isDirectory: &esDir), !esDir.boolValue else { continue }
                guard let d = fm.contents(atPath: ruta), !d.isEmpty,
                      let (w, h) = Self.medidas(d) else { continue }
                let jpeg = d.count > 1 && d[0] == 0xFF && d[1] == 0xD8
                let copia = dir + "/" + hijo.replacingOccurrences(of: "/", with: "__")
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
                }
                guard fm.fileExists(atPath: u.copia) else {
                    fallos.append((u.ruta as NSString).lastPathComponent); continue
                }
                guard let nueva = Self.componer(foto, w: u.w, h: u.h,
                                                encajar: encajar, jpeg: u.jpeg) else {
                    fallos.append((u.ruta as NSString).lastPathComponent); continue
                }
                let tmp = u.ruta + ".iosp-tmp"
                try? fm.removeItem(atPath: tmp)
                guard fm.createFile(atPath: tmp, contents: nil),
                      let th = FileHandle(forWritingAtPath: tmp) else {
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
        guard let copias = try? fm.contentsOfDirectory(atPath: dir), !copias.isEmpty else {
            mensaje = "No hay copia de esa superficie."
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
                let destino = s.id + "/" + c.replacingOccurrences(of: "__", with: "/")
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
