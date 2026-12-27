//
//  LanzamientoTheme.swift
//  La imagen de lanzamiento de cualquier app: lo que se ve al abrirla y su tarjeta en el conmutador.
//
//  MEDIDO EN ESTE APARATO, no supuesto:
//    <contenedor>/Library/SplashBoard/Snapshots concede y es escribible en 62 apps.
//    Dentro hay DOS formas de carpeta, y las dos salieron en el barrido:
//      "<bundleid> - {DEFAULT GROUP}"      (la que describen los repos)
//      "sceneID:<bundleid>-default"        (esta NO esta en ningun repo leido; tiene mas ficheros)
//    Ficheros <UUID>@3x.ktx, cabecera 41 41 50 4C 0D 0A 1A 0A (AAPL), todos de 3981336 bytes.
//
//  COMO SE ESCRIBE, igual que GestaltX (LaunchArtworkStore.swift:176-177): se escribe un PNG
//  encima conservando el NOMBRE y las DIMENSIONES del original. El tamano en bytes cambia, porque
//  un PNG no ocupa lo que un ASTC. Las dimensiones se leen de la cabecera AAPL, no se adivinan.
//
//  EL RIESGO, dicho sin rodeos porque el usuario lo asumio de forma explicita: quien lee estos
//  ficheros es SpringBoard, y su descripcion vive en applicationState.db, bajo /var/mobile/Library,
//  que en este aparato da -6, asi que no se puede actualizar. Si SpringBoard no digiere el fichero,
//  lo peor seria un bucle de respring, y sin ordenador eso no se recupera.
//  Por eso aqui: copia ANTES de tocar nada, restaurar byte a byte desde la copia, y de una app
//  cada vez, para que si algo sale mal sea en una sola y no en las 62.
//

import SwiftUI
import UIKit
import Foundation
import Darwin

@MainActor
final class LanzamientoTheme: ObservableObject {

    struct Imagen: Identifiable, Hashable {
        let id: String        // ruta completa
        let nombre: String
        let bytes: Int
        let ancho: Int
        let alto: Int
        let esAAPL: Bool
    }
    struct App: Identifiable, Hashable {
        let id: String        // bundle id
        let ruta: String      // contenedor
        var imagenes: [Imagen] = []
    }

    @Published private(set) var apps: [App] = []
    @Published private(set) var buscando = false
    @Published private(set) var trabajando = false
    @Published private(set) var mensaje = ""
    @Published private(set) var progreso = 0.0
    @Published var elegida: App? = nil
    @Published var color: Color = .indigo
    @Published var degradado = true

    private var respaldoBase: String {
        (FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)
            .first?.path ?? NSTemporaryDirectory()) + "/lanzamiento-respaldo"
    }
    func tieneRespaldo(_ a: App) -> Bool {
        FileManager.default.fileExists(atPath: respaldoBase + "/" + a.id)
    }

    /// Dimensiones desde la cabecera AAPL. Offsets 40 y 44, little endian.
    /// Se leen; no se dan por sabidas. Si la cabecera no es AAPL se devuelve nil y no se toca.
    private nonisolated static func medidas(_ d: Data) -> (Int, Int)? {
        guard d.count >= 48 else { return nil }
        let firma: [UInt8] = [0x41, 0x41, 0x50, 0x4C, 0x0D, 0x0A, 0x1A, 0x0A]
        guard Array(d.prefix(8)) == firma else { return nil }
        func u32(_ off: Int) -> Int {
            var v: UInt32 = 0
            _ = withUnsafeMutableBytes(of: &v) { d.copyBytes(to: $0, from: off..<(off + 4)) }
            return Int(UInt32(littleEndian: v))
        }
        let w = u32(40), h = u32(44)
        guard w > 0, w < 20000, h > 0, h < 20000 else { return nil }
        return (w, h)
    }

    /// Recorre los contenedores del barrido y se queda con los que tienen imagen de lanzamiento.
    func buscar(contenedores: [String]?) {
        guard !buscando, let lista = contenedores, !lista.isEmpty else {
            if contenedores == nil { mensaje = "Primero hay que escanear contenedores." }
            return
        }
        buscando = true
        progreso = 0
        mensaje = "Buscando imagenes de lanzamiento..."

        Task.detached(priority: .userInitiated) {
            let fm = FileManager.default
            var res: [App] = []
            for (i, c) in lista.enumerated() {
                if c.contains("/InternalDaemon/") || c.contains("/PluginKitPlugin/") { continue }
                if i % 25 == 0 {
                    let p = Double(i) / Double(lista.count), n = res.count
                    Task { @MainActor in
                        self.progreso = p
                        self.mensaje = "\(n) apps con imagen de lanzamiento..."
                    }
                }
                let snap = c + "/Library/SplashBoard/Snapshots"
                var st = stat()
                guard wq_grant(snap), lstat(snap, &st) == 0,
                      let dirs = try? fm.contentsOfDirectory(atPath: snap), !dirs.isEmpty else { continue }
                guard let bid = wq_grant(c) ? BarridoContenedores.identidadDe(c) : nil else { continue }

                var app = App(id: bid, ruta: c)
                for d in dirs.sorted() {
                    let sub = snap + "/" + d
                    for f in ((try? fm.contentsOfDirectory(atPath: sub)) ?? []).sorted()
                        where f.hasSuffix(".ktx") || f.hasSuffix(".png") {
                        let ruta = sub + "/" + f
                        guard let datos = fm.contents(atPath: ruta) else { continue }
                        let m = Self.medidas(datos)
                        app.imagenes.append(Imagen(id: ruta, nombre: d + "/" + f,
                                                   bytes: datos.count,
                                                   ancho: m?.0 ?? 0, alto: m?.1 ?? 0,
                                                   esAAPL: m != nil))
                    }
                }
                if !app.imagenes.isEmpty { res.append(app) }
            }
            res.sort { $0.id < $1.id }
            await MainActor.run { [res] in
                self.apps = res
                self.buscando = false
                self.progreso = 1
                self.mensaje = "\(res.count) apps con imagen de lanzamiento."
            }
        }
    }

    private func pintar(_ w: Int, _ h: Int, _ c: UIColor) -> Data? {
        let r = CGRect(x: 0, y: 0, width: w, height: h)
        let fmt = UIGraphicsImageRendererFormat.default()
        fmt.scale = 1
        fmt.opaque = true
        let img = UIGraphicsImageRenderer(size: r.size, format: fmt).image { ctx in
            if degradado {
                var hh: CGFloat = 0, s: CGFloat = 0, b: CGFloat = 0, a: CGFloat = 0
                c.getHue(&hh, saturation: &s, brightness: &b, alpha: &a)
                let abajo = UIColor(hue: hh, saturation: min(1, s * 1.1),
                                    brightness: max(0.06, b * 0.32), alpha: 1)
                guard let g = CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(),
                                         colors: [c.cgColor, abajo.cgColor] as CFArray,
                                         locations: [0, 1]) else { c.setFill(); ctx.fill(r); return }
                ctx.cgContext.drawLinearGradient(g, start: .zero,
                                                 end: CGPoint(x: 0, y: r.height), options: [])
            } else {
                c.setFill()
                ctx.fill(r)
            }
        }
        return img.pngData()
    }

    func aplicar(_ app: App) {
        guard !trabajando else { return }
        let utiles = app.imagenes.filter { $0.esAAPL && $0.ancho > 0 }
        guard !utiles.isEmpty else {
            mensaje = "Ninguna imagen con cabecera AAPL legible. No se toca nada."
            return
        }
        trabajando = true
        let fm = FileManager.default
        let dir = respaldoBase + "/" + app.id
        let c = UIColor(color)

        // COPIA PRIMERO, byte a byte. Si falla una sola, se deshace la copia y no se escribe nada.
        if !fm.fileExists(atPath: dir) {
            guard (try? fm.createDirectory(atPath: dir, withIntermediateDirectories: true)) != nil else {
                trabajando = false
                mensaje = "No se pudo crear la carpeta de copia. No se ha tocado nada."
                return
            }
            for im in utiles {
                guard let orig = fm.contents(atPath: im.id) else { continue }
                let destino = dir + "/" + im.nombre.replacingOccurrences(of: "/", with: "__")
                guard (try? orig.write(to: URL(fileURLWithPath: destino))) != nil else {
                    try? fm.removeItem(atPath: dir)
                    trabajando = false
                    mensaje = "Fallo la copia de \(im.nombre). No se ha tocado nada."
                    return
                }
            }
        }

        var hechas = 0
        var fallos: [String] = []
        for im in utiles {
            guard let png = pintar(im.ancho, im.alto, c) else { fallos.append(im.nombre); continue }
            guard fm.fileExists(atPath: im.id),
                  let h = FileHandle(forWritingAtPath: im.id) else { fallos.append(im.nombre); continue }
            do {
                try h.truncate(atOffset: 0)
                try h.write(contentsOf: png)
                fsync(h.fileDescriptor)
                try h.close()
                hechas += 1
            } catch {
                try? h.close()
                fallos.append(im.nombre)
            }
        }

        trabajando = false
        mensaje = fallos.isEmpty
            ? "\(hechas) imagenes cambiadas en \(app.id). Abre la app para verlo. Si algo va raro, Restaurar lo devuelve byte a byte."
            : "\(hechas) hechas, \(fallos.count) fallaron: \(fallos.prefix(2).joined(separator: ", "))"
        objectWillChange.send()
    }

    func restaurar(_ app: App) {
        guard !trabajando else { return }
        let fm = FileManager.default
        let dir = respaldoBase + "/" + app.id
        guard fm.fileExists(atPath: dir) else {
            mensaje = "No hay copia de \(app.id)."
            return
        }
        trabajando = true
        var vueltas = 0
        for im in app.imagenes {
            let origen = dir + "/" + im.nombre.replacingOccurrences(of: "/", with: "__")
            guard let d = fm.contents(atPath: origen),
                  fm.fileExists(atPath: im.id),
                  let h = FileHandle(forWritingAtPath: im.id) else { continue }
            do {
                try h.truncate(atOffset: 0)
                try h.write(contentsOf: d)
                fsync(h.fileDescriptor)
                try h.close()
                vueltas += 1
            } catch { try? h.close() }
        }
        try? fm.removeItem(atPath: dir)
        trabajando = false
        mensaje = "\(vueltas) imagenes devueltas a su contenido original."
        objectWillChange.send()
    }
}
