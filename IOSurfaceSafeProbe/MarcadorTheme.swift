//
//  MarcadorTheme.swift
//  Tema para el teclado del MARCADOR de la app Telefono.
//
//  MEDIDO EN APARATO (iPhone14,3, 27.0, 24A437), no supuesto:
//    grant OK: .../Containers/Data/Application/<uuid>/Library/Caches
//    grant OK: .../Containers/Data/Application/<uuid>/Library/Caches/TelephonyUI-10
//    48 entradas, legibles y escribibles.
//
//  NO es el teclado del codigo de bloqueo. Ese vive en /var/mobile/Library/Caches/TelephonyUI-N,
//  fuera de contenedor, y en este aparato da grant FAIL (-6). No se toca, y es deliberado: sin
//  ordenador no hay forma de recuperar un movil que no se puede desbloquear.
//
//  Como cambia el aspecto: se TINE el arte existente conservando su canal alfa, en vez de dibujar
//  glifos nuevos. Asi los digitos, las letras, el tamano y la posicion siguen siendo exactamente
//  los de Apple, y lo unico que cambia es el color. No hay forma de poner un numero donde no va.
//
//  Invariante que se copia de Facet: NUNCA se crea un fichero nuevo. Solo se sobrescribe uno que
//  ya existe, con sus mismas dimensiones en pixeles.
//

import SwiftUI
import UIKit

@MainActor
final class MarcadorTheme: ObservableObject {

    struct Tecla: Identifiable, Hashable {
        let id: String        // nombre del fichero
        let ancho: Int
        let alto: Int
        /// Las variantes --mask las usa iOS como mascara y el color lo pone el sistema;
        /// tenirlas no se ve. Solo se tocan las que llevan arte literal.
        var esMascara: Bool { id.contains("--mask") || id.contains("-mask") }
    }

    @Published private(set) var carpeta: String? = nil
    @Published private(set) var teclas: [Tecla] = []
    @Published private(set) var mensaje = ""
    @Published private(set) var trabajando = false
    @Published private(set) var hayRespaldo = false
    @Published var color: Color = .cyan

    private var respaldoDir: String {
        (FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)
            .first?.path ?? NSTemporaryDirectory()) + "/marcador-respaldo"
    }

    var tenibles: [Tecla] { teclas.filter { !$0.esMascara } }

    /// Localiza la carpeta por contenido y lee cada PNG para saber su tamano real.
    func explorar(contenedorTelefono: String?) {
        guard let base = contenedorTelefono else {
            mensaje = "Primero hay que escanear contenedores para localizar el Telefono."
            return
        }
        trabajando = true
        mensaje = ""
        let fm = FileManager.default

        var dir: String? = nil
        for n in [10, 9, 8] {
            let c = base + "/Library/Caches/TelephonyUI-\(n)"
            if wq_grant(c), fm.fileExists(atPath: c) { dir = c; break }
        }
        guard let d = dir else {
            trabajando = false
            mensaje = "No se concedio ninguna carpeta TelephonyUI."
            return
        }

        var out: [Tecla] = []
        for f in (try? fm.contentsOfDirectory(atPath: d))?.sorted() ?? [] {
            guard f.hasSuffix(".png") else { continue }
            guard let datos = fm.contents(atPath: d + "/" + f),
                  let img = UIImage(data: datos), let cg = img.cgImage else { continue }
            out.append(Tecla(id: f, ancho: cg.width, alto: cg.height))
        }
        carpeta = d
        teclas = out
        hayRespaldo = fm.fileExists(atPath: respaldoDir)
        trabajando = false
        mensaje = out.isEmpty
            ? "La carpeta se concedio pero no tiene PNG dentro."
            : "\(out.count) PNG; \(out.filter { !$0.esMascara }.count) con arte literal que se puede tenir."
    }

    /// Tine conservando el alfa: el glifo no se redibuja, solo cambia de color.
    private func tenir(_ datos: Data, _ c: UIColor) -> Data? {
        guard let src = UIImage(data: datos), let cg = src.cgImage else { return nil }
        let rect = CGRect(x: 0, y: 0, width: cg.width, height: cg.height)
        let fmt = UIGraphicsImageRendererFormat.default()
        fmt.scale = 1
        fmt.opaque = false
        let img = UIGraphicsImageRenderer(size: rect.size, format: fmt).image { ctx in
            src.draw(in: rect)
            ctx.cgContext.setBlendMode(.sourceIn)   // conserva el alfa del original
            c.setFill()
            ctx.cgContext.fill(rect)
        }
        return img.pngData()
    }

    func aplicar() {
        guard let d = carpeta, !tenibles.isEmpty else { return }
        trabajando = true
        let fm = FileManager.default
        let c = UIColor(color)

        // Respaldo PRIMERO. Si falla, no se toca nada.
        if !fm.fileExists(atPath: respaldoDir) {
            guard (try? fm.createDirectory(atPath: respaldoDir,
                                           withIntermediateDirectories: true)) != nil else {
                trabajando = false
                mensaje = "No se pudo crear la carpeta de respaldo. No se ha tocado nada."
                return
            }
            for t in tenibles {
                guard let orig = fm.contents(atPath: d + "/" + t.id) else { continue }
                guard (try? orig.write(to: URL(fileURLWithPath: respaldoDir + "/" + t.id))) != nil else {
                    try? fm.removeItem(atPath: respaldoDir)
                    trabajando = false
                    mensaje = "Fallo el respaldo de \(t.id). No se ha tocado nada."
                    return
                }
            }
        }

        guard tenibles.count <= Self.topeFicheros else {
            trabajando = false
            mensaje = "\(tenibles.count) ficheros, por encima del tope de \(Self.topeFicheros). No se ha tocado nada."
            return
        }

        var hechas = 0
        var fallos: [String] = []
        var bytes = 0
        for t in tenibles {
            let ruta = d + "/" + t.id
            guard let orig = fm.contents(atPath: ruta),
                  let nuevo = tenir(orig, c) else { fallos.append(t.id); continue }
            // Se valida ANTES de escribir, no despues: un PNG mal formado no llega al disco.
            guard esPNG(nuevo) else { fallos.append(t.id + " (no es PNG valido)"); continue }
            bytes += nuevo.count
            guard bytes <= Self.topeTotal else {
                fallos.append("tope total de \(Self.topeTotal / 1024 / 1024) MB alcanzado")
                break
            }
            guard escribirEncima(ruta, nuevo) else { fallos.append(t.id); continue }
            // Verificacion: se relee y se comprueba que el tamano en pixeles no cambio.
            guard let leido = fm.contents(atPath: ruta),
                  let img = UIImage(data: leido), let cg = img.cgImage,
                  cg.width == t.ancho, cg.height == t.alto else {
                fallos.append(t.id + " (verificacion)")
                continue
            }
            hechas += 1
        }

        hayRespaldo = fm.fileExists(atPath: respaldoDir)
        trabajando = false
        mensaje = fallos.isEmpty
            ? "\(hechas) teclas tenidas y verificadas. Abre el marcador de Telefono y cambia entre claro y oscuro para que se recarguen. NO fuerces el cierre de Telefono."
            : "\(hechas) hechas, fallaron \(fallos.count): \(fallos.prefix(3).joined(separator: ", "))"
    }

    func revertir() {
        guard let d = carpeta else { return }
        trabajando = true
        let fm = FileManager.default
        var hechas = 0
        for f in (try? fm.contentsOfDirectory(atPath: respaldoDir)) ?? [] {
            guard let datos = fm.contents(atPath: respaldoDir + "/" + f) else { continue }
            if escribirEncima(d + "/" + f, datos) { hechas += 1 }
        }
        // El respaldo solo se borra si se devolvio algo. Antes se borraba siempre y ademas el
        // mensaje de hechas == 0 decia "No habia respaldo", que es falso: lo habia y se acababa
        // de destruir. Con hayRespaldo = false fijo, el boton desaparecia encima.
        if hechas > 0 {
            try? fm.removeItem(atPath: respaldoDir)
        }
        hayRespaldo = fm.fileExists(atPath: respaldoDir)
        trabajando = false
        mensaje = hechas > 0
            ? "\(hechas) teclas devueltas a su arte original. Abre el marcador para verlo."
            : "No se devolvio ninguna tecla. La copia se conserva: vuelve a intentarlo."
    }

    /// Escribe sin crear: el fichero tiene que existir ya. Es la invariante de Facet.
    // Limites tomados del modelo de validacion de Facet (KeypadThemeStore.swift:102-115), que
    // es el unico de todas las herramientas leidas que valida antes de escribir en una cache:
    // firma PNG obligatoria, tope por fichero, tope total y tope de ficheros. Su comentario es
    // "Do not guess names for unrecognized cache formats", y por eso aqui no se inventa ningun
    // nombre: escribirEncima exige que el fichero ya exista.
    static let topeFichero = 2 * 1024 * 1024
    static let topeTotal = 32 * 1024 * 1024
    static let topeFicheros = 240
    private static let firmaPNG: [UInt8] = [137, 80, 78, 71, 13, 10, 26, 10]

    /// Un PNG de verdad, no cualquier cosa que haya salido del render.
    private func esPNG(_ d: Data) -> Bool {
        guard d.count > 8, d.count <= Self.topeFichero else { return false }
        return Array(d.prefix(8)) == Self.firmaPNG
    }

    private func escribirEncima(_ ruta: String, _ datos: Data) -> Bool {
        guard FileManager.default.fileExists(atPath: ruta) else { return false }
        guard let h = FileHandle(forWritingAtPath: ruta) else { return false }
        defer { try? h.close() }
        do {
            try h.truncate(atOffset: 0)
            try h.write(contentsOf: datos)
            fsync(h.fileDescriptor)
            return true
        } catch { return false }
    }
}
