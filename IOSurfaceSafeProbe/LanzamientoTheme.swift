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
import CoreImage
import CoreImage.CIFilterBuiltins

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
    /// Cuantas apps tienen al menos una imagen que de verdad se puede tematizar. El boton decia
    /// "en las 62" y luego el lote tocaba 43, sin que se pudiera saber si 19 fallaron o si nunca
    /// se intentaron.
    var conImagenUtil: Int {
        apps.filter { a in a.imagenes.contains { $0.esAAPL && $0.ancho > 0 } }.count
    }
    @Published private(set) var buscando = false
    @Published private(set) var trabajando = false
    @Published private(set) var mensaje = ""
    @Published private(set) var progreso = 0.0
    @Published var elegida: App? = nil
    @Published var color: Color = .indigo
    /// La foto que el usuario elige de su carrete. Es lo que convierte esto en un tema de
    /// verdad y no en un tinte: lo que se ve al abrir CUALQUIER app pasa a ser tu imagen.
    ///
    /// SE GUARDA EN DISCO, y la falta de eso era un defecto serio: vivia solo en memoria, asi
    /// que al cerrar la app la eleccion desaparecia. Al volver a abrir, «Tu tema» salia vacio y
    /// tocar una superficie no pintaba nada, sin que la pantalla dijera que era por eso.
    @Published var foto: UIImage? { didSet { guardarFoto() } }
    /// Como se compone la imagen final.
    @Published var modo: Modo = .color {
        didSet { UserDefaults.standard.set(modo.rawValue, forKey: "tema.modo") }
    }
    /// Si la foto se ENCAJA entera (con fondo desenfocado detras) o LLENA recortando.
    /// Encajar por defecto: la primera prueba real fue un logo cuadrado sobre una instantanea
    /// de 9:19.5, y llenar se comio los lados hasta dejar el nombre cortado.
    @Published var encajar = true {
        didSet { UserDefaults.standard.set(encajar, forKey: "tema.encajar") }
    }

    /// Donde queda la foto elegida entre una sesion y la siguiente.
    private var rutaFotoGuardada: String {
        let fm = FileManager.default
        let d = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?.path
            ?? NSTemporaryDirectory()
        try? fm.createDirectory(atPath: d, withIntermediateDirectories: true)
        return d + "/tema-foto.jpg"
    }

    private func guardarFoto() {
        let r = rutaFotoGuardada
        guard let f = foto else {
            try? FileManager.default.removeItem(atPath: r)
            return
        }
        // Calidad alta: de aqui se componen TODAS las superficies, y cada fichero se vuelve a
        // comprimir al escribirse, asi que la perdida se acumula.
        guard let d = f.jpegData(compressionQuality: 0.95) else { return }
        try? d.write(to: URL(fileURLWithPath: r), options: .atomic)
    }

    init() {
        // Los didSet no corren en init, asi que esto no vuelve a escribir lo que acaba de leer.
        if let d = FileManager.default.contents(atPath: rutaFotoGuardada),
           let i = UIImage(data: d) { foto = i }
        let u = UserDefaults.standard
        if let m = u.string(forKey: "tema.modo"), let mm = Modo(rawValue: m) { modo = mm }
        if u.object(forKey: "tema.encajar") != nil { encajar = u.bool(forKey: "tema.encajar") }
    }

    enum Modo: String, CaseIterable, Identifiable {
        case color, foto, rotulo
        var id: String { rawValue }
        var titulo: String {
            switch self {
            case .color:  return "Color"
            case .foto:   return "Tu foto"
            case .rotulo: return "Con el nombre"
            }
        }
    }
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
        // Tope de pixeles. Sin el, una cabecera con 19999 x 19999 pide casi 400 millones de
        // pixeles, que a 4 bytes son mas de 1,5 GB: iOS mata la app a mitad de aplicar, y con el
        // camino anterior eso dejaba un .ktx truncado. Los .ktx reales de este aparato miden
        // 3981336 bytes, asi que las dimensiones plausibles estan muy por debajo.
        guard w * h <= 50_000_000 else { return nil }
        return (w, h)
    }

    /// La firma PNG de 8 bytes, igual que en el camino del teclado (MarcadorTheme.esPNG).
    /// Aqui no habia NINGUNA validacion: lo que saliera de pintar() iba al disco sin mirarlo.
    private nonisolated static func esPNG(_ d: Data) -> Bool {
        guard d.count > 8, d.count <= 8 * 1024 * 1024 else { return false }
        return Array(d.prefix(8)) == [137, 80, 78, 71, 13, 10, 26, 10]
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
                    // DE PASO, BARRER LOS TEMPORALES HUERFANOS.
                    //
                    // La escritura es atomica: temporal .iosp-tmp y rename encima. Todos los
                    // caminos de fallo lo borran, pero hay una ventana real: si iOS mata la app
                    // entre crear el temporal y renombrarlo, el .iosp-tmp se queda. Como el
                    // listado solo mira .ktx y .png, ese huerfano era invisible y ocupaba sitio
                    // para siempre (un .ktx de estos son casi 4 MB). Se limpian aqui, que es el
                    // unico momento en que recorremos el directorio con permiso de escritura.
                    for f in ((try? fm.contentsOfDirectory(atPath: sub)) ?? [])
                        where f.hasSuffix(".iosp-tmp") {
                        try? fm.removeItem(atPath: sub + "/" + f)
                    }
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

    /// Recorta la foto para LLENAR el destino sin deformarla (aspect fill). Un reescalado a
    /// secas dejaria la cara de tu foto estirada, porque cada app tiene su propio tamano de
    /// instantanea y ninguno coincide con el de la camara.
    private func dibujarLlenando(_ foto: UIImage, en r: CGRect, _ ctx: CGContext) {
        guard let cg = foto.cgImage else { return }
        let fw = CGFloat(cg.width), fh = CGFloat(cg.height)
        guard fw > 0, fh > 0 else { return }
        let escala = max(r.width / fw, r.height / fh)
        let dw = fw * escala, dh = fh * escala
        let destino = CGRect(x: r.midX - dw / 2, y: r.midY - dh / 2, width: dw, height: dh)
        ctx.saveGState()
        // El sistema de coordenadas de CoreGraphics tiene el origen abajo; sin este volteo la
        // foto sale del reves.
        ctx.translateBy(x: 0, y: r.height)
        ctx.scaleBy(x: 1, y: -1)
        ctx.draw(cg, in: CGRect(x: destino.minX, y: r.height - destino.maxY,
                                width: destino.width, height: destino.height))
        ctx.restoreGState()
    }

    /// UN solo CIContext para toda la clase. Antes se creaba uno nuevo en cada llamada, o sea
    /// uno por imagen: en un lote de 43 apps con varias instantaneas cada una son varios cientos
    /// de contextos construidos y destruidos, cada uno con su compilacion de shaders.
    private nonisolated static let ciContexto = CIContext(options: nil)

    /// Fondo desenfocado sacado de la propia foto, como hace Apple Music con las caratulas.
    /// Se desenfoca una copia PEQUEÑA (120 px de ancho) y luego se estira: desenfocar la foto
    /// entera a tamano real costaria segundos por cada una de las 43 apps, y el resultado se ve
    /// igual porque el desenfoque destruye el detalle de todas formas.
    private func fondoDesenfocado(_ foto: UIImage, _ r: CGRect, _ ctx: CGContext) -> Bool {
        guard let cg = foto.cgImage else { return false }
        let w = 120.0
        let h = max(1, w * Double(cg.height) / Double(cg.width))
        let fmt = UIGraphicsImageRendererFormat.default()
        fmt.scale = 1
        let chica = UIGraphicsImageRenderer(size: CGSize(width: w, height: h), format: fmt).image { _ in
            foto.draw(in: CGRect(x: 0, y: 0, width: w, height: h))
        }
        guard let ci = CIImage(image: chica) else { return false }
        let f = CIFilter.gaussianBlur()
        // .clampedToExtent antes de desenfocar: sin el, los bordes salen transparentes y se ve
        // un marco oscuro alrededor.
        f.inputImage = ci.clampedToExtent()
        f.radius = 8
        guard let salida = f.outputImage?.cropped(to: ci.extent),
              let cgOut = Self.ciContexto.createCGImage(salida, from: ci.extent) else { return false }
        let borroso = UIImage(cgImage: cgOut)
        dibujarLlenando(borroso, en: r, ctx)
        // Un poco mas oscuro, para que el logo de delante destaque.
        UIColor.black.withAlphaComponent(0.28).setFill()
        ctx.fill(r)
        return true
    }

    /// Dibuja la foto ENTERA, centrada, sin recortar nada (aspect fit).
    private func dibujarEncajando(_ foto: UIImage, en r: CGRect, _ ctx: CGContext, margen: CGFloat) {
        guard let cg = foto.cgImage else { return }
        let fw = CGFloat(cg.width), fh = CGFloat(cg.height)
        guard fw > 0, fh > 0 else { return }
        let caja = r.insetBy(dx: r.width * margen, dy: r.height * margen)
        let escala = min(caja.width / fw, caja.height / fh)
        let dw = fw * escala, dh = fh * escala
        let destino = CGRect(x: r.midX - dw / 2, y: r.midY - dh / 2, width: dw, height: dh)
        ctx.saveGState()
        ctx.translateBy(x: 0, y: r.height)
        ctx.scaleBy(x: 1, y: -1)
        ctx.draw(cg, in: CGRect(x: destino.minX, y: r.height - destino.maxY,
                                width: destino.width, height: destino.height))
        ctx.restoreGState()
    }

    /// Un velo oscuro de abajo arriba. Sin el, el nombre de la app no se lee sobre una foto
    /// clara, y la imagen compite con los iconos del sistema.
    private func velo(_ r: CGRect, _ ctx: CGContext, fuerza: CGFloat) {
        guard let g = CGGradient(colorsSpace: CGColorSpaceCreateDeviceRGB(),
                                 colors: [UIColor.black.withAlphaComponent(0).cgColor,
                                          UIColor.black.withAlphaComponent(fuerza).cgColor] as CFArray,
                                 locations: [0, 1]) else { return }
        ctx.drawLinearGradient(g, start: CGPoint(x: 0, y: r.height * 0.35),
                               end: CGPoint(x: 0, y: r.height), options: [])
    }

    private func pintar(_ w: Int, _ h: Int, _ c: UIColor, rotulo: String? = nil) -> Data? {
        let r = CGRect(x: 0, y: 0, width: w, height: h)
        let fmt = UIGraphicsImageRendererFormat.default()
        fmt.scale = 1
        fmt.opaque = true
        let img = UIGraphicsImageRenderer(size: r.size, format: fmt).image { ctx in
            // La foto va primero y de fondo; lo demas se dibuja encima.
            if modo != .color, let f = foto {
                c.setFill(); ctx.fill(r)            // por si la foto no cubriera
                if encajar {
                    // Fondo desenfocado de la propia foto, y la foto ENTERA encima. Asi un logo
                    // cuadrado no pierde los bordes en una pantalla alta.
                    if !fondoDesenfocado(f, r, ctx.cgContext) { c.setFill(); ctx.fill(r) }
                    // Margen mayor en el modo rotulo, para dejar sitio al nombre abajo.
                    dibujarEncajando(f, en: r, ctx.cgContext, margen: modo == .rotulo ? 0.14 : 0.08)
                    if modo == .rotulo { velo(r, ctx.cgContext, fuerza: 0.6) }
                } else {
                    dibujarLlenando(f, en: r, ctx.cgContext)
                    velo(r, ctx.cgContext, fuerza: modo == .rotulo ? 0.72 : 0.25)
                }
            } else if degradado {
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

            // El nombre de la app, abajo. Es lo que hace que las 62 apps se vean como UN tema
            // y no como 62 fondos sueltos.
            if modo == .rotulo, let texto = rotulo, !texto.isEmpty {
                if foto == nil { velo(r, ctx.cgContext, fuerza: 0.5) }
                let cuerpo = max(22, min(CGFloat(w) * 0.085, CGFloat(h) * 0.07))
                let par = NSMutableParagraphStyle()
                par.alignment = .center
                let attrs: [NSAttributedString.Key: Any] = [
                    .font: UIFont.systemFont(ofSize: cuerpo, weight: .semibold),
                    .foregroundColor: UIColor.white,
                    .paragraphStyle: par,
                ]
                let ns = texto as NSString
                let ancho = r.width * 0.86
                let caja = ns.boundingRect(
                    with: CGSize(width: ancho, height: r.height),
                    options: [.usesLineFragmentOrigin, .usesFontLeading],
                    attributes: attrs, context: nil)
                ns.draw(with: CGRect(x: r.midX - ancho / 2,
                                     y: r.height - caja.height - r.height * 0.11,
                                     width: ancho, height: caja.height),
                        options: [.usesLineFragmentOrigin, .usesFontLeading],
                        attributes: attrs, context: nil)
            }
        }
        return img.pngData()
    }

    /// "com.burbn.instagram" -> "Instagram". Del bundle id se queda con el ultimo tramo, que
    /// es el nombre del producto, y lo deja presentable. No es el nombre real de la app (ese
    /// vive en el Info.plist del bundle, que no se alcanza), pero acierta en la gran mayoria.
    nonisolated static func nombreLegible(_ bundle: String) -> String {
        var ultimo = bundle.split(separator: ".").last.map(String.init) ?? bundle
        // Sufijos de proyecto que no aportan: "-iOS", "App", "2".
        // Solo se quitan sufijos cuando lo que queda sigue siendo un nombre. "WhatsApp" acababa
        // en "Whats" porque se le comia el "App" que forma parte del nombre; ahora se exige que
        // el resto no termine en minuscula pegada al sufijo, o sea que "App" sea un anadido
        // ("MyApp" -> "My" no, "WhatsApp" -> "Whats" no) y no una parte.
        for s in ["-iOS", "-ios"] where ultimo.count > s.count + 2 && ultimo.hasSuffix(s) {
            ultimo = String(ultimo.dropLast(s.count))
        }
        // camelCase y guiones a palabras separadas.
        var fuera = ""
        for (i, ch) in ultimo.enumerated() {
            if ch == "-" || ch == "_" { fuera.append(" "); continue }
            if i > 0, ch.isUppercase, let prev = fuera.last, prev.isLowercase { fuera.append(" ") }
            fuera.append(ch)
        }
        fuera = fuera.trimmingCharacters(in: .whitespaces)
        guard let p = fuera.first else { return bundle }
        return p.uppercased() + fuera.dropFirst()
    }

    /// Aplica el tema a TODAS las apps, una tras otra. Es lo que convierte esto en un tema y no
    /// en un retoque: abras la app que abras, se ve lo tuyo.
    ///
    /// Va en serie y no en paralelo a proposito: cada aplicacion copia los originales antes de
    /// tocarlos, y si algo va mal se para en la que falle en vez de dejar 62 a medias. Lento, y
    /// asi tiene que ser.
    func aplicarATodas() {
        guard !trabajando else { return }
        let lista = apps.filter { a in a.imagenes.contains { $0.esAAPL && $0.ancho > 0 } }
        guard !lista.isEmpty else {
            mensaje = "Ninguna app con imagen utilizable. No se toca nada."
            return
        }
        trabajando = true
        enLote = true
        Task { @MainActor in
            var hechas = 0
            var paradaEn: String?
            var incompletas: [String] = []
            for (i, a) in lista.enumerated() {
                mensaje = "Poniendo el tema: \(i + 1) de \(lista.count) (\(Self.nombreLegible(a.id)))..."
                // Un respiro para que la interfaz pinte el progreso. Sin esto, 62 apps a varios
                // megabytes de PNG cada una dejan la pantalla congelada y parece que se colgo.
                try? await Task.sleep(nanoseconds: 1_000_000)
                aplicarSincrono(a)
                if ultimaFallo { paradaEn = a.id; break }
                if ultimaParcial { incompletas.append(Self.nombreLegible(a.id)) }
                hechas += 1
            }
            enLote = false
            trabajando = false
            // Las parciales se nombran. Antes una app con 6 instantaneas de las que fallaban 3
            // contaba como hecha y el resumen decia "puesto en 43 apps" sin mencionar que habia
            // imagenes con el original intacto.
            let cola = incompletas.isEmpty ? ""
                     : " \(incompletas.count) quedaron a medias (\(incompletas.prefix(3).joined(separator: ", "))): "
                       + "ahi algunas imagenes siguen con su contenido original."
            if let p = paradaEn {
                mensaje = "Tema puesto en \(hechas) apps. Se PARO en \(Self.nombreLegible(p)): "
                        + "las demas quedan como estaban. Sus originales siguen copiados." + cola
            } else {
                mensaje = "Tema puesto en \(hechas) de \(lista.count) apps. Abre cualquiera para verlo. "
                        + "Cada una guarda su original y se puede devolver." + cola
            }
        }
    }

    /// Devuelve TODAS las apps a su contenido original. Faltaba, y la falta era grave: habia un
    /// boton para tematizar 43 apps de un toque y ninguno para deshacerlo, asi que arrepentirse
    /// costaba 43 vueltas a mano por el selector, sin poder saltarse ninguna.
    func restaurarTodas() {
        guard !trabajando else { return }
        let conCopia = apps.filter { tieneRespaldo($0) }
        guard !conCopia.isEmpty else {
            mensaje = "Ninguna app tiene copia guardada. No hay nada que devolver."
            return
        }
        trabajando = true
        enLote = true
        Task { @MainActor in
            var hechas = 0
            for (i, a) in conCopia.enumerated() {
                mensaje = "Devolviendo: \(i + 1) de \(conCopia.count) (\(Self.nombreLegible(a.id)))..."
                try? await Task.sleep(nanoseconds: 1_000_000)
                restaurarSincrono(a)
                hechas += 1
            }
            enLote = false
            trabajando = false
            mensaje = "\(hechas) apps devueltas a su contenido original."
        }
    }

    /// Marca si la ultima aplicacion fallo, para que aplicarATodas() sepa si parar.
    private var ultimaFallo = false
    /// Puesta cuando una app se tematizo solo en parte (algunas imagenes fallaron).
    private var ultimaParcial = false
    /// Puesta mientras corre aplicarATodas, para que aplicarSincrono no suelte `trabajando`
    /// entre app y app.
    private var enLote = false

    func aplicar(_ app: App) {
        guard !trabajando else { return }
        aplicarSincrono(app)
    }

    /// El nucleo. Sin el guard de `trabajando` para que aplicarATodas() pueda encadenarlo sin
    /// soltar la bandera entre app y app.
    private func aplicarSincrono(_ app: App) {
        ultimaFallo = true            // pesimista: solo se baja al terminar bien
        let utiles = app.imagenes.filter { $0.esAAPL && $0.ancho > 0 }
        guard !utiles.isEmpty else {
            mensaje = "Ninguna imagen con cabecera AAPL legible. No se toca nada."
            return
        }
        trabajando = true
        let fm = FileManager.default
        let dir = respaldoBase + "/" + app.id
        let c = UIColor(color)

        // COPIA PRIMERO, Y POR FICHERO. Antes todo este bloque estaba dentro de
        // `if !fm.fileExists(atPath: dir)`: en la SEGUNDA aplicacion no se copiaba nada, asi que
        // una instantanea nueva que iOS hubiera generado entre medias se sobrescribia sin copia.
        guard (try? fm.createDirectory(atPath: dir, withIntermediateDirectories: true)) != nil else {
            trabajando = false
            mensaje = "No se pudo crear la carpeta de copia. No se ha tocado nada."
            return
        }
        func rutaCopia(_ im: Imagen) -> String {
            dir + "/" + im.nombre.replacingOccurrences(of: "/", with: "__")
        }
        for im in utiles where !fm.fileExists(atPath: rutaCopia(im)) {
            // Si un original no se puede LEER, se aborta. Antes era `continue`, y el bucle de
            // escritura recorria la lista entera igual: se podia escribir encima de una imagen
            // de la que no habia copia.
            guard let orig = fm.contents(atPath: im.id), !orig.isEmpty,
                  (try? orig.write(to: URL(fileURLWithPath: rutaCopia(im)), options: .atomic)) != nil else {
                trabajando = false
                mensaje = "No se pudo copiar \(im.nombre). No se ha tocado nada."
                return
            }
        }

        var hechas = 0
        var fallos: [String] = []
        var total = 0
        for im in utiles {
            // Sin copia, no se escribe. Nunca. Es la invariante que la tarjeta promete.
            guard fm.fileExists(atPath: rutaCopia(im)) else { fallos.append(im.nombre); continue }

            // Las medidas se releen del fichero AHORA, no se usan las del escaneo: entre el
            // escaneo y este momento iOS puede haber regenerado la instantanea con otro tamano.
            // De paso, un fichero que ya no sea AAPL se cae solo por aqui.
            // CADA FALLO DICE POR QUE. Antes los tres caminos de aqui abajo metian el mismo
            // nombre pelado en la lista, asi que el duenyo veia "fallo" y no podia saber si el
            // fichero habia desaparecido, si ya no era una instantanea, o si la imagen que se
            // genero pasaba del tope de 8 MB. Ese ultimo caso es el que mas desconcierta, porque
            // depende de la foto que haya elegido y no de nada del sistema.
            guard let actual = fm.contents(atPath: im.id) else {
                fallos.append(im.nombre + " (el fichero ya no esta)"); continue
            }
            guard let (w, h) = Self.medidas(actual) else {
                fallos.append(im.nombre + " (ya no es una instantanea AAPL)"); continue
            }
            guard let png = pintar(w, h, c, rotulo: Self.nombreLegible(app.id)) else {
                fallos.append(im.nombre + " (no se pudo generar la imagen de \(w)x\(h))"); continue
            }
            guard Self.esPNG(png) else {
                let mb = Double(png.count) / 1_048_576.0
                fallos.append(png.count > 8 * 1024 * 1024
                    ? im.nombre + String(format: " (la imagen sale de %.1f MB y el tope son 8; usa una foto mas pequena)", mb)
                    : im.nombre + " (lo generado no es un PNG valido)")
                continue
            }

            // Escritura atomica: a un temporal del mismo directorio y rename encima. Antes se
            // truncaba el original a 0 y se escribia: entre las dos operaciones el .ktx medía
            // CERO BYTES, y si fallaba a mitad se quedaba roto para siempre. Quien lo lee al
            // levantar la interfaz es SpringBoard.
            let tmp = im.id + ".iosp-tmp"
            try? fm.removeItem(atPath: tmp)
            guard fm.createFile(atPath: tmp, contents: nil),
                  let th = FileHandle(forWritingAtPath: tmp) else {
                try? fm.removeItem(atPath: tmp); fallos.append(im.nombre); continue
            }
            do {
                try th.write(contentsOf: png)
                fsync(th.fileDescriptor)
                try th.close()
            } catch {
                try? th.close(); try? fm.removeItem(atPath: tmp)
                fallos.append(im.nombre); continue
            }
            guard rename(tmp, im.id) == 0 else {
                try? fm.removeItem(atPath: tmp); fallos.append(im.nombre); continue
            }

            // Se reler y se comprueba, como hace el camino del teclado. Si lo que quedo en disco
            // no es el PNG que se quiso escribir, se devuelve la copia AHORA MISMO, sin esperar
            // a que el usuario pulse Restaurar.
            guard let comprobar = fm.contents(atPath: im.id), comprobar == png else {
                if let copia = fm.contents(atPath: rutaCopia(im)) {
                    try? (copia as NSData).write(toFile: im.id, options: .atomic)
                }
                fallos.append(im.nombre); continue
            }
            hechas += 1
            total += png.count
        }

        // La bandera NO se suelta aqui cuando corre un lote: aplicarATodas la quiere puesta de
        // principio a fin. Antes se soltaba en cada vuelta, el boton se rehabilitaba en el hueco
        // de 1 ms entre apps, y un segundo toque arrancaba OTRO lote entrelazado con el primero:
        // cada app escrita dos veces, los dos compartiendo ultimaFallo.
        if !enLote { trabajando = false }
        ultimaFallo = (hechas == 0)
        ultimaParcial = (hechas > 0 && !fallos.isEmpty)
        if hechas == 0 {
            mensaje = "No se cambio ninguna imagen. \(fallos.count) fallaron. La copia se conserva."
        } else if fallos.isEmpty {
            mensaje = "\(hechas) imagenes cambiadas en \(app.id). Abre la app para verlo. Restaurar las devuelve byte a byte."
        } else {
            mensaje = "\(hechas) cambiadas, \(fallos.count) sin tocar (sin copia, sin cabecera AAPL o fallo de escritura): \(fallos.prefix(2).joined(separator: ", ")). Ninguna quedo a medias."
        }
        objectWillChange.send()
    }

    func restaurar(_ app: App) {
        guard !trabajando else { return }
        restaurarSincrono(app)
    }

    /// El nucleo, sin el guard de `trabajando`, para que restaurarTodas() lo encadene.
    private func restaurarSincrono(_ app: App) {
        let fm = FileManager.default
        let dir = respaldoBase + "/" + app.id
        guard fm.fileExists(atPath: dir) else {
            mensaje = "No hay copia de \(app.id)."
            return
        }
        trabajando = true
        var vueltas = 0
        var conCopia = 0
        for im in app.imagenes {
            let origen = dir + "/" + im.nombre.replacingOccurrences(of: "/", with: "__")
            // El permiso se vuelve a pedir AQUI. La tabla de concesiones es un LRU de 192, y
            // basta con que el usuario corra el buscador de superficies (371 contenedores) para
            // que la concesion que se tomo al escanear ya no exista. Sin esto, el boton
            // Restaurar deja de funcionar sin decir por que, y es la unica via de vuelta.
            _ = wq_grant((im.id as NSString).deletingLastPathComponent)
            // SE CUENTA APARTE CUANTAS COPIAS HAY DE VERDAD.
            //
            // Este bucle recorre TODAS las imagenes de la app, pero la carpeta de copia solo
            // tiene las que se llegaron a tematizar. Comparar las devueltas contra
            // app.imagenes.count era comparar contra el numero equivocado: con 3 imagenes
            // tematizadas de 10, vueltas llegaba a 3, se comparaba con 10, y el resultado era
            // que la copia NUNCA se borraba y el mensaje siempre decia que faltaban, aunque se
            // hubiera devuelto absolutamente todo lo que habia. El numero que manda es cuantas
            // copias existen, no cuantas imagenes tiene la app.
            guard let d = fm.contents(atPath: origen), !d.isEmpty else { continue }
            conCopia += 1
            guard fm.fileExists(atPath: im.id) else { continue }

            // ATOMICO, igual que el camino de ida. Antes esto hacia truncate(atOffset: 0) y
            // luego write: si el write fallaba (disco lleno, o iOS matando la app), el .ktx
            // quedaba en CERO BYTES, y quien lo lee al levantar la interfaz es SpringBoard.
            // Era el fallo mas grave de toda la app, porque estaba justo en la via de vuelta:
            // lo que tiene que funcionar cuando todo lo demas ha salido mal.
            let tmp = im.id + ".iosp-rst"
            try? fm.removeItem(atPath: tmp)
            guard fm.createFile(atPath: tmp, contents: nil),
                  let th = FileHandle(forWritingAtPath: tmp) else { continue }
            do {
                try th.write(contentsOf: d)
                fsync(th.fileDescriptor)
                try th.close()
            } catch {
                try? th.close(); try? fm.removeItem(atPath: tmp); continue
            }
            guard rename(tmp, im.id) == 0 else { try? fm.removeItem(atPath: tmp); continue }
            vueltas += 1
        }
        // LA COPIA NO SE BORRA SI NO SE HA DEVUELTO TODO. Antes este removeItem estaba fuera de
        // toda condicion: con vueltas = 0 se borraba igual, el boton Restaurar desaparecia, y
        // los bytes originales (3981336 por fichero) ya no existian en ningun sitio. Era la
        // unica salida sin ordenador, y se destruia sola.
        if !enLote { trabajando = false }
        if vueltas == 0 {
            mensaje = "NO se devolvio ninguna imagen. La copia se conserva: vuelve a intentarlo."
        } else if vueltas < conCopia {
            mensaje = "Devueltas \(vueltas) de \(conCopia) copias. La copia se conserva porque faltan."
        } else {
            try? fm.removeItem(atPath: dir)
            mensaje = "\(vueltas) imagenes devueltas a su contenido original."
        }
        objectWillChange.send()
    }
}
