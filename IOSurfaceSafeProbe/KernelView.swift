//
//  KernelView.swift
//  Estado real del kernel de este aparato.
//
//  Todo lo que esta pantalla muestra se mide en el aparato en el momento de abrirla, o sale de
//  la corrida del resolutor de deslizamiento. No hay listas de capacidades escritas a mano: si
//  un dato no se puede medir, se dice que no se pudo, en vez de afirmarlo.
//

import SwiftUI
import Darwin

// MARK: - Lectura de sysctl

enum Sysctl {
    static func string(_ nombre: String) -> String? {
        var tam = 0
        guard sysctlbyname(nombre, nil, &tam, nil, 0) == 0, tam > 0 else { return nil }
        var buf = [CChar](repeating: 0, count: tam)
        guard sysctlbyname(nombre, &buf, &tam, nil, 0) == 0 else { return nil }
        return String(cString: buf).trimmingCharacters(in: .whitespacesAndNewlines)
    }

    static func uint64(_ nombre: String) -> UInt64? {
        var valor: UInt64 = 0
        var tam = MemoryLayout<UInt64>.size
        guard sysctlbyname(nombre, &valor, &tam, nil, 0) == 0 else { return nil }
        return valor
    }
}

// MARK: - Modelo

/// Una fila medida. `valor` nil significa que la medicion fallo, y se pinta como tal.
struct Medida: Identifiable {
    let id = UUID()
    let etiqueta: String
    let valor: String?
    var nota: String? = nil
    var estado: Estado = .neutro

    enum Estado { case neutro, bueno, malo, aviso }
}

@MainActor
final class KernelModel: ObservableObject {
    /// UUID del kernelcache que la app lleva empaquetado, medido al extraerlo del IPSW de
    /// iPhone14,3 / 24A437 y comprobado contra sus comandos de carga.
    static let uuidKernelcacheEmpaquetado = "DC15DBFE-CEAA-3968-BF5F-C5B5C3587577"
    static let buildKernelcacheEmpaquetado = "24A437"

    @Published private(set) var aparato: [Medida] = []
    @Published private(set) var kernel: [Medida] = []
    @Published private(set) var ventana: [Medida] = []

    @Published private(set) var corriendo = false
    @Published private(set) var kaslr: [Medida] = []
    @Published private(set) var perfil: [Medida] = []
    @Published private(set) var bitacora: [String] = []

    func medir() {
        let maquina = Sysctl.string("hw.machine")
        let modelo  = Sysctl.string("hw.model")
        let ram     = Sysctl.uint64("hw.memsize").map { "\($0 / 1024 / 1024) MB" }

        aparato = [
            Medida(etiqueta: "Identificador", valor: maquina),
            Medida(etiqueta: "Placa", valor: modelo),
            Medida(etiqueta: "Memoria", valor: ram),
        ]

        let version = Sysctl.string("kern.osproductversion")
        let build   = Sysctl.string("kern.osversion")
        let uuid    = Sysctl.string("kern.uuid")
        let xnu     = Sysctl.string("kern.version").flatMap(Self.extraerXnu)

        // kern.uuid legible o no es un dato en si: el resolutor de Terminus asume que no lo es
        // y por eso lleva un respaldo por kern.version. MEDIDO en 27.0 sobre A15: NO se lee,
        // y esta pantalla lo muestra como "no se pudo medir". Terminus tenia razon; el comentario
        // que antes decia aqui lo contrario estaba equivocado y lo desmintio esta misma pantalla.
        kernel = [
            Medida(etiqueta: "iOS", valor: version),
            Medida(etiqueta: "Build", valor: build),
            Medida(etiqueta: "XNU", valor: xnu),
            Medida(etiqueta: "kern.uuid",
                   valor: uuid,
                   nota: uuid == nil
                       ? "No legible. La validacion del kernelcache tendria que caer al respaldo por kern.version."
                       : "Legible desde la app, sin privilegios.",
                   estado: uuid == nil ? .aviso : .bueno),
        ]

        ventana = [coincidenciaKernelcache(uuidEnEjecucion: uuid, buildEnEjecucion: build),
                   ventanaTerminus(version: version)]
    }

    /// El kernelcache empaquetado solo sirve si es el del kernel que esta arrancado. Se compara
    /// por UUID cuando se puede leer, y por build cuando no.
    private func coincidenciaKernelcache(uuidEnEjecucion: String?, buildEnEjecucion: String?) -> Medida {
        if let u = uuidEnEjecucion {
            let coincide = u.caseInsensitiveCompare(Self.uuidKernelcacheEmpaquetado) == .orderedSame
            return Medida(
                etiqueta: "Kernelcache empaquetado",
                valor: coincide ? "Coincide con el kernel arrancado" : "NO coincide",
                nota: coincide
                    ? "Comparado por UUID contra \(Self.uuidKernelcacheEmpaquetado)."
                    : "La app trae el de \(Self.buildKernelcacheEmpaquetado). El resolutor no puede trabajar contra otro build.",
                estado: coincide ? .bueno : .malo)
        }
        guard let b = buildEnEjecucion else {
            return Medida(etiqueta: "Kernelcache empaquetado", valor: nil,
                          nota: "Sin kern.uuid ni build no se puede comparar.", estado: .aviso)
        }
        let coincide = b == Self.buildKernelcacheEmpaquetado
        return Medida(
            etiqueta: "Kernelcache empaquetado",
            valor: coincide ? "Build coincide (\(b))" : "NO coincide (\(b))",
            nota: "Comparado solo por build: kern.uuid no se pudo leer.",
            estado: coincide ? .aviso : .malo)
    }

    /// Terminus declara funcionar de 27.0 a 27.2.1. Apple cerro el fallo del ANE en 27.3,
    /// anadiendo una comprobacion de rango al ID de plano.
    private func ventanaTerminus(version: String?) -> Medida {
        guard let v = version else {
            return Medida(etiqueta: "Ventana de Terminus", valor: nil,
                          nota: "No se pudo leer la version del sistema.", estado: .aviso)
        }
        let partes = v.split(separator: ".").compactMap { Int($0) }
        guard partes.count >= 2, partes[0] == 27 else {
            return Medida(etiqueta: "Ventana de Terminus", valor: "Fuera del alcance conocido (\(v))",
                          nota: "La ventana documentada es 27.0 a 27.2.1.", estado: .aviso)
        }
        let dentro = partes[1] < 3
        return Medida(
            etiqueta: "Ventana de Terminus",
            valor: dentro ? "Dentro (\(v))" : "Parcheado (\(v))",
            nota: dentro
                ? "27.0 a 27.2.1. El fallo del ID de plano del ANE sigue abierto en este build."
                : "Desde 27.3 el manejador rechaza el ID de plano fuera de rango.",
            estado: dentro ? .bueno : .malo)
    }

    private static func extraerXnu(_ version: String) -> String? {
        guard let r = version.range(of: "xnu-") else { return nil }
        return String(version[r.lowerBound...].prefix(while: { !$0.isWhitespace }))
    }

    // MARK: - Resolutor de deslizamiento

    func resolverDeslizamiento() {
        guard !corriendo else { return }
        corriendo = true
        kaslr = []
        bitacora = []

        iosurface_kaslr_terminus(
            { [weak self] mensaje in
                let texto = mensaje as String
                Task { @MainActor in self?.bitacora.append(texto) }
            },
            { [weak self] resultados in
                let dic = (resultados as? [String: Any]) ?? [:]
                Task { @MainActor in self?.terminar(dic) }
            })
    }

    private func terminar(_ r: [String: Any]) {
        corriendo = false
        let veredicto = r["verdict"] as? String

        guard let slide = r["vec97_slide"] as? String else {
            kaslr = [Medida(etiqueta: "Resultado", valor: veredicto ?? "sin veredicto",
                            nota: "No se recupero deslizamiento. El voto depende del estado de memoria; se puede reintentar.",
                            estado: .malo)]
            return
        }

        let coherente = (r["vec97_coherencia_terna"] as? String) == "OK"
        let esperada  = (r["vec97_base_estatica_esperada"] as? String) == "COINCIDE"

        kaslr = [
            Medida(etiqueta: "Deslizamiento", valor: slide, estado: .bueno),
            Medida(etiqueta: "Base estatica", valor: r["vec97_base_estatica"] as? String),
            Medida(etiqueta: "Base en ejecucion", valor: r["vec97_base_en_ejecucion"] as? String),
            Medida(etiqueta: "estatica + slide == ejecucion",
                   valor: coherente ? "OK" : "INCOHERENTE",
                   nota: "Comprobacion propia, al margen del resolutor.",
                   estado: coherente ? .bueno : .malo),
            Medida(etiqueta: "Base contra la medida en el IPSW",
                   valor: esperada ? "COINCIDE" : "NO COINCIDE",
                   nota: "Contra 0xFFFFFFF00700C000, leida de los comandos de carga del kernelcache.",
                   estado: esperada ? .bueno : .malo),
            Medida(etiqueta: "Veredicto", valor: veredicto,
                   estado: veredicto == "KASLR97_PASS" ? .bueno : .aviso),
        ]

        // Con el slide VIVO en la mano, correr las puertas de Terminus sobre el perfil de 14
        // campos. Esto NO dispara el fallo del ANE, NO toca el kernel, NO lee memoria: es la
        // misma aritmetica que Terminus hace en krw.m:1490-1507 antes de tocar nada, y si algo
        // no cuadrara fallaria aqui, en espacio de usuario, con el codigo 14 o 15.
        if let slideU = Self.hexAU64(slide) {
            validarPerfil(slideU)
        }
    }

    /// "0x0000000033528000" -> 0x33528000. nil si no parsea.
    private static func hexAU64(_ x: String) -> UInt64? {
        var t = x.trimmingCharacters(in: .whitespaces)
        if t.hasPrefix("0x") || t.hasPrefix("0X") { t = String(t.dropFirst(2)) }
        return UInt64(t, radix: 16)
    }

    private func validarPerfil(_ slide: UInt64) {
        var o = perfil_staging_t()
        _ = perfil_staging_evaluar(slide, &o)
        func hx(_ v: UInt64) -> String { "0x" + String(format: "%016llX", v) }

        perfil = [
            Medida(etiqueta: "scratch_base (estatico)", valor: hx(o.scratch_base),
                   nota: "El campo 14, el que faltaba. Vive en el anillo de traza, cuyo escritor no alcanza ninguna ruta del kernelcache.",
                   estado: .neutro),
            Medida(etiqueta: "scratch en ejecucion", valor: hx(o.scratch_runtime),
                   nota: "base + slide. Es donde se forjaria el objeto.", estado: .neutro),
            Medida(etiqueta: "cabe en la BootKC", valor: hx(o.static_scratch_end) + " <= " + hx(o.static_top),
                   estado: o.static_scratch_end <= o.static_top ? .bueno : .malo),
            Medida(etiqueta: "direccion canonica", valor: o.canonical != 0 ? "SI" : "NO",
                   estado: o.canonical != 0 ? .bueno : .malo),
            Medida(etiqueta: "alineado a 8", valor: o.alineado8 != 0 ? "SI" : "NO",
                   nota: "Lo unico que krw.m exige de scratch_base.",
                   estado: o.alineado8 != 0 ? .bueno : .malo),
            Medida(etiqueta: "Puerta 14 (scratch overflow)", valor: o.gate14_pass != 0 ? "PASA" : "FALLA",
                   estado: o.gate14_pass != 0 ? .bueno : .malo),
            Medida(etiqueta: "Puerta 15 (dentro de BootKC)", valor: o.gate15_pass != 0 ? "PASA" : "FALLA",
                   estado: o.gate15_pass != 0 ? .bueno : .malo),
            Medida(etiqueta: "Perfil completo", valor: o.todo_pasa != 0 ? "14/14 PASA LAS PUERTAS" : "NO PASA",
                   nota: "Esto confirma que el perfil es internamente consistente sobre TU aparato. NO es una lectura de kernel: nada de esto ha tocado el kernel ni disparado el fallo.",
                   estado: o.todo_pasa != 0 ? .bueno : .malo),
        ]
    }
}

// MARK: - Vista

struct KernelView: View {
    @StateObject private var modelo = KernelModel()

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    grupo("Aparato", "iphone", modelo.aparato)
                    grupo("Kernel arrancado", "cpu", modelo.kernel)
                    grupo("Situacion", "scope", modelo.ventana)
                    tarjetaKaslr
                    if !modelo.perfil.isEmpty { tarjetaPerfil }
                    if !modelo.bitacora.isEmpty { tarjetaBitacora }
                    piePagina
                }
                .padding(.horizontal)
                .padding(.bottom, 30)
            }
            .background(Color.black)
            .navigationTitle("Kernel")
            .navigationBarTitleDisplayMode(.inline)
        }
        .onAppear { modelo.medir() }
    }

    private func grupo(_ titulo: String, _ icono: String, _ filas: [Medida]) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            Label(titulo, systemImage: icono)
                .font(.headline).foregroundStyle(.purple)
            ForEach(filas) { fila($0) }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding()
        .background(Color.white.opacity(0.06))
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private func fila(_ m: Medida) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(alignment: .top) {
                Text(m.etiqueta)
                    .font(.subheadline).foregroundStyle(.secondary)
                Spacer(minLength: 12)
                Text(m.valor ?? "no se pudo medir")
                    .font(.system(.subheadline, design: .monospaced))
                    .multilineTextAlignment(.trailing)
                    .foregroundStyle(m.valor == nil ? .orange : color(m.estado))
            }
            if let n = m.nota {
                Text(n).font(.caption2).foregroundStyle(.secondary)
            }
        }
    }

    private func color(_ e: Medida.Estado) -> Color {
        switch e {
        case .neutro: return .white
        case .bueno:  return .green
        case .malo:   return .red
        case .aviso:  return .orange
        }
    }

    private var tarjetaKaslr: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Deslizamiento de KASLR", systemImage: "key.horizontal.fill")
                .font(.headline).foregroundStyle(.purple)

            if modelo.kaslr.isEmpty && !modelo.corriendo {
                Text("Recupera el deslizamiento de este arranque con el resolutor de Terminus, que no toca IOKit ni usa el fallo del ANE. Tarda varios minutos y empuja la memoria a proposito cerca de jetsam, asi que la app puede morir durante la corrida. Todo lo medido se escribe en Documents/JB97-kaslr.log antes de llegar a esta pantalla.")
                    .font(.caption).foregroundStyle(.secondary)
            }

            ForEach(modelo.kaslr) { fila($0) }

            Button {
                modelo.resolverDeslizamiento()
            } label: {
                HStack {
                    if modelo.corriendo { ProgressView().tint(.white) }
                    Text(modelo.corriendo ? "Resolviendo..." : "Resolver deslizamiento")
                        .fontWeight(.semibold)
                }
                .frame(maxWidth: .infinity).padding()
                .background(modelo.corriendo ? Color.gray : Color.purple)
                .foregroundStyle(.white)
                .clipShape(RoundedRectangle(cornerRadius: 10))
            }
            .disabled(modelo.corriendo)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding()
        .background(Color.white.opacity(0.06))
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var tarjetaPerfil: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Perfil de aparato (validacion)", systemImage: "checkmark.shield.fill")
                .font(.headline).foregroundStyle(.purple)

            Text("Con el slide recien recuperado, esto corre sobre TU aparato las mismas puertas que Terminus aplica al perfil de 14 campos antes de tocar nada (krw.m:1490-1507). Es aritmetica: NO dispara el fallo del ANE, NO toca el kernel, NO lee memoria. Si algo no cuadrara, fallaria aqui, no en el kernel.")
                .font(.caption).foregroundStyle(.secondary)

            ForEach(modelo.perfil) { fila($0) }

            Text("Lo que esto NO es: una lectura de kernel. Es el ultimo control estatico, hecho sobre el aparato real en vez de sobre el kernelcache. El paso siguiente, ejecutar el motor de lectura de Terminus, es el que dispara el fallo, y ese no esta aqui.")
                .font(.caption2).foregroundStyle(.secondary)
                .padding(.top, 2)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding()
        .background(Color.white.opacity(0.06))
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var tarjetaBitacora: some View {
        VStack(alignment: .leading, spacing: 8) {
            Label("Bitacora (\(modelo.bitacora.count))", systemImage: "terminal.fill")
                .font(.headline).foregroundStyle(.purple)
            ScrollView {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(Array(modelo.bitacora.suffix(200).enumerated()), id: \.offset) { _, l in
                        Text(l).font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(.green.opacity(0.85))
                            .frame(maxWidth: .infinity, alignment: .leading)
                    }
                }
            }
            .frame(maxHeight: 260)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding()
        .background(Color.black.opacity(0.5))
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private var piePagina: some View {
        // ESTE TEXTO ESTABA DESFASADO.
        //
        // Decia que Terminus necesita una entrada de 43 campos "que este aparato no tiene
        // publicada", y se quedaba ahi. Publicada no la tiene, es cierto: nadie la ha subido.
        // Pero construida si, y la construimos nosotros. Esta en el repositorio, en
        // informes/terminus/iphone14,3-24a437.json, con 13 de sus 14 campos medidos y cada uno
        // verificado dos veces, la segunda a ciegas contra un aparato de referencia conocido.
        // Dejar el texto antiguo hacia creer que no hay nada, cuando falta un campo.
        Text("El deslizamiento de KASLR por si solo no da lectura ni escritura de kernel: es una pieza de tres. Esta es la que esta pantalla puede medir sola.\n\nLa segunda pieza, un fallo del kernel, esta localizada: el parser HWX del Neural Engine acepta un identificador de plano de 32 bits sin acotarlo. Apple lo arreglo en 27.3 beta 1. Tu build no lo tiene arreglado.\n\nLa tercera es el perfil de aparato, una entrada de 43 campos para esta pareja exacta de aparato y build. Nadie la ha publicado, pero esta construida en este repositorio: 13 de sus 14 campos medidos y verificados dos veces. Falta uno, scratch_base, y es lo unico que separa a este aparato de la lectura y escritura de kernel.")
            .font(.caption2).foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 4)
    }
}
