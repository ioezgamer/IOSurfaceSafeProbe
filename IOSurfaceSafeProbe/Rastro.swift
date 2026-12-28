//
//  Rastro.swift
//  Apunta por donde pasa la app en un fichero que se lee desde Archivos, sin ordenador.
//
//  POR QUE EXISTE. La app se cierra al abrir la pestana Tweaks y no hay informe de cierre
//  disponible: el duenyo no tiene ordenador. Se lanzaron cinco busquedas en paralelo sobre el
//  codigo, con lentes distintas, y la verificacion tumbo 14 de 16 hipotesis. Las dos que
//  sobrevivieron no dan una causa: demuestran que el ultimo cambio es INALCANZABLE en una
//  instalacion nueva, porque todo el cuelga de "destinos" y esa rama solo se pinta cuando
//  contenedoresCache no es nil. O sea:
//
//      el codigo que cambio no puede ejecutarse,
//      y el codigo que se ejecuta no cambio.
//
//  Sin un dato del aparato no se puede ir mas lejos sin inventar. Asi que la app se lo apunta
//  ella misma, y el fichero queda en Documents: Archivos > En mi iPhone > CacheWipe >
//  rastro.txt. UIFileSharingEnabled esta forzado en scripts/preparar-bundle.sh, asi que la
//  carpeta se ve sin conectar nada.
//
//  SOLO ESCRIBE EN SU PROPIO CONTENEDOR. No toca nada del sistema.
//

import Foundation
import Darwin
import os

enum Rastro {

    static var ruta: String {
        let d = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first?.path
            ?? NSTemporaryDirectory()
        return d + "/rastro.txt"
    }

    private static let candado = NSLock()
    private static var vistos = Set<String>()

    /// Se escribe con open/write/close y O_APPEND, no con los metodos de Foundation. Un cierre
    /// por senal no vacia los buffers, y una linea que se quedo en memoria no sirve de nada:
    /// justo la ultima, que es la que dice donde murio, seria la que se pierde.
    static func pon(_ linea: String) {
        // Los dos verdugos posibles mandan SIGKILL y ninguno se puede capturar: el vigilante,
        // por tener el hilo principal parado, y jetsam, por memoria. Se distinguen por este
        // numero: si va cayendo hasta cerca de cero, fue jetsam; si se queda alto y el rastro
        // se corta en seco, fue el vigilante.
        let libre = os_proc_available_memory() / (1024 * 1024)
        let s = String(format: "%.3f  [%ld MB libres]  %@\n",
                       Date().timeIntervalSince1970, libre, linea)
        guard let d = s.data(using: .utf8) else { return }
        candado.lock()
        defer { candado.unlock() }
        let fd = open(ruta, O_WRONLY | O_CREAT | O_APPEND, 0o644)
        guard fd >= 0 else { return }
        _ = d.withUnsafeBytes { p in write(fd, p.baseAddress, p.count) }
        close(fd)
    }

    /// Un hito se apunta UNA sola vez. El body de una vista se reevalua constantemente y sin
    /// esto el fichero se llena de la misma linea repetida, tapando la unica que importa.
    static func hito(_ clave: String) {
        candado.lock()
        let nuevo = vistos.insert(clave).inserted
        candado.unlock()
        if nuevo { pon(clave) }
    }

    static func empezarDeCero() {
        try? FileManager.default.removeItem(atPath: ruta)
        candado.lock()
        vistos.removeAll()
        candado.unlock()
        pon("=== arranque ===")
    }

    // MARK: - El cazador

    /// Dentro de un manejador de senal solo se puede llamar a lo que es seguro ahi. open, write
    /// y close lo son; Foundation, interpolar una cadena y reservar memoria NO. Por eso la ruta
    /// y los mensajes se preparan ANTES, aqui, y el manejador se limita a copiar bytes ya
    /// hechos a un descriptor.
    private static var rutaC: UnsafeMutablePointer<CChar>?
    private static var mensajes: UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>?

    static func instalarCazador() {
        rutaC = strdup(ruta)

        let m = UnsafeMutablePointer<UnsafeMutablePointer<CChar>?>.allocate(capacity: 32)
        m.initialize(repeating: nil, count: 32)
        let nombres: [(Int32, String)] = [
            (SIGSEGV, "SIGSEGV acceso a memoria invalida"),
            (SIGBUS,  "SIGBUS direccion mal alineada o fuera"),
            (SIGILL,  "SIGILL instruccion invalida"),
            (SIGFPE,  "SIGFPE aritmetica"),
            (SIGABRT, "SIGABRT abort, normalmente un fatalError o un force-unwrap de nil"),
            (SIGTRAP, "SIGTRAP trampa, normalmente un desbordamiento o un indice fuera de rango"),
        ]
        for (s, n) in nombres where s >= 0 && s < 32 {
            m[Int(s)] = strdup("MUERE POR " + n + "\n")
        }
        mensajes = m

        for (s, _) in nombres {
            signal(s) { n in
                if let p = Rastro.rutaC {
                    let fd = open(p, O_WRONLY | O_CREAT | O_APPEND, 0o644)
                    if fd >= 0 {
                        if n >= 0, n < 32, let msg = Rastro.mensajes?[Int(n)] {
                            _ = write(fd, msg, strlen(msg))
                        }
                        close(fd)
                    }
                }
                // Devolver la senal a su comportamiento normal y relanzarla, para que el
                // sistema genere igualmente su propio informe si alguna vez se puede leer.
                signal(n, SIG_DFL)
                raise(n)
            }
        }

        NSSetUncaughtExceptionHandler { e in
            Rastro.pon("MUERE POR EXCEPCION \(e.name.rawValue): \(e.reason ?? "sin motivo")")
            for l in e.callStackSymbols.prefix(14) { Rastro.pon("    " + l) }
        }
    }
}
