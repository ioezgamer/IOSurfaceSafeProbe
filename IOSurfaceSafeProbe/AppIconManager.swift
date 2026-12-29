import SwiftUI
import UIKit

/// Iconos alternativos de la PROPIA app, por la API publica de Apple.
///
/// Esto es lo unico del apartado de personalizacion que esta soportado del todo: no depende de
/// ningun fallo, no escribe fuera del contenedor y no se rompe cuando Apple parchea nada.
/// Solo cambia el icono de CacheWipe. No toca el de ninguna otra app ni el Dock.
///
/// Las entradas CFBundleIcons del Info.plist las genera actool desde las claves
/// ASSETCATALOG_COMPILER_* de project.yml. El identificador que se le pasa a
/// `setAlternateIconName:` es el nombre del `.appiconset`, letra por letra.
struct OpcionIcono: Identifiable, Hashable {
    /// `nil` significa el icono primario.
    let asset: String?
    let miniatura: String
    let nombre: String
    let detalle: String

    var id: String { asset ?? "__primario__" }
}

@MainActor
final class AppIconManager: ObservableObject {
    static let shared = AppIconManager()

    /// Nombre del icono alternativo puesto ahora mismo; `nil` = el primario.
    /// Se lee SIEMPRE del sistema, nunca de un estado guardado, porque una reinstalacion
    /// de SideStore cada 7 dias puede devolver el icono al primario sin avisar.
    @Published private(set) var actual: String?
    @Published private(set) var soportado: Bool
    @Published private(set) var ultimoError: String = ""
    @Published private(set) var cambiando: Bool = false

    static let opciones: [OpcionIcono] = [
        OpcionIcono(asset: nil, miniatura: "PrevAppIcon",
                    nombre: "Morado", detalle: "El original"),
        OpcionIcono(asset: "AppIconRojo", miniatura: "PrevAppIconRojo",
                    nombre: "Rojo", detalle: "Alto contraste"),
        OpcionIcono(asset: "AppIconVerde", miniatura: "PrevAppIconVerde",
                    nombre: "Verde", detalle: "Terminal"),
        OpcionIcono(asset: "AppIconAmbar", miniatura: "PrevAppIconAmbar",
                    nombre: "Ambar", detalle: "Calido"),
        OpcionIcono(asset: "AppIconSigilo", miniatura: "PrevAppIconSigilo",
                    nombre: "Sigilo", detalle: "Gris neutro, poco llamativo"),
    ]

    private init() {
        soportado = UIApplication.shared.supportsAlternateIcons
        actual = UIApplication.shared.alternateIconName
    }

    /// Vuelve a leer del sistema cual esta puesto. Llamalo al abrir la vista.
    func refrescar() {
        soportado = UIApplication.shared.supportsAlternateIcons
        actual = UIApplication.shared.alternateIconName
    }

    func estaPuesto(_ opcion: OpcionIcono) -> Bool {
        actual == opcion.asset
    }

    /// Aplica un icono. `asset` a `nil` vuelve al primario.
    ///
    /// iOS muestra SIEMPRE una alerta del sistema al cambiar el icono y no hay forma
    /// soportada de evitarla. Lo que circula para quitarla es API privada: no se usa aqui,
    /// porque rompe la app en cuanto Apple cambia el selector y no aporta nada.
    func aplicar(_ asset: String?) {
        guard soportado else {
            ultimoError = "Este aparato no admite iconos alternativos."
            return
        }
        guard asset != UIApplication.shared.alternateIconName else { return }

        cambiando = true
        ultimoError = ""
        UIApplication.shared.setAlternateIconName(asset) { [weak self] error in
            // El callback puede llegar fuera del hilo principal.
            Task { @MainActor in
                guard let self = self else { return }
                self.cambiando = false
                if let error = error {
                    self.ultimoError = error.localizedDescription
                }
                // Se relee del sistema en lugar de dar por hecho que se aplico: si fallo,
                // `actual` tiene que seguir reflejando lo que hay de verdad.
                self.actual = UIApplication.shared.alternateIconName
            }
        }
    }
}
