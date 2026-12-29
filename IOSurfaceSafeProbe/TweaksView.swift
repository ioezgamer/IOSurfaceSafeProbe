import SwiftUI
import UIKit
import PhotosUI

struct TweaksView: View {
    @StateObject private var gestalt = GestaltManager.shared
    @StateObject private var sb = AlcanceProbe()
    @StateObject private var mk = MarcadorTheme()
    @StateObject private var br = BarridoContenedores()
    @StateObject private var pf = PrefsProbe()
    @StateObject private var lz = LanzamientoTheme()
    @State private var confirmarLZ = false
    @State private var confirmarLZTodas = false
    @State private var confirmarLZTodasVuelta = false
    @State private var fotoItem: PhotosPickerItem?
    @State private var discoImg: UIImage?
    @State private var discoDe: BuscadorSuperficies.Superficie?
    @State private var discoMsg = ""
    @StateObject private var bs = BuscadorSuperficies()
    @StateObject private var bg = BuscadorGenerados()
    @StateObject private var ts = TemaSuperficie()
    @StateObject private var tsis = TerritorioSistema()
    @StateObject private var nota = NotaBloqueo()
    @State private var abrirSistema = false
    @State private var abrirHerramientas = false
    @State private var superficieElegida: BuscadorSuperficies.Superficie?
    @State private var confirmarSuperficie = false
    @State private var confirmarMK = false
    @State private var confirmarGP = false
    @State private var confirmarRevertirGP = false
    @ObservedObject private var iconos = AppIconManager.shared
    @State private var searchText = ""
    @State private var showApplyConfirm = false
    @State private var showRestoreConfirm = false
    @State private var showForceConfirm = false
    @State private var showRespringConfirm = false
    @State private var showEligibilityConfirm = false
    @State private var showImmutableConfirm = false
    @State private var expandedCategory: TweakCategory? = .display

    private var pendingCount: Int {
        gestalt.tweakStates.filter(\.isModified).count
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                // EL ORDEN DE ANTES era el de cuando se escribio cada cosa: el estado iba el
                // OCTAVO, detras de las siete tarjetas que describe, y lo primero que se veia
                // era cambiar el icono de esta app, que es lo mas marginal que hay aqui. Las
                // tres cosas que de verdad funcionan estaban desperdigadas con herramientas de
                // diagnostico en medio.
                //
                // Ahora la pantalla sigue el recorrido real: preparar -> elegir el tema ->
                // elegir donde ponerlo -> deshacerlo si no gusta. Y mientras el telefono no
                // este preparado NO se pintan ocho tarjetas apagadas: se pinta lo unico que
                // hay que hacer.
                VStack(spacing: 16) {
                    let _ = Rastro.hito("body: entra, preparado=\(sb.contenedoresCache != nil)")
                    if sb.contenedoresCache == nil {
                        let _ = Rastro.hito("body: prepararCard")
                        prepararCard
                        let _ = Rastro.hito("body: iconosCard (sin preparar)")
                        iconosCard          // lo unico que funciona sin preparar nada
                    } else {
                        let _ = Rastro.hito("body: barraEstado")
                        barraEstado
                        let _ = Rastro.hito("body: temaCard")
                        temaCard            // la foto, UNA vez, para todos los destinos
                        let _ = Rastro.hito("body: destinos")
                        destinos
                        let _ = Rastro.hito("body: deshacerCard")
                        deshacerCard
                        let _ = Rastro.hito("body: iconosCard")
                        iconosCard
                    }
                    let _ = Rastro.hito("body: notaCard")
                    notaCard
                    let _ = Rastro.hito("body: ajustesSistema")
                    ajustesSistema
                    herramientas
                }
                .padding(.horizontal)
                .padding(.bottom, 30)
            }
            .background(Color(.systemGroupedBackground))
            .navigationTitle("Tweaks")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        if gestalt.gestaltAccessible {
                            Button {
                                showForceConfirm = true
                            } label: {
                                Label("Reescribir todos los ajustes", systemImage: "arrow.triangle.2.circlepath")
                            }
                            Button {
                                showImmutableConfirm = true
                            } label: {
                                Label("Bloquear el fichero del sistema", systemImage: "lock.shield")
                            }
                            Button {
                                showEligibilityConfirm = true
                            } label: {
                                Label("Forzar Apple Intelligence", systemImage: "brain")
                            }
                            Divider()
                            Button {
                                showRespringConfirm = true
                            } label: {
                                Label("Reiniciar la pantalla de inicio", systemImage: "arrow.clockwise.circle")
                            }
                        }
                        if gestalt.hasBackup {
                            Divider()
                            Button(role: .destructive) {
                                showRestoreConfirm = true
                            } label: {
                                Label("Devolver los ajustes del sistema", systemImage: "arrow.uturn.backward")
                            }
                        }
                        Button {
                            gestalt.loadGestalt()
                        } label: {
                            Label("Releer el fichero del sistema", systemImage: "arrow.clockwise")
                        }
                    } label: {
                        Label("Sistema", systemImage: "gearshape.2")
                            .font(.subheadline)
                    }
                }
            }
            .task {
                // Lo que antes corria en el init del @StateObject, ahora aqui y asincrono.
                await nota.mirar()
            }
            .onAppear {
                Rastro.pon("onAppear: entra")
                iconos.refrescar()
                Rastro.pon("onAppear: iconos.refrescar() volvio")
                gestalt.loadGestalt()
                Rastro.pon("onAppear: gestalt.loadGestalt() volvio")
            }
            .overlay { loadingOverlay }
            .confirmationDialog("Aplicar los cambios?", isPresented: $showApplyConfirm, titleVisibility: .visible) {
                Button("Aplicar \(pendingCount) ajustes", role: .destructive) {
                    gestalt.applyChanges()
                }
                Button("Cancelar", role: .cancel) {}
            } message: {
                Text("Modifica la cache de MobileGestalt. Reescribe el plist entero y hace falta reiniciar.\n\nCORRECCION IMPORTANTE: en una version anterior dije que aplicar NO marcaba el plist como inmutable. ERA FALSO. writeGestalt hacia chflags(path, UF_IMMUTABLE) justo despues de escribir, en CADA aplicacion. Ya esta quitado: ahora aplicar DESBLOQUEA el fichero, y bloquearlo es solo el boton deliberado. Si aplicaste algun tweak con una version anterior, el plist quedo inmutable; esta version lo desbloquea al aplicar de nuevo.\n\nCADA TWEAK LLEVA AHORA SU ETIQUETA DE RIESGO, sacada de comparar las 21 claves contra Nugget, Cowabunga, GestaltX, Erosion, Samae, Facet, mdc0 y hotd0g: 3 SEGURO, 4 REVERSIBLE, 6 PELIGROSO y 8 SIN IDENTIFICAR. Esas 8 no aparecen en ningun repo conocido: nadie puede decir que escriben.\n\nDOS ESTAN BLOQUEADOS A NIVEL DE ESCRITURA, no solo avisados. Dynamic Island mete un entero encima de ArtworkTraits, que es un DICCIONARIO que leen CoreUI y SpringBoard al levantar la interfaz. Always On Display escribe solo una de las dos claves que van siempre juntas. Esos dos no se escriben aunque los actives.\n\nY EL RESPALDO NO ES UNA RED: el .cachewipe-backup es un fichero inventado por esta app. iOS no sabe que existe y no lo restaura al arrancar. Solo sirve si el aparato ya arranca.")
            }
            .confirmationDialog("Devolver los ajustes del sistema?", isPresented: $showRestoreConfirm, titleVisibility: .visible) {
                Button("Devolver los originales", role: .destructive) {
                    gestalt.restoreBackup()
                }
                Button("Cancelar", role: .cancel) {}
            } message: {
                Text("This will undo all MobileGestalt modifications and restore the original plist. Reboot required.")
            }
            .confirmationDialog("Reescribir todos los ajustes?", isPresented: $showForceConfirm, titleVisibility: .visible) {
                Button("Reescribir todos", role: .destructive) {
                    gestalt.forceRewrite()
                }
                Button("Cancelar", role: .cancel) {}
            } message: {
                Text("Reescribe en CacheExtra todos los tweaks activos.\n\nESTE TEXTO DECIA 'keeps CacheData intact' Y ERA FALSO: tanto Aplicar como esto parchean dos ranuras DENTRO de CacheData. El indice de esas ranuras salia de una heuristica que devolvia el primer entero plausible que encontrara, sin comprobar nada; ahora se exige que todos los candidatos coincidan y que la ranura contenga ya un 0 o un 1, y si no se cumple NO se toca CacheData. Un tweak que no surte efecto es molesto; una ranura ajena corrompida la lee SpringBoard al arrancar.")
            }
            // ESTE DIALOGO MENTIA, Y EN INGLES.
            //
            // Decia "Restarts SpringBoard to apply changes without a full reboot. The app will
            // close." Dos falsedades en una frase. La app NO se cierra: nada en el codigo la
            // cierra. Y lo mas probable es que SpringBoard tampoco se reinicie, porque respring()
            // hace posix_spawn de /usr/bin/killall, y una app en el cajon de arena de iOS no
            // puede lanzar procesos ni matar demonios del sistema: la llamada se rechaza.
            //
            // Se deja el boton, porque medir el rechazo tambien es informacion y no rompe nada,
            // pero ahora el texto dice lo que pasa de verdad y cual es la via que si funciona.
            .confirmationDialog("Intentar reiniciar la pantalla de inicio?", isPresented: $showRespringConfirm, titleVisibility: .visible) {
                Button("Intentarlo") {
                    gestalt.respring()
                }
                Button("Cancelar", role: .cancel) {}
            } message: {
                Text("Esto INTENTA reiniciar SpringBoard lanzando killall. Una app en el cajon de arena de iOS normalmente no puede hacerlo, asi que lo esperable es que falle y te lo diga.\n\nNo cierra esta app, pase lo que pase. En una version anterior el texto decia que si, y era falso.\n\nLa via que SI aplica los cambios es reiniciar el telefono entero. Si acabas de tocar algo del sistema, reinicia y comprueba.")
            }
            .confirmationDialog("Forzar Apple Intelligence?", isPresented: $showEligibilityConfirm, titleVisibility: .visible) {
                if gestalt.hayCopiaEligibility {
                    Button("Devolver el original") { gestalt.restoreEligibility() }
                }
                Button("Forzar Apple Intelligence", role: .destructive) {
                    gestalt.writeEligibility()
                }
                Button("Cancelar", role: .cancel) {}
            } message: {
                Text("Busca el contenedor de eligibility en SystemGroup y escribe encima un diccionario que dice que este aparato admite Apple Intelligence. Puede no servir de nada si el demonio no lee de una ruta de contenedor.\n\nAHORA SE GUARDA COPIA del plist original antes de pisarlo, y si la copia no se puede guardar NO se escribe nada. Antes no habia copia ni camino de vuelta: el contenido anterior, que son los dominios reales de tu aparato, se perdia para siempre. Era el unico sitio de la app que escribia a ciegas sobre un fichero del sistema.")
            }
            .confirmationDialog("Bloquear el fichero del sistema?", isPresented: $showImmutableConfirm, titleVisibility: .visible) {
                Button("Quitar el bloqueo") {
                    gestalt.clearImmutable()
                }
                Button("Bloquear el fichero", role: .destructive) {
                    gestalt.setImmutable()
                }
                Button("Cancelar", role: .cancel) {}
            } message: {
                Text("NO LO PULSES SIN LEER ESTO. Pone UF_IMMUTABLE en el plist de MobileGestalt para que iOS no lo reescriba al reiniciar. El problema es la combinacion: si el plist queda MAL y ademas INMUTABLE, ya no se puede corregir ni borrar, porque FileManager no borra un fichero con esa marca. Quitar la marca necesita que la app arranque, y la app necesita que el aparato arranque. Sin ordenador no hay segunda via. Si vas a usarlo: aplica, REINICIA, comprueba que todo va bien, y solo entonces bloquea.")
            }
        }
    }

    // MARK: - Header

    // MARK: - Icono de la app
    //
    // Unica via de personalizacion de esta pantalla que esta soportada del todo por Apple:
    // no depende de ningun fallo y no se rompe cuando Apple parchea nada. Va la primera, y
    // separada de la de MobileGestalt, porque son cosas distintas: gestalt NO toca iconos.
    /// Imagen de lanzamiento: lo que se ve al abrir una app y su tarjeta en el conmutador.
    /// Busca por su cuenta todas las carpetas de imagenes escribibles del aparato. Es la
    /// respuesta a "mas tweaks": en vez de ir adivinando cual es la siguiente superficie, que
    /// la app las encuentre todas.
    /// Caches GENERADOS por el aparato, que es otra busqueda que "carpetas con imagenes".
    private var generadosCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Caches generados aqui", systemImage: "cpu")
                    .font(.headline)
                Spacer()
                if bg.buscando { ProgressView() }
            }

            Text("Tematizar los fondos de WhatsApp no se vio por ningun lado, y mirando los nombres de fichero de las 27 superficies «de apariencia» todas resultaron ser contenido DESCARGADO: paquetes con nombre UUID, carpetas por numero de version, campanas. Lo descargado el servidor lo repone.\n\nLas dos que SI funcionan aqui no se bajan de ningun lado: TelephonyUI-10 lo dibuja el Telefono y las instantaneas de SplashBoard las hace SpringBoard. Esto busca esa clase: puntua cada carpeta por huellas de haberse fabricado en este aparato (bundle id de app instalada, indice de generacion, escena, escala o pixeles de esta pantalla) y resta las de descarga.\n\nCada candidata trae SUS RAZONES, para que la puntuacion se pueda discutir. SOLO LEE.")
                .font(.caption).foregroundStyle(.secondary)

            if bg.buscando {
                ProgressView(value: bg.progreso)
                Text(bg.estado).font(.caption2).foregroundStyle(.secondary)
            } else if !bg.estado.isEmpty {
                Text(bg.estado).font(.caption).foregroundStyle(.secondary)
            }

            ForEach(Array(bg.candidatas.prefix(25))) { c in
                VStack(alignment: .leading, spacing: 2) {
                    HStack {
                        Text("\(c.puntos) pts").font(.caption2).fontWeight(.bold)
                            .foregroundStyle(c.puntos >= 4 ? Color.green : Color.secondary)
                        Text(c.app).font(.caption).fontWeight(.medium).lineLimit(1)
                        Spacer()
                        Text("\(c.ficheros) · \(c.mediaKB) KB")
                            .font(.caption2).foregroundStyle(.secondary)
                    }
                    Text(rutaDentroDelContenedor2(c))
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundStyle(.secondary).lineLimit(1).truncationMode(.head)
                    ForEach(c.razones, id: \.self) { r in
                        Text("· " + r).font(.system(size: 8)).foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 4)
            }

            if !bg.informe.isEmpty {
                DisclosureGroup("Informe completo (copiable)") {
                    Text(bg.informe)
                        .font(.system(size: 9, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .font(.caption)
            }

            Button { bg.buscar(contenedores: sb.contenedoresCache) } label: {
                Text(bg.candidatas.isEmpty ? "Buscar caches generados" : "Volver a buscar")
                    .fontWeight(.semibold)
                    .frame(maxWidth: .infinity).padding(.vertical, 10)
            }
            .buttonStyle(.borderedProminent)
            .disabled(bg.buscando || ts.trabajando || sb.contenedoresCache == nil)

            if sb.contenedoresCache == nil {
                Text("Antes hay que escanear contenedores, arriba.")
                    .font(.caption2).foregroundStyle(.orange)
            }
        }
        .padding()
        .background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    private func rutaDentroDelContenedor2(_ c: BuscadorGenerados.Candidata) -> String {
        // La ruta ya viene absoluta; se recorta por el marcador de contenedor, que es donde
        // empieza lo que distingue una carpeta de otra.
        if let r = c.id.range(of: "/Application/") {
            let resto = String(c.id[r.upperBound...])
            // Fuera el UUID del contenedor, que no dice nada.
            if let barra = resto.firstIndex(of: "/") {
                return String(resto[resto.index(after: barra)...])
            }
        }
        return c.id
    }

    /// Lee un fichero REAL de la carpeta y lo dibuja. Hasta ahora no habia forma de saber que
    /// se habia escrito: solo se veia lo que la app decidiera dibujar despues, y eso no basta.
    /// Pintamos 108 instantaneas de Chrome y dos pestañas salieron negras; negro puede ser
    /// nuestra pintura o puede ser que la pagina sea ChatGPT en modo oscuro, y mirando la app
    /// las dos cosas son identicas. Leyendo el fichero se acaba la discusion.
    private func leerDelDisco(_ s: BuscadorSuperficies.Superficie) {
        discoDe = s
        discoImg = nil
        discoMsg = ""
        guard wq_grant(s.id) else {
            discoMsg = "El permiso de sandbox ya no esta. Vuelve a buscar superficies."
            return
        }
        let ruta = s.id + "/" + s.muestra
        guard let d = FileManager.default.contents(atPath: ruta) else {
            discoMsg = "No se pudo leer \(s.muestra)."
            return
        }
        guard let i = UIImage(data: d) else {
            discoMsg = "\(s.muestra) son \(d.count) bytes que UIImage no sabe dibujar. "
                + "Los KTX de SplashBoard son asi: se pueden pintar pero no previsualizar."
            return
        }
        discoImg = i
    }

    private func detalleSuperficie(_ s: BuscadorSuperficies.Superficie) -> String {
        "\(s.id)\n\n[\(s.clase.etiqueta)] \(s.ficheros) ficheros \(s.tipos). Solo se componen PNG y JPEG; cualquier otro formato se salta sin tocarlo.\n\nSe copian TODOS antes de tocar ninguno, y si una sola copia falla no se escribe nada. Cada imagen se compone a las medidas de su propio original y en su mismo formato, se escribe a un temporal y se renombra encima, y se relee para comprobarla.\n\nEsto NO esta probado en esta carpeta: el buscador dice que se puede escribir, no que la app lo vaya a dibujar bien. Si queda raro, Devolver los originales lo deshace byte a byte."
    }

    private var superficiesCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Buscar mas superficies", systemImage: "scope")
                    .font(.headline)
                Spacer()
                if bs.buscando { ProgressView() }
            }

            Text("Los dos tweaks que funcionan en este aparato, el teclado del marcador y la imagen de lanzamiento, se encontraron a mano. Los dos funcionan por el mismo motivo: son FICHEROS DE IMAGEN que iOS lee directo del disco, no preferencias. Cualquier otra carpeta de imagenes escribible es, por lo mismo, otro tweak posible.\n\nEsto recorre los contenedores y saca las que encuentra, con un tope de 4000 ficheros por contenedor que el informe confiesa cuando se alcanza. SOLO LEE: no escribe, no toca, no renombra. Lo que encuentre es una lista de candidatos, no de tweaks probados.")
                .font(.caption).foregroundStyle(.secondary)

            if bs.buscando {
                ProgressView(value: bs.progreso)
                Text(bs.estado).font(.caption).foregroundStyle(.secondary)
            } else if !bs.estado.isEmpty {
                Text(bs.estado).font(.caption).foregroundStyle(.secondary)
            }

            Button { bs.buscar(contenedores: sb.contenedoresCache) } label: {
                Text(sb.contenedoresCache == nil ? "Prepara el telefono primero, arriba" : "Buscar superficies temables")
                    .fontWeight(.semibold)
                    .frame(maxWidth: .infinity).padding(.vertical, 10)
            }
            .buttonStyle(.borderedProminent)
            .tint(.teal)
            .disabled(bs.buscando || ts.trabajando || sb.contenedoresCache == nil)

            if !ts.mensaje.isEmpty {
                Text(ts.mensaje).font(.caption).foregroundStyle(.secondary)
            }

            if !bs.superficies.isEmpty { superficiesTocables }

            if !bs.informe.isEmpty {
                bloqueCopiable(bs.informe, titulo: "Superficies")
            }
        }
        .padding()
        .background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    /// La fila ponia solo el ultimo tramo de la ruta, y asi dos carpetas distintas con el mismo
    /// nombre final salian identicas: WhatsApp aparecia DOS VECES como "light", siendo una
    /// WallpaperV3/light y la otra WallpaperV4/light, sin forma de saber cual era cual. Pasaba
    /// igual con los tres "frames"/"Common"/"background" de una misma app y con los dos "Image"
    /// de apps distintas. Se muestra la ruta dentro del contenedor, que es lo que las separa.
    private func rutaDentroDelContenedor(_ s: BuscadorSuperficies.Superficie) -> String {
        var r = s.id
        if r.hasPrefix(s.contenedor) { r = String(r.dropFirst(s.contenedor.count)) }
        while r.hasPrefix("/") { r = String(r.dropFirst()) }
        return r.isEmpty ? (s.id as NSString).lastPathComponent : r
    }

    /// Las superficies que de verdad se pueden tematizar, tocables. Las clasificadas como datos
    /// del usuario no salen aqui: pintar encima de sus fotos seria destruirlas.
    @ViewBuilder
    private var superficiesTocables: some View {
        let utiles = bs.superficies.filter { $0.escribible && $0.clase.seDejaTocar }
        if utiles.isEmpty {
            Text("Ninguna superficie tematizable. Las de la lista son datos tuyos o cache de red.")
                .font(.caption2).foregroundStyle(.secondary)
        } else {
            Text("TOCA UNA FILA para pintarle encima la foto que elegiste en «Tu tema», arriba del todo. Se respetan el formato y las medidas de cada fichero, y se copian TODOS antes de tocar ninguno.")
                .font(.caption2).foregroundStyle(.secondary)
            // El aviso va ANTES de la lista. Puesto detras, habia que pasar las 40 filas para
            // enterarse de que sin foto no se puede hacer nada.
            if lz.foto == nil {
                Label("Primero elige una foto arriba, en «Tu tema». Sin eso, tocar una fila no hace nada.",
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.caption2).foregroundStyle(.orange)
            }
            Text("\(utiles.count) se pueden tematizar\(utiles.count > 40 ? "; se listan las 40 primeras" : ""). Las marcadas SIN CLASIFICAR no se sabe lo que son: el buscador dice que se puede escribir ahi, nada mas.")
                .font(.caption2).foregroundStyle(.secondary)
            if let s = discoDe {
                VStack(alignment: .leading, spacing: 6) {
                    Text("LO QUE HAY EN EL DISCO AHORA MISMO")
                        .font(.system(size: 9)).fontWeight(.bold).foregroundStyle(.secondary)
                    Text("\(s.app) · \(s.muestra)")
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundStyle(.secondary).lineLimit(1).truncationMode(.head)
                    if let i = discoImg {
                        Image(uiImage: i).resizable().aspectRatio(contentMode: .fit)
                            .frame(maxHeight: 200)
                            .clipShape(RoundedRectangle(cornerRadius: 6))
                        Text("\(Int(i.size.width))x\(Int(i.size.height)) leidos del fichero")
                            .font(.system(size: 9)).foregroundStyle(.secondary)
                    } else if !discoMsg.isEmpty {
                        Text(discoMsg).font(.caption2).foregroundStyle(.orange)
                    }
                    Button("Volver a leer del disco") { leerDelDisco(s) }
                        .font(.caption).buttonStyle(.bordered)
                }
                .padding(8)
                .background(Color(.tertiarySystemGroupedBackground))
                .clipShape(RoundedRectangle(cornerRadius: 8))
            }
            ForEach(Array(utiles.prefix(40))) { s in
                Button {
                    superficieElegida = s
                    leerDelDisco(s)
                    confirmarSuperficie = true
                } label: {
                    HStack(spacing: 8) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(s.app).font(.caption).fontWeight(.medium).lineLimit(1)
                            Text(rutaDentroDelContenedor(s))
                                .font(.system(size: 9, design: .monospaced))
                                .foregroundStyle(.secondary).lineLimit(1)
                                // Por delante: la cola es la que distingue, y es la que no se
                                // puede perder al truncar.
                                .truncationMode(.head)
                            // La clase y los formatos, a la vista. La fila solo ponia el nombre
                            // de la app, asi que una carpeta sin clasificar y una reconocida se
                            // veian igual. Y si no hay PNG ni JPEG no hay nada que componer.
                            let reconocida = s.clase == .tematizable
                            Text(reconocida ? s.tipos : "SIN CLASIFICAR - " + s.tipos)
                                .font(.system(size: 8))
                                .foregroundStyle(reconocida ? Color.secondary : Color.orange)
                        }
                        Spacer()
                        Text("\(s.ficheros)").font(.caption2).foregroundStyle(.secondary)
                        if ts.tieneRespaldo(s) {
                            Image(systemName: "arrow.uturn.backward.circle.fill")
                                .font(.caption).foregroundStyle(.green)
                        }
                        // La fila era texto y un numero: se leia como resultado de busqueda, no
                        // como algo que lleva a ningun sitio.
                        Image(systemName: lz.foto == nil
                              ? "exclamationmark.circle" : "chevron.right")
                            .font(.caption2)
                            .foregroundStyle(lz.foto == nil ? Color.orange : Color.secondary)
                    }
                    .padding(.vertical, 5)
                }
                .buttonStyle(.plain)
                // Solo ts.trabajando. Antes tambien exigia lz.foto != nil, y como el boton
                // "Devolver los originales" vive DENTRO de este dialogo, al cerrar la app se
                // perdia la foto (vive solo en memoria) y ya no habia forma de llegar a la
                // restauracion. El camino de vuelta no puede depender de haber elegido foto.
                .disabled(ts.trabajando)
            }
        }
    }

    private var lanzamientoCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Imagen de lanzamiento", systemImage: "rectangle.on.rectangle.angled")
                    .font(.headline)
                Spacer()
                if lz.buscando || lz.trabajando { ProgressView() }
            }

            Text("Lo que se ve al abrir una app y su tarjeta en el conmutador. MEDIDO: escribible en 62 apps; ficheros .ktx con cabecera AAPL, todos de 3981336 bytes. Se escribe un PNG encima conservando nombre y dimensiones, que es lo que hace GestaltX.\n\nRIESGO REAL: quien los lee es SpringBoard, y la descripcion del fichero vive en una ruta que este aparato niega, asi que no se puede actualizar. Si SpringBoard no lo digiere, lo peor seria un bucle de respring. Por eso toda escritura es atomica (temporal y rename encima), hay copia antes de tocar nada, y ningun fichero se escribe sin copia.\n\nPRUEBA PRIMERO EN UNA APP que no uses y comprueba que abre bien. Solo entonces pon el tema entero: el boton de todas esta ahi, pero el orden importa.")
                .font(.caption).foregroundStyle(.secondary)

            if lz.buscando {
                ProgressView(value: lz.progreso)
            } else if !lz.mensaje.isEmpty {
                Text(lz.mensaje).font(.caption).foregroundStyle(.secondary)
            }

            if lz.apps.isEmpty {
                Button { lz.buscar(contenedores: sb.contenedoresCache) } label: {
                    Text("Buscar apps con imagen de lanzamiento")
                        .fontWeight(.semibold)
                        .frame(maxWidth: .infinity).padding(.vertical, 10)
                }
                .buttonStyle(.borderedProminent)
                .disabled(lz.buscando || ts.trabajando || sb.contenedoresCache == nil)
            } else {
                lanzamientoControles
            }
        }
        .padding()
        .background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 12))
        // Carga la foto elegida. Se reescala a 2048 de lado mayor: las fotos de 48 Mpx de este
        // aparato se recortan igual de bien a una instantanea y ocupan la decima parte en memoria,
        // que importa cuando se componen 62 apps seguidas.
        .onChange(of: fotoItem) { _, nuevo in
            guard let nuevo else { return }
            Task {
                guard let datos = try? await nuevo.loadTransferable(type: Data.self),
                      let img = UIImage(data: datos) else { return }
                // SIEMPRE se redibuja, aunque la foto sea pequena. No es por el tamano: es
                // por la ORIENTACION. Una foto hecha en vertical guarda los pixeles apaisados y
                // una marca EXIF que dice "girala"; UIImage.draw la respeta, pero .cgImage
                // devuelve el bitmap CRUDO. Como el pintado usa cgImage, una foto de movil
                // salia girada 90 grados. Redibujarla aplana la orientacion en los pixeles.
                let lado = max(img.size.width, img.size.height)
                let e = lado > 2048 ? 2048 / lado : 1
                let tam = CGSize(width: img.size.width * e, height: img.size.height * e)
                let fmt = UIGraphicsImageRendererFormat.default()
                fmt.scale = 1
                let f = UIGraphicsImageRenderer(size: tam, format: fmt).image { _ in
                    img.draw(in: CGRect(origin: .zero, size: tam))
                }
                await MainActor.run {
                    lz.foto = f
                    if lz.modo == .color { lz.modo = .foto }
                }
            }
        }
        .confirmationDialog(superficieElegida.map { "\($0.app)?" } ?? "Tematizar?",
                            isPresented: $confirmarSuperficie, titleVisibility: .visible) {
            if let s = superficieElegida {
                if lz.foto != nil {
                    Button("Pintar las \(s.ficheros) imagenes", role: .destructive) {
                        if let f = lz.foto { ts.aplicar(s, foto: f, encajar: lz.encajar) }
                    }
                }
                if ts.tieneRespaldo(s) {
                    Button("Devolver los originales") { ts.restaurar(s) }
                }
            }
            Button("Cancelar", role: .cancel) {}
        } message: {
            if let s = superficieElegida {
                // Sin foto el boton de pintar no se pinta, y antes el cuadro no lo decia: se
                // abria con Cancelar como unica salida y sin explicar por que. Un callejon sin
                // salida no es una medida de seguridad, es un fallo.
                Text(lz.foto == nil
                     ? "NO HAY FOTO ELEGIDA, y por eso aqui solo esta Cancelar.\n\nCierra esto, sube del todo hasta «Tu tema», elige la foto, y vuelve a esta fila.\n\n" + detalleSuperficie(s)
                     : detalleSuperficie(s))
            }
        }
        .confirmationDialog("Devolver TODAS a su original?",
                            isPresented: $confirmarLZTodasVuelta, titleVisibility: .visible) {
            Button("Si, devolver todas") { lz.restaurarTodas() }
            Button("Cancelar", role: .cancel) {}
        } message: {
            Text("Recorre todas las apps que tengan copia guardada y les devuelve su contenido original, byte a byte. Cada fichero se escribe a un temporal y se renombra encima, asi que ninguno queda a medias ni siquiera si algo falla a mitad.\n\nEsto faltaba, y la falta era seria: habia un boton para tematizar 43 apps de un toque y ninguno para deshacerlo.")
        }
        .confirmationDialog("Ponerlo en TODAS las apps?",
                            isPresented: $confirmarLZTodas, titleVisibility: .visible) {
            Button("Si, en las \(lz.conImagenUtil)", role: .destructive) { lz.aplicarATodas() }
            Button("Cancelar", role: .cancel) {}
        } message: {
            Text("Va una por una, guardando copia de cada original antes de tocarlo, y PARA en cuanto una falle: las que queden detras se quedan como estan. Cada app conserva su copia y se devuelve desde su propia tarjeta.\n\nEsto es lo que convierte el apartado en un tema: abras la app que abras, se ve lo tuyo. Tarda un rato, son muchos megabytes.\n\nSi algo va MUY mal quien lee estos ficheros es SpringBoard, y lo peor seria un bucle de respring que sin ordenador no se recupera. Prueba primero en una sola app, comprueba que abre bien, y solo entonces pon el tema entero.")
        }
        .confirmationDialog("Cambiar la imagen de lanzamiento?",
                            isPresented: $confirmarLZ, titleVisibility: .visible) {
            Button("Cambiar \(lz.elegida?.id ?? "")", role: .destructive) {
                if let a = lz.elegida { lz.aplicar(a) }
            }
            Button("Cancelar", role: .cancel) {}
        } message: {
            Text("Se guarda copia byte a byte de cada imagen antes de tocar nada, se comprueba que exista antes de escribir cada fichero, y se escribe a un temporal con rename encima, asi que ningun .ktx queda a medias. Si lo que llega al disco no coincide, se devuelve la copia en el acto. Solo se cambia esta app.\n\nDONDE VIVE LA COPIA, QUE IMPORTA: dentro del contenedor de ESTA app. Si la reinstalas con SideStore cada 7 dias y eso borra sus datos, la copia se va con ellos y las imagenes se quedan como esten. Restaura antes de reinstalar.")
        }
    }

    /// Los mandos del tema. Separado de lanzamientoControles porque ese bloque ya rozaba el
    /// limite de diez hijos que acepta un ViewBuilder.
    @ViewBuilder
    private var temaControles: some View {
        Picker("Modo", selection: $lz.modo) {
            ForEach(LanzamientoTheme.Modo.allCases) { m in Text(m.titulo).tag(m) }
        }
        .pickerStyle(.segmented)

        if lz.modo == .color {
            ColorPicker("Color", selection: $lz.color)
            Toggle("Degradado", isOn: $lz.degradado).font(.caption)
        } else {
            HStack(spacing: 10) {
                if let f = lz.foto {
                    Image(uiImage: f).resizable().aspectRatio(contentMode: .fill)
                        .frame(width: 54, height: 54).clipped()
                        .clipShape(RoundedRectangle(cornerRadius: 7))
                } else {
                    RoundedRectangle(cornerRadius: 7)
                        .fill(Color(.tertiarySystemGroupedBackground))
                        .frame(width: 54, height: 54)
                        .overlay(Image(systemName: "photo").foregroundStyle(.secondary))
                }
                PhotosPicker(selection: $fotoItem, matching: .images) {
                    Text(lz.foto == nil ? "Elegir una foto" : "Cambiar la foto")
                        .frame(maxWidth: .infinity).padding(.vertical, 9)
                }
                .buttonStyle(.bordered)
            }

            Picker("Encaje", selection: $lz.encajar) {
                Text("Entera").tag(true)
                Text("Llenar").tag(false)
            }
            .pickerStyle(.segmented)
            Text(lz.encajar
                 ? "La foto ENTERA, centrada, con un fondo desenfocado sacado de ella misma. Para logos y fotos cuadradas."
                 : "La foto LLENA la pantalla y se recorta por los lados. Para fotos verticales de movil.")
                .font(.caption2).foregroundStyle(.secondary)

            if lz.modo == .rotulo {
                ColorPicker("Color de fondo (si no hay foto)", selection: $lz.color)
                Text("El nombre de cada app se escribe abajo. Es lo que hace que las 62 se vean como un tema y no como 62 fondos sueltos.")
                    .font(.caption2).foregroundStyle(.secondary)
            }
        }
    }

    @ViewBuilder
    private var lanzamientoControles: some View {
        Picker("App", selection: Binding(
            get: { lz.elegida?.id ?? "" },
            set: { id in lz.elegida = lz.apps.first { $0.id == id } })) {
            Text("Elige una app").tag("")
            ForEach(lz.apps) { a in
                Text("\(a.id)  (\(a.imagenes.count))").tag(a.id)
            }
        }
        .pickerStyle(.menu)

        if let a = lz.elegida {
            DisclosureGroup("\(a.imagenes.count) imagenes") {
                ForEach(a.imagenes) { im in
                    HStack {
                        Text(im.nombre).font(.system(size: 9, design: .monospaced)).lineLimit(1)
                        Spacer()
                        Text(im.esAAPL ? "\(im.ancho)x\(im.alto)" : "sin AAPL")
                            .font(.caption2)
                            .foregroundStyle(im.esAAPL ? Color.secondary : Color.orange)
                    }
                }
            }
            .font(.caption)


            Button { confirmarLZTodas = true } label: {
                Text("Poner este tema en las \(lz.conImagenUtil) apps")
                    .fontWeight(.semibold)
                    .frame(maxWidth: .infinity).padding(.vertical, 10)
            }
            .buttonStyle(.borderedProminent)
            .tint(.purple)
            .disabled(lz.trabajando || (lz.modo != .color && lz.foto == nil))

            if lz.apps.contains(where: { lz.tieneRespaldo($0) }) {
                Button { confirmarLZTodasVuelta = true } label: {
                    Text("Devolver TODAS a su original")
                        .frame(maxWidth: .infinity).padding(.vertical, 9)
                }
                .buttonStyle(.bordered)
                .tint(.green)
                .disabled(lz.trabajando)
            }

            Button { confirmarLZ = true } label: {
                Text("Cambiar la imagen de \(a.id)")
                    .fontWeight(.semibold)
                    .frame(maxWidth: .infinity).padding(.vertical, 10)
            }
            .buttonStyle(.borderedProminent)
            .disabled(lz.trabajando)

            if lz.tieneRespaldo(a) {
                Button("Restaurar \(a.id) desde la copia") { lz.restaurar(a) }
                    .font(.caption)
                    .disabled(lz.trabajando)
            }
        }
    }

    /// Las apps que tienen preferencias con algo dentro. Es lo que queda tras cerrarse los
    /// demas caminos, y es el mismo perfil de riesgo que el teclado: lo lee solo su app.
    private var conPrefs: [(String, String)] {
        br.apps.compactMap { a in
            guard a.id != "sin identificar",
                  a.rutas.contains(where: { $0.id == "Library/Preferences" && $0.entradas > 0 })
            else { return nil }
            return (a.id, a.ruta)
        }
    }

    private var prefsCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Preferencias por app", systemImage: "slider.horizontal.3")
                    .font(.headline)
                Spacer()
                if pf.corriendo { ProgressView() }
            }

            Text("Cada app guarda aqui sus ajustes y SOLO ella los lee, igual que el teclado del telefono. Esto solo las LEE: ninguna se escribe desde aqui. Sirve para ver que interruptores existen antes de decidir si alguno vale la pena.")
                .font(.caption).foregroundStyle(.secondary)

            if pf.corriendo {
                ProgressView(value: pf.progreso)
                Text(pf.estado).font(.caption2).foregroundStyle(.secondary)
            } else if !pf.estado.isEmpty {
                Text(pf.estado).font(.caption).foregroundStyle(.secondary)
            }

            if !pf.informe.isEmpty {
                prefsInforme
            }

            Button { pf.mirar(conPrefs) } label: {
                Text(conPrefs.isEmpty ? "Hace falta el barrido primero"
                                      : "Leer las preferencias de \(conPrefs.count) apps")
                    .fontWeight(.semibold)
                    .frame(maxWidth: .infinity).padding(.vertical, 10)
            }
            .buttonStyle(.borderedProminent)
            .disabled(pf.corriendo || conPrefs.isEmpty)

            // Las banderas de funcion viven DENTRO de diccionarios anidados, que el informe
            // normal solo cuenta ("2987 claves [dict]"). Esto entra en ellos.
            Button { pf.mirarBanderas(conPrefs) } label: {
                Text("Banderas de funcion (entrar en los diccionarios)")
                    .frame(maxWidth: .infinity).padding(.vertical, 8)
            }
            .buttonStyle(.bordered)
            .disabled(pf.corriendo || conPrefs.isEmpty)

            if !pf.informeBanderas.isEmpty {
                bloqueCopiable(pf.informeBanderas, titulo: "Banderas")
            }
        }
        .padding()
        .background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    /// Informe acotado. Antes era un solo Text con las 23328 claves dentro de un
    /// DisclosureGroup, y SwiftUI reservaba el alto del contenido aunque estuviera
    /// plegado: de ahi el hueco negro enorme. Ahora se muestra un trozo con alto fijo
    /// y el resto se copia al portapapeles.
    @ViewBuilder
    private func bloqueCopiable(_ texto: String, titulo: String) -> some View {
        let lineas = texto.split(separator: "\n", omittingEmptySubsequences: false)
        let tope = 300
        HStack {
            Text("\(titulo): \(lineas.count) lineas").font(.caption2).foregroundStyle(.secondary)
            Spacer()
            Button("Copiar") { UIPasteboard.general.string = texto }.font(.caption)
        }
        ScrollView {
            Text(lineas.prefix(tope).joined(separator: "\n"))
                .font(.system(size: 9, design: .monospaced))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(height: 260)
        .background(Color(.tertiarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 8))
        if lineas.count > tope {
            Text("Se ven las primeras \(tope). Copiar lleva las \(lineas.count).")
                .font(.caption2).foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private var prefsInforme: some View {
        let lineas = pf.informe.split(separator: "\n", omittingEmptySubsequences: false)
        let tope = 300
        let trozo = lineas.prefix(tope).joined(separator: "\n")

        HStack {
            Text("\(lineas.count) lineas").font(.caption2).foregroundStyle(.secondary)
            Spacer()
            Button("Copiar todo") { UIPasteboard.general.string = pf.informe }
                .font(.caption)
        }

        ScrollView {
            Text(trozo)
                .font(.system(size: 9, design: .monospaced))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(height: 260)
        .background(Color(.tertiarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 8))

        if lineas.count > tope {
            Text("Se ven las primeras \(tope). Copiar todo lleva las \(lineas.count).")
                .font(.caption2).foregroundStyle(.secondary)
        }
    }

    /// Barrido: que hay dentro de las hojas de contenedor que si se conceden.
    private var barridoCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Barrido de contenedores", systemImage: "magnifyingglass.circle.fill")
                    .font(.headline)
                Spacer()
                if br.corriendo { ProgressView() }
            }

            Text("El primer barrido corrigio dos cosas: la fuga NO se limita a Library/Caches (concede tambien Preferences, Documents, tmp y la Library entera), y los contenedores se identifican solos porque Library/Caches/<bundleid> lleva el nombre de la app dentro. Este barrido mide ademas la ESCRITURA aparte de la concesion, que no es lo mismo, y busca tres objetivos concretos que salieron de la investigacion. No escribe nada.")
                .font(.caption).foregroundStyle(.secondary)

            if br.corriendo {
                ProgressView(value: br.progreso)
                Text(br.estado).font(.caption2).foregroundStyle(.secondary)
            } else if !br.estado.isEmpty {
                Text(br.estado).font(.caption).foregroundStyle(.secondary)
            }

            if !br.informe.isEmpty {
                DisclosureGroup("Informe completo (copiable)") {
                    Text(br.informe)
                        .font(.system(size: 9, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .font(.caption)
            }

            Button { br.barrer(contenedores: sb.contenedoresCache) } label: {
                Text(br.hallazgos.isEmpty ? "Barrer los contenedores" : "Volver a barrer")
                    .fontWeight(.semibold)
                    .frame(maxWidth: .infinity).padding(.vertical, 10)
            }
            .buttonStyle(.borderedProminent)
            .disabled(br.corriendo || ts.trabajando || sb.contenedoresCache == nil)

            if sb.contenedoresCache == nil {
                Text("Antes hay que escanear contenedores en la tarjeta de arriba.")
                    .font(.caption2).foregroundStyle(.orange)
            }
        }
        .padding()
        .background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    /// Tema del teclado del MARCADOR. Medido alcanzable en este aparato.
    private var marcadorCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Teclado del marcador", systemImage: "circle.grid.3x3.fill")
                    .font(.headline)
                Spacer()
                if mk.trabajando { ProgressView() }
            }

            Text("Tine el teclado del marcador de la app Telefono. NO es el del codigo de bloqueo: ese vive fuera de contenedor y aqui no se concede, asi que no se toca.")
                .font(.caption).foregroundStyle(.secondary)

            if mk.teclas.isEmpty {
                Button("Leer las teclas") { mk.explorar(contenedorTelefono: sb.telefonoCache) }
                    .buttonStyle(.borderedProminent)
                    .disabled(mk.trabajando || sb.telefonoCache == nil)
                if sb.telefonoCache == nil {
                    Text("Antes hay que escanear contenedores en la tarjeta de abajo, para localizar el Telefono.")
                        .font(.caption2).foregroundStyle(.orange)
                }
            } else {
                marcadorControles
            }

            if !mk.mensaje.isEmpty {
                Text(mk.mensaje).font(.caption2).foregroundStyle(.secondary)
            }
        }
        .padding()
        .background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 12))
        .alert("Tenir el teclado del marcador", isPresented: $confirmarMK) {
            Button("Tenir", role: .destructive) { mk.aplicar() }
            Button("Cancelar", role: .cancel) { }
        } message: {
            Text("Se sobrescriben \(mk.tenibles.count) PNG que ya existen, con su mismo tamano. El arte original se respalda antes, y si el respaldo falla no se escribe nada. Es una cache: en el peor caso iOS rehace las teclas de fabrica.")
        }
    }

    private var marcadorControles: some View {
        VStack(alignment: .leading, spacing: 10) {
            ColorPicker("Color de las teclas", selection: $mk.color, supportsOpacity: false)
                .font(.subheadline)

            DisclosureGroup("\(mk.teclas.count) PNG encontrados") {
                VStack(alignment: .leading, spacing: 2) {
                    ForEach(mk.teclas) { t in
                        HStack(spacing: 6) {
                            Image(systemName: t.esMascara ? "circle.dashed" : "paintbrush.fill")
                                .font(.system(size: 9))
                                .foregroundStyle(t.esMascara ? Color.secondary : Color.green)
                            Text(t.id).font(.system(size: 9, design: .monospaced))
                            Spacer()
                            Text("\(t.ancho)x\(t.alto)")
                                .font(.system(size: 9, design: .monospaced))
                                .foregroundStyle(.secondary)
                        }
                    }
                    Text("Las marcadas con circulo son mascaras: iOS les pone el color, asi que tenirlas no se ve y no se tocan.")
                        .font(.caption2).foregroundStyle(.secondary).padding(.top, 3)
                }
            }
            .font(.caption)

            HStack(spacing: 10) {
                Button { confirmarMK = true } label: {
                    Text("Tenir \(mk.tenibles.count) teclas").fontWeight(.semibold)
                        .frame(maxWidth: .infinity).padding(.vertical, 9)
                }
                .buttonStyle(.borderedProminent)
                .disabled(mk.trabajando || mk.tenibles.isEmpty)

                if mk.hayRespaldo {
                    Button("Revertir") { mk.revertir() }
                        .buttonStyle(.bordered).disabled(mk.trabajando)
                }
            }

            Text("Para verlo: abre el marcador de Telefono y cambia entre claro y oscuro. NO fuerces el cierre de la app Telefono.")
                .font(.caption2).foregroundStyle(.secondary)
        }
    }

    /// Tweaks del dominio global del usuario. Esto SI escribe, con respaldo por clave.

    /// Que alcanza de verdad la fuga de sandbox en SpringBoard. Solo sondea: no escribe.
    private var springboardCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Alcance de la fuga", systemImage: "square.grid.3x3.fill")
                    .font(.headline)
                Spacer()
                if sb.sondeando { ProgressView() }
            }

            if sb.resultados.isEmpty && !sb.sondeando {
                Text("Que rutas autoriza de verdad la fuga en este aparato. Solo mide: no escribe nada. La ultima fila es un TESTIGO de fuera de contenedor: se espera que falle, y asi se ve el contraste en vez de esconderlo.")
                    .font(.caption).foregroundStyle(.secondary)
            }

            if !sb.resumen.isEmpty {
                Text(sb.resumen).font(.caption).fontWeight(.medium)
                    .foregroundStyle(sb.resultados.contains(where: { $0.utilizable }) ? Color.green : Color.orange)
            }

            ForEach(sb.resultados) { r in
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: r.esTestigo ? "circle.dashed"
                            : (r.utilizable ? "checkmark.circle.fill"
                               : (r.existe ? "exclamationmark.circle.fill" : "xmark.circle")))
                        .foregroundStyle(r.esTestigo ? Color.secondary
                            : (r.utilizable ? Color.green : (r.existe ? Color.orange : Color.red)))
                    VStack(alignment: .leading, spacing: 2) {
                        Text(r.titulo).font(.subheadline)
                            .foregroundStyle(r.esTestigo ? Color.secondary : Color.primary)
                        Text(r.ruta)
                            .font(.system(size: 10, design: .monospaced))
                            .foregroundStyle(.secondary)
                        Text(r.detalle).font(.caption2)
                            .foregroundStyle(r.utilizable ? Color.green : Color.secondary)
                        Text(r.nota).font(.caption2).foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 3)
            }

            if !sb.bitacora.isEmpty {
                DisclosureGroup("Bitacora de la fuga") {
                    Text(sb.bitacora)
                        .font(.system(size: 9, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .font(.caption)
            }

            alcanceControles
        }
        .padding()
        .background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 12))
    }

    /// Separado de springboardCard solo para que cada tarjeta quepa de un vistazo.
    /// Nota: el fallo de compilacion que se achaco al limite de 10 hijos de ViewBuilder
    /// no era eso. Era un .disabled() que colgaba de un bloque if en vez de una vista.
    /// Esta division no arreglo nada; se queda porque las dos mitades se leen mejor.
    private var alcanceControles: some View {
        VStack(alignment: .leading, spacing: 12) {
            if sb.escaneando {
                VStack(alignment: .leading, spacing: 5) {
                    ProgressView(value: sb.progreso)
                    Text(sb.progresoTexto).font(.caption2).foregroundStyle(.secondary)
                    Text("Esto recorre el sistema de ficheros por inodo y tarda minutos. No esta colgado.")
                        .font(.caption2).foregroundStyle(.orange)
                }
            } else if !sb.progresoTexto.isEmpty {
                Text(sb.progresoTexto).font(.caption2).foregroundStyle(.secondary)
            }

            Button {
                sb.sondear()
            } label: {
                Text(sb.resultados.isEmpty ? "Sondear alcance" : "Volver a sondear")
                    .fontWeight(.semibold)
                    .frame(maxWidth: .infinity).padding(.vertical, 10)
            }
            .buttonStyle(.borderedProminent)
            .disabled(sb.escaneando)

            if !sb.appsApple.isEmpty {
                DisclosureGroup("Contenedores identificados (\(sb.appsApple.filter(\.caches).count) escribibles de \(sb.appsApple.count))") {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Contenedores cuya hoja Library/Caches se dejo conceder. Si la lista sale vacia pero el contador de arriba dice que hay varios con Caches, es que se alcanzan pero no se puede leer su identidad.")
                            .font(.caption2).foregroundStyle(.secondary)
                        ForEach(sb.appsApple) { a in
                            HStack(spacing: 6) {
                                Image(systemName: a.caches ? "checkmark.circle.fill" : "minus.circle")
                                    .font(.caption2)
                                    .foregroundStyle(a.caches ? Color.green : Color.secondary)
                                Text(a.id).font(.system(size: 10, design: .monospaced))
                                Spacer()
                            }
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .font(.caption)
            }

            if sb.contenedoresCache == nil {
                Button { sb.escanearContenedores() } label: {
                    Text("Escanear contenedores (minutos)")
                        .font(.caption)
                        .frame(maxWidth: .infinity).padding(.vertical, 7)
                }
                .buttonStyle(.bordered)
                .disabled(sb.escaneando || sb.sondeando)
            } else {
                Button("Olvidar el escaneo y repetirlo") { sb.olvidarCache() }
                    .font(.caption2)
                    .disabled(sb.escaneando || sb.sondeando)
            }

            Text("Escribir ficheros no es jailbreak. Esta fuga concreta solo autoriza rutas de CONTENEDOR: de ahi salen los tweaks de MobileGestalt que ya funcionan. El Dock de 5 iconos no es alcanzable por ninguna via de ficheros: el limite de 4 es una constante del codigo de SpringBoard.")
                .font(.caption2).foregroundStyle(.secondary)
        }

    }

    private var iconosCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                Image(systemName: "app.badge.checkmark")
                    .font(.title3)
                    .foregroundStyle(.purple)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Icono de la app")
                        .font(.headline)
                    Text("API publica de Apple. Cambia solo el icono de CacheWipe.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }

            if iconos.soportado {
                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 12) {
                        ForEach(AppIconManager.opciones) { op in
                            Button {
                                iconos.aplicar(op.asset)
                            } label: {
                                VStack(spacing: 6) {
                                    Image(op.miniatura)
                                        .resizable()
                                        .frame(width: 60, height: 60)
                                        .clipShape(RoundedRectangle(cornerRadius: 13, style: .continuous))
                                        .overlay {
                                            RoundedRectangle(cornerRadius: 13, style: .continuous)
                                                .strokeBorder(
                                                    iconos.estaPuesto(op) ? Color.accentColor : Color.clear,
                                                    lineWidth: 3
                                                )
                                        }
                                    Text(op.nombre)
                                        .font(.caption2.weight(iconos.estaPuesto(op) ? .bold : .regular))
                                    Text(op.detalle)
                                        .font(.system(size: 9))
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                }
                                .frame(width: 78)
                            }
                            .buttonStyle(.plain)
                            .disabled(iconos.cambiando)
                        }
                    }
                    .padding(.horizontal, 2)
                }

                Label("iOS saca una alerta al cambiar el icono. Es del sistema: no se puede quitar sin API privada, y no la usamos.",
                      systemImage: "info.circle")
                    .font(.caption2)
                    .foregroundStyle(.secondary)

                if !iconos.ultimoError.isEmpty {
                    Label(iconos.ultimoError, systemImage: "exclamationmark.triangle.fill")
                        .font(.caption2)
                        .foregroundStyle(.orange)
                }
            } else {
                Label("Este aparato no admite iconos alternativos.", systemImage: "xmark.circle")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding()
        .background(
            Color(.secondarySystemGroupedBackground),
            in: RoundedRectangle(cornerRadius: 16, style: .continuous)
        )
    }

    // Se pinta cuando la app no tiene contenedor de App Group. Antes, en ese caso, la vista
    // caia en loadPrompt y ofrecia un boton de cargar que no podia funcionar nunca.
    private var sinAppGroupCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            Label("Los tweaks de MobileGestalt no estan disponibles", systemImage: "lock.slash")
                .font(.headline)
                .foregroundStyle(.orange)
            Text("La app no tiene concedido ningun contenedor de App Group, asi que no puede abrir com.apple.MobileGestalt.plist. No es cosa de tu version de iOS.")
                .font(.caption)
            Text("El fichero de entitlements pide los grupos group.1669a1048b00156e.X, que son los de FlareStore. Al instalar por SideStore con un Apple ID gratuito, esos grupos no se conceden.")
                .font(.caption)
                .foregroundStyle(.secondary)
            Divider()
            Label("El icono de la app, arriba, si funciona: va por API publica y no depende de nada de esto.", systemImage: "checkmark.circle")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .padding()
        .background(
            Color(.secondarySystemGroupedBackground),
            in: RoundedRectangle(cornerRadius: 16, style: .continuous)
        )
    }

    // MARK: - La pantalla, por orden de recorrido

    /// PASO 0. Mientras el telefono no este preparado, esto ES la pantalla.
    ///
    /// El boton que hay debajo es la llave de TODO lo demas: sin el, lanzamiento, superficies,
    /// teclado y barrido estan apagados. Hasta ahora era el elemento mas pequeno de la pantalla,
    /// un .bordered escondido al fondo de la quinta tarjeta, dentro de un informe de diagnostico.
    /// Y los textos que explicaban por que lo demas estaba apagado decian "hace falta el barrido
    /// primero", que manda a OTRA tarjeta y NO es lo que desbloquea: lo que desbloquea es esto.
    private var prepararCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label("Preparar el telefono", systemImage: "wand.and.stars")
                .font(.headline)
            Text("Para poner tus imagenes en el telefono, la app tiene que localizar antes las apps instaladas. Tarda un par de minutos y SOLO HACE FALTA UNA VEZ: queda guardado.")
                .font(.caption).foregroundStyle(.secondary)
            if sb.escaneando {
                ProgressView(value: sb.progreso)
                Text(sb.progresoTexto.isEmpty ? "Buscando..." : sb.progresoTexto)
                    .font(.caption2).foregroundStyle(.secondary)
                Text("No esta colgado: son cientos de carpetas y se piden de una en una.")
                    .font(.caption2).foregroundStyle(.orange)
            } else {
                Button { sb.escanearContenedores() } label: {
                    Label("Buscar las apps instaladas", systemImage: "magnifyingglass")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
            }
        }
        .padding().background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 16))
    }

    /// PASO 1. El estado, en DOS LINEAS y arriba del todo.
    ///
    /// Antes era la octava tarjeta, con un circulo de 80 puntos y un degradado, y contaba
    /// "21 tweaks disponibles", que no es lo que nadie necesita saber al abrir. Lo que importa
    /// es: esta preparada, y que tengo puesto ahora mismo.
    private var barraEstado: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Image(systemName: "checkmark.circle.fill").foregroundStyle(.green)
                Text("Listo - \(sb.contenedoresCache?.count ?? 0) apps localizadas")
                    .font(.subheadline.weight(.medium))
                Spacer()
                Button("Volver a buscar") { sb.escanearContenedores() }
                    .font(.caption2).disabled(sb.escaneando || ts.trabajando || lz.trabajando)
            }
            if !resumenPuesto.isEmpty {
                Text(resumenPuesto).font(.caption).foregroundStyle(.secondary)
            }
        }
        .padding(.horizontal, 14).padding(.vertical, 12)
        .background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 14))
    }

    /// Lo que el duenyo tiene puesto AHORA. Es lo que busca quien abre la app por decima vez.
    private var resumenPuesto: String {
        var p: [String] = []
        let conTema = lz.apps.filter { lz.tieneRespaldo($0) }.count
        if conTema > 0 { p.append("tema en \(conTema) apps") }
        if mk.hayRespaldo { p.append("teclado tenido") }
        let n = gestalt.tweakStates.filter { $0.isModified }.count
        if n > 0 { p.append("\(n) ajustes del sistema") }
        return p.isEmpty ? "" : "Tienes puesto: " + p.joined(separator: " - ")
    }

    /// PASO 2. EL TEMA, de la pantalla y no de una tarjeta.
    ///
    /// Esto estaba DENTRO de la tarjeta de imagen de lanzamiento, pero lo usan tambien las
    /// superficies. Por eso habia un aviso naranja que decia "elige antes una foto en la tarjeta
    /// de imagen de lanzamiento: se usa la misma". Ese aviso no era una instruccion, era la app
    /// confesando que su propio arbol estaba mal. Al subir el tema aqui, el aviso no se reescribe:
    /// se borra.
    private var temaCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Tu tema", systemImage: "paintpalette.fill").font(.headline)
            Text("Se elige UNA vez y vale para todos los sitios de abajo.")
                .font(.caption).foregroundStyle(.secondary)
            temaControles
        }
        .padding().background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 16))
    }

    /// PASO 3. Donde ponerlo. Las dos probadas abiertas, lo nuevo plegado.
    @ViewBuilder
    private var destinos: some View {
        Text("DONDE PONERLO").font(.caption2.weight(.semibold))
            .foregroundStyle(.secondary)
            .frame(maxWidth: .infinity, alignment: .leading).padding(.top, 4)
        lanzamientoCard
        marcadorCard
        generadosCard
        superficiesCard
    }

    /// PASO 4. El camino de vuelta, SIEMPRE a la vista cuando hay algo que deshacer.
    ///
    /// Antes "Devolver TODAS a su original" vivia dentro de lanzamientoControles, que solo se
    /// pinta si lz.apps no esta vacio: habia que volver a buscar apps para poder deshacer. En un
    /// aparato sin ordenador, deshacer no es una funcion secundaria.
    @ViewBuilder
    private var deshacerCard: some View {
        let conTema = lz.apps.filter { lz.tieneRespaldo($0) }.count
        if conTema > 0 || mk.hayRespaldo {
            VStack(alignment: .leading, spacing: 10) {
                Label("Deshacer", systemImage: "arrow.uturn.backward")
                    .font(.headline).foregroundStyle(.orange)
                Text("Cada sitio guarda copia de sus originales y se devuelven byte a byte.")
                    .font(.caption).foregroundStyle(.secondary)
                if conTema > 0 {
                    Button(role: .destructive) { confirmarLZTodasVuelta = true } label: {
                        Label("Quitar el tema de las \(conTema) apps", systemImage: "arrow.uturn.backward")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered).disabled(lz.trabajando)
                }
                if mk.hayRespaldo {
                    Button(role: .destructive) { mk.revertir() } label: {
                        Label("Devolver el teclado a su color", systemImage: "arrow.uturn.backward")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered).disabled(mk.trabajando)
                }
                Text("Las superficies se devuelven desde su propia fila, en Donde ponerlo.")
                    .font(.caption2).foregroundStyle(.secondary)
            }
            .padding().background(Color(.secondarySystemGroupedBackground))
            .clipShape(RoundedRectangle(cornerRadius: 16))
        }
    }

    /// Los ajustes de MobileGestalt. Es OTRA COSA distinta de las imagenes y ahora se lee como
    /// otra cosa, en vez de ir seguido en el mismo scroll.
    @ViewBuilder
    /// NOTA EN LA PANTALLA DE BLOQUEO. SOLO LEE. Aqui hubo un boton que escribia y se quito:
    /// la carga LockScreenMessage dice "Requires supervision" en la ficha de Apple y este aparato
    /// no esta supervisado, asi que el premio era casi seguro cero; y el autor de Nugget avisa por
    /// escrito que tocar ESTE fichero puede dejar el aparato atascado en el Asistente de
    /// Configuracion, que sin ordenador no tiene salida. Ver la cabecera de NotaBloqueo.swift.
    private var notaCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Nota de la pantalla de bloqueo", systemImage: "lock.display")
                .font(.headline)
            Text("Este fichero del sistema guarda el texto que puede salir en la pantalla de bloqueo. La app lo LEE y no lo toca.")
                .font(.caption).foregroundStyle(.secondary)

            let tintaNota: Color = nota.alcanzable ? .secondary : .orange
            Text(nota.estado).font(.caption2).foregroundStyle(tintaNota)

            Text(nota.puesto.isEmpty ? "Puesto ahora: (vacio)" : "Puesto ahora: " + nota.puesto)
                .font(.caption).fontWeight(.medium)

            Button { Task { await nota.mirar() } } label: {
                Label("Volver a leerlo", systemImage: "arrow.clockwise")
                    .frame(maxWidth: .infinity)
            }
            .buttonStyle(.bordered)

            Text("Aqui hubo un boton para escribirla y lo quite. La carga que pinta ese texto pide aparato SUPERVISADO y este no lo esta, asi que lo mas probable es que no saliera; y el autor de Nugget avisa de que tocar este fichero puede dejar el telefono atascado en el Asistente de Configuracion, que sin ordenador no tiene salida. Premio casi cero, precio posible el telefono.")
                .font(.caption2).foregroundStyle(.secondary)
        }
        .padding().background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 16))
    }

    private var ajustesSistema: some View {
        DisclosureGroup(isExpanded: $abrirSistema) {
            VStack(spacing: 12) {
                if gestalt.gestaltAccessible {
                    applyBar
                    searchBar
                    tweaksList
                } else if gestalt.sinAppGroup {
                    sinAppGroupCard
                } else if !gestalt.isLoading {
                    loadPrompt
                }
            }
            .padding(.top, 8)
        } label: {
            VStack(alignment: .leading, spacing: 2) {
                Label("Ajustes del sistema", systemImage: "gearshape.2.fill")
                    .font(.headline)
                Text(gestalt.gestaltAccessible
                     ? "\(GestaltManager.allTweaks.count) ajustes. Algunos NO se pueden deshacer: cada uno lo dice."
                     : "Hace falta cargar el fichero del sistema.")
                    .font(.caption2).foregroundStyle(.secondary)
            }
        }
        .padding().background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 16))
    }

    /// EL TERRITORIO DEL SISTEMA. Es lo unico de la app que mira fuera de los contenedores de
    /// apps normales. La fuga concede cuatro prefijos mas que no habiamos recorrido nunca, y el
    /// barrido los descartaba a proposito: los grupos de los demonios del sistema, los
    /// contenedores de los propios demonios, las extensiones (teclados, widgets, compartir) y
    /// los datos del sistema.
    private var territorioCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("Territorio del sistema", systemImage: "building.columns.fill")
                .font(.headline)
            Text("Hasta ahora todo lo que hace esta app vive en contenedores de apps normales. La fuga alcanza ademas los grupos de los demonios del sistema, los contenedores de los demonios y las extensiones, y eso no se ha recorrido nunca: el barrido los descartaba a proposito.\n\nLa lista se saca con fsgetpath, que NO pasa por la caja de arena, asi que sale entera en vez de adivinar nombres. SOLO LEE: no escribe ni un byte.")
                .font(.caption).foregroundStyle(.secondary)
            if tsis.corriendo {
                ProgressView(value: tsis.progreso)
                Text(tsis.estado).font(.caption2).foregroundStyle(.secondary)
            } else {
                Button { tsis.mirar() } label: {
                    Label("Mirar el territorio del sistema", systemImage: "building.columns")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                Button { tsis.hurgar() } label: {
                    Label("Bajar dentro de las zonas que importan", systemImage: "arrow.down.to.line")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                Button { tsis.leerPerfiles() } label: {
                    Label("Abrir los perfiles de configuracion", systemImage: "doc.text.magnifyingglass")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                if !tsis.estado.isEmpty {
                    Text(tsis.estado).font(.caption2).foregroundStyle(.secondary)
                }
            }
            Text("El primer boton lista las zonas, pero se para en el primer nivel, donde los 433 contenedores son identicos. El segundo baja nivel por nivel dentro de las que un proceso del sistema lee de verdad, que es donde esta la diferencia.")
                .font(.caption2).foregroundStyle(.secondary)
            if !tsis.informe.isEmpty {
                bloqueCopiable(tsis.informe, titulo: "Territorio")
            }
            if !tsis.informeHondo.isEmpty {
                bloqueCopiable(tsis.informeHondo, titulo: "Dentro")
            }
            if !tsis.informePerfiles.isEmpty {
                bloqueCopiable(tsis.informePerfiles, titulo: "Perfiles")
            }
        }
        .padding().background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 16))
    }

    /// Lo que solo MIDE y no cambia nada. Plegado y al fondo: es util una vez y luego estorba
    /// en medio del recorrido de "quiero poner mi foto".
    private var herramientas: some View {
        DisclosureGroup(isExpanded: $abrirHerramientas) {
            VStack(spacing: 16) {
                territorioCard
                barridoCard
                prefsCard
                springboardCard
                diagnosticCard
            }
            .padding(.top, 8)
        } label: {
            VStack(alignment: .leading, spacing: 2) {
                Label("Para curiosear", systemImage: "magnifyingglass.circle")
                    .font(.headline)
                Text("Inventarios y diagnosticos. SOLO LEEN, no cambian nada.")
                    .font(.caption2).foregroundStyle(.secondary)
            }
        }
        .padding().background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 16))
    }
    private var headerCard: some View {
        VStack(spacing: 14) {
            ZStack {
                Circle()
                    .fill(
                        LinearGradient(
                            colors: [.purple, .indigo],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        ).opacity(0.2)
                    )
                    .frame(width: 80, height: 80)
                Image(systemName: "wrench.and.screwdriver.fill")
                    .font(.system(size: 34))
                    .foregroundStyle(
                        LinearGradient(
                            colors: [.purple, .indigo],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    )
            }

            Text("Ajustes del sistema")
                .font(.title3.weight(.bold))

            if gestalt.gestaltAccessible {
                HStack(spacing: 20) {
                    VStack(spacing: 2) {
                        Text("\(GestaltManager.allTweaks.count)")
                            .font(.system(.title3, design: .rounded, weight: .bold))
                        Text("Available")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    Divider().frame(height: 30)
                    VStack(spacing: 2) {
                        Text("\(pendingCount)")
                            .font(.system(.title3, design: .rounded, weight: .bold))
                            .foregroundStyle(pendingCount > 0 ? .orange : .primary)
                        Text("Modified")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                    if gestalt.hasBackup {
                        Divider().frame(height: 30)
                        VStack(spacing: 2) {
                            Image(systemName: "checkmark.shield.fill")
                                .font(.title3)
                                .foregroundStyle(.green)
                            Text("Copia")
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }

            if !gestalt.statusMessage.isEmpty {
                Text(gestalt.statusMessage)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 20)
        .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 20))
        .padding(.top, 8)
    }

    // MARK: - Apply Bar

    private var applyBar: some View {
        HStack(spacing: 12) {
            if gestalt.hasBackup {
                Button {
                    showRestoreConfirm = true
                } label: {
                    Label("Devolver", systemImage: "arrow.uturn.backward")
                        .font(.subheadline.weight(.semibold))
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 12)
                }
                .buttonStyle(.bordered)
                .tint(.orange)
            }

            Button {
                showApplyConfirm = true
            } label: {
                Label("Aplicar (\(pendingCount))", systemImage: "checkmark.circle.fill")
                    .font(.subheadline.weight(.semibold))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 12)
            }
            .buttonStyle(.borderedProminent)
            .tint(.purple)
            .disabled(pendingCount == 0 || gestalt.isLoading)
        }
    }

    // MARK: - Search

    private var searchBar: some View {
        HStack {
            Image(systemName: "magnifyingglass")
                .foregroundStyle(.secondary)
            TextField("Search tweaks...", text: $searchText)
                .textFieldStyle(.plain)
            if !searchText.isEmpty {
                Button { searchText = "" } label: {
                    Image(systemName: "xmark.circle.fill")
                        .foregroundStyle(.secondary)
                }
            }
        }
        .padding(10)
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 10))
    }

    // MARK: - Tweaks List

    private var tweaksList: some View {
        VStack(spacing: 12) {
            ForEach(TweakCategory.allCases, id: \.self) { category in
                let states = filteredStates(for: category)
                if !states.isEmpty {
                    categorySection(category: category, states: states)
                }
            }
        }
    }

    private func filteredStates(for category: TweakCategory) -> [TweakState] {
        gestalt.tweakStates.filter { state in
            state.tweak.category == category &&
            (searchText.isEmpty ||
             state.tweak.name.localizedCaseInsensitiveContains(searchText) ||
             state.tweak.description.localizedCaseInsensitiveContains(searchText))
        }
    }

    @ViewBuilder
    private func categorySection(category: TweakCategory, states: [TweakState]) -> some View {
        VStack(spacing: 0) {
            Button {
                withAnimation(.easeInOut(duration: 0.25)) {
                    expandedCategory = expandedCategory == category ? nil : category
                }
            } label: {
                HStack {
                    Image(systemName: category.icon)
                        .font(.title3)
                        .foregroundStyle(.purple)
                        .frame(width: 30)
                    Text(category.rawValue)
                        .font(.headline)
                        .foregroundStyle(.primary)
                    Spacer()
                    Text("\(states.count)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Color(.systemGray5), in: Capsule())
                    Image(systemName: expandedCategory == category ? "chevron.up" : "chevron.down")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(.secondary)
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 12)
            }

            if expandedCategory == category {
                Divider().padding(.leading, 56)

                // Category quick actions
                HStack(spacing: 8) {
                    Button("Activar todos") { gestalt.enableAll(in: category) }
                        .font(.caption.weight(.medium))
                        .buttonStyle(.bordered)
                        .tint(.green)
                    Button("Desactivar todos") { gestalt.disableAll(in: category) }
                        .font(.caption.weight(.medium))
                        .buttonStyle(.bordered)
                        .tint(.red)
                    Spacer()
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)

                ForEach(states) { state in
                    Divider().padding(.leading, 56)
                    tweakRow(state: state)
                }
            }
        }
        .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 16))
    }

    private func colorRiesgo(_ r: RiesgoTweak) -> Color {
        switch r {
        case .seguro: return .green
        case .reversible: return .yellow
        case .peligroso: return .red
        case .desconocido: return .orange
        }
    }

    /// La etiqueta va junto al nombre, no escondida en un dialogo: es lo primero
    /// que hay que ver antes de tocar el interruptor.
    private func etiquetaRiesgo(_ r: RiesgoTweak) -> some View {
        Text(r.etiqueta)
            .font(.system(size: 8, weight: .bold))
            .padding(.horizontal, 5).padding(.vertical, 2)
            .background(colorRiesgo(r).opacity(0.22))
            .foregroundStyle(colorRiesgo(r))
            .clipShape(Capsule())
    }

    @ViewBuilder
    private func tweakRow(state: TweakState) -> some View {
        if let idx = gestalt.tweakStates.firstIndex(where: { $0.id == state.id }) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .top) {
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(spacing: 6) {
                            Text(state.tweak.name)
                                .font(.system(.body, weight: .medium))
                            etiquetaRiesgo(state.tweak.riesgo)
                            if state.isModified {
                                Image(systemName: "circle.fill")
                                    .font(.system(size: 6))
                                    .foregroundStyle(.orange)
                            }
                        }
                        Text(state.tweak.description)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        Text(state.tweak.destruyeEstructura
                             ? "BLOQUEADO: no se escribe aunque lo actives. " + state.tweak.riesgo.explicacion
                             : state.tweak.riesgo.explicacion)
                            .font(.caption2)
                            .foregroundStyle(colorRiesgo(state.tweak.riesgo))
                            .fixedSize(horizontal: false, vertical: true)
                    }

                    Spacer()

                    switch state.tweak.type {
                    case .bool:
                        Toggle("", isOn: Binding(
                            get: { gestalt.tweakStates[idx].currentValue as? Bool ?? false },
                            set: { newVal in
                                gestalt.tweakStates[idx].currentValue = newVal
                                gestalt.tweakStates[idx].isModified = true
                            }
                        ))
                        .labelsHidden()
                        .tint(.purple)
                    case .int:
                        EmptyView()
                    case .pick(let options):
                        Menu {
                            ForEach(options, id: \.value) { opt in
                                Button {
                                    gestalt.setPickValue(id: state.id, value: opt.value)
                                } label: {
                                    VStack {
                                        Text(opt.label)
                                        Text(opt.detail)
                                    }
                                }
                            }
                        } label: {
                            let current = state.currentValue as? Int ?? 0
                            let label = options.first(where: { $0.value == current })?.label ?? "\(current)"
                            Text(label)
                                .font(.caption.weight(.medium))
                                .padding(.horizontal, 10)
                                .padding(.vertical, 6)
                                .background(Color.purple.opacity(0.15), in: Capsule())
                        }
                    }
                }

                if case .pick(let options) = state.tweak.type {
                    let current = state.currentValue as? Int ?? 0
                    if let opt = options.first(where: { $0.value == current }), current != 0 {
                        Text("Current: \(opt.label) — \(opt.detail)")
                            .font(.caption2)
                            .foregroundStyle(.purple)
                    }
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
        }
    }

    // MARK: - Diagnostic Card

    @ViewBuilder
    private var diagnosticCard: some View {
        if !gestalt.grantStatus.isEmpty || !gestalt.lastError.isEmpty {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Label("Diagnostics", systemImage: "stethoscope")
                        .font(.subheadline.weight(.semibold))
                    Spacer()
                }
                Divider()
                HStack {
                    Text("Permiso de sandbox:")
                        .font(.caption.weight(.medium))
                    Text(gestalt.grantStatus)
                        .font(.caption.weight(.bold))
                        .foregroundStyle(gestalt.grantStatus == "OK" ? .green : .red)
                }
                if let path = gestalt.plistPath {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Ruta del fichero:")
                            .font(.caption.weight(.medium))
                        Text(path)
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
                if gestalt.plistKeyCount > 0 {
                    HStack {
                        Text("Keys in CacheExtra:")
                            .font(.caption.weight(.medium))
                        Text("\(gestalt.plistKeyCount)")
                            .font(.caption.weight(.bold))
                    }
                }
                HStack {
                    Text("CacheData:")
                        .font(.caption.weight(.medium))
                    Text(gestalt.hasCacheData ? "Present" : "Not present")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(gestalt.hasCacheData ? .green : .orange)
                }
                if !gestalt.cacheDataPatchInfo.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("CacheData Analysis:")
                            .font(.caption.weight(.medium))
                        Text(gestalt.cacheDataPatchInfo)
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
                // EL VOLCADO, PLEGADO.
                //
                // mg_diag() imprime la tabla de secciones Mach-O del binario de la app: unas
                // cuarenta lineas de [__TEXT,__swift5_types2] addr=... sz=... Eso es salida de
                // depuracion, y estaba ocupando la mitad de la tarjeta en el aparato del duenyo.
                // Lo util son las ultimas lineas, las de busqueda de claves (AOD, greenTea,
                // notGreenTea, slot_count): un idx=-1 significa que la clave no esta en el plist.
                // Esas se quedan a la vista; el resto se pliega.
                if !gestalt.mgDiagText.isEmpty {
                    VStack(alignment: .leading, spacing: 6) {
                        let lineas = gestalt.mgDiagText
                            .split(separator: "\n", omittingEmptySubsequences: true)
                            .map(String.init)
                        let claves = lineas.filter { $0.contains("idx=") || $0.hasPrefix("slot_count") }
                        if !claves.isEmpty {
                            Text("Busqueda de claves:")
                                .font(.caption.weight(.medium))
                            ForEach(claves, id: \.self) { l in
                                Text(l)
                                    .font(.system(.caption2, design: .monospaced))
                                    .foregroundStyle(l.contains("idx=-1") ? Color.secondary : Color.green)
                            }
                            Text("idx=-1 quiere decir que esa clave no esta en el plist, que es lo normal para lo que tu aparato no tiene.")
                                .font(.caption2).foregroundStyle(.secondary)
                        }
                        DisclosureGroup("Volcado del binario (\(lineas.count) lineas)") {
                            Text(gestalt.mgDiagText)
                                .font(.system(.caption2, design: .monospaced))
                                .foregroundStyle(.secondary)
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        .font(.caption.weight(.medium))
                    }
                }
                // EL CANDADO, A LA VISTA Y CON SU BOTON AL LADO.
                //
                // Antes esto ponia "Locked" en AZUL, en ingles, dentro de la lista de
                // diagnostico, y el unico modo de quitarlo era entrar en un menu llamado
                // "Bloquear el fichero del sistema". Para deshacer un candado habia que entrar
                // en el menu de ponerlo. El duenyo del aparato no lo encontro, y con razon.
                //
                // Y no es un adorno: verificado en XNU (vfs_subr.c:9916 y :9930), con
                // UF_IMMUTABLE puesto, escribir, truncar, renombrar encima y borrar devuelven
                // EPERM "DENIED - file is immutable". Eso incluye a iOS: con la marca puesta el
                // propio sistema no puede refrescar su cache de MobileGestalt. Los informes de
                // WebKit (bugs 211739 y 214650) dicen lo que cuesta una cache obsoleta: toda
                // consulta de MobileGestalt falla en el proceso de contenido, y hay colgadas.
                //
                // Quitarlo no escribe contenido: es chflags(ruta, 0) y nada mas. El fichero es
                // del usuario (uid 501) y UF_IMMUTABLE esta dentro de UF_SETTABLE, la "mask of
                // owner changeable flags" (stat.h:471), asi que no hace falta root.
                if gestalt.isImmutable {
                    VStack(alignment: .leading, spacing: 8) {
                        Label("El fichero esta bloqueado", systemImage: "lock.trianglebadge.exclamationmark")
                            .font(.caption.weight(.bold))
                            .foregroundStyle(Color.orange)
                        Text("Lleva la marca UF_IMMUTABLE, que la puso esta app en una version anterior. Mientras este puesta, ni tu ni iOS podeis reescribir este fichero: el sistema no puede refrescar su cache de MobileGestalt.")
                            .font(.caption2).foregroundStyle(.secondary)
                        Button {
                            gestalt.clearImmutable()
                        } label: {
                            Label("Quitar el bloqueo", systemImage: "lock.open")
                                .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(.orange)
                        .disabled(gestalt.isLoading)
                        Text("Solo borra la marca. No escribe ni un byte del contenido.")
                            .font(.caption2).foregroundStyle(.secondary)
                    }
                    .padding(10)
                    .background(Color.orange.opacity(0.12))
                    .clipShape(RoundedRectangle(cornerRadius: 10))
                } else {
                    HStack {
                        Text("Bloqueado:").font(.caption.weight(.medium))
                        Text("no").font(.caption.weight(.bold)).foregroundStyle(Color.secondary)
                    }
                }
                if !gestalt.eligibilityStatus.isEmpty {
                    HStack {
                        Text("Eligibility:")
                            .font(.caption.weight(.medium))
                        Text(gestalt.eligibilityStatus)
                            .font(.caption.weight(.bold))
                            .foregroundStyle(gestalt.eligibilityStatus.hasPrefix("OK") ? .green : (gestalt.eligibilityStatus == "N/A" ? .secondary : .red))
                    }
                }
                if !gestalt.deviceModel.isEmpty {
                    HStack {
                        Text("Device:")
                            .font(.caption.weight(.medium))
                        // "Unknown (subtype 0)" no significaba que no supieramos que aparato es.
                        // Significa que ArtworkDeviceSubType no esta en ESTE plist: la clave vive
                        // en otro sitio de la cache, no en el diccionario extra que leemos aqui.
                        // Decirlo como "Unknown" hacia pensar en un fallo donde no lo hay.
                        Text(gestalt.deviceSubtype == 0
                             ? "\(gestalt.deviceModel) - ArtworkDeviceSubType no esta en este plist"
                             : "\(gestalt.deviceModel) (subtype \(gestalt.deviceSubtype))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                if !gestalt.lastError.isEmpty {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Fallo:")
                            .font(.caption.weight(.medium))
                            .foregroundStyle(.red)
                        Text(gestalt.lastError)
                            .font(.caption2)
                            .foregroundStyle(.red.opacity(0.8))
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
            }
            .padding()
            .background(Color(.secondarySystemGroupedBackground), in: RoundedRectangle(cornerRadius: 12))
        }
    }

    // MARK: - Load Prompt

    private var loadPrompt: some View {
        VStack(spacing: 16) {
            Image(systemName: "wrench.and.screwdriver")
                .font(.system(size: 48))
                .foregroundStyle(.purple.opacity(0.6))
            Text("Toca para cargar los ajustes del sistema")
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Button {
                gestalt.loadGestalt()
            } label: {
                Label("Cargar los ajustes", systemImage: "bolt.fill")
                    .font(.headline)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 14)
            }
            .buttonStyle(.borderedProminent)
            .tint(.purple)
        }
        .padding(.vertical, 30)
    }

    // MARK: - Loading Overlay

    @ViewBuilder
    private var loadingOverlay: some View {
        if gestalt.isLoading {
            Color.black.opacity(0.4)
                .ignoresSafeArea()
                .overlay {
                    VStack(spacing: 16) {
                        ProgressView()
                            .scaleEffect(1.5)
                            .tint(.white)
                        Text(gestalt.statusMessage)
                            .font(.headline)
                            .foregroundStyle(.white)
                    }
                    .padding(32)
                    .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 20))
                }
        }
    }
}
