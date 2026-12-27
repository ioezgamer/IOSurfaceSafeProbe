import SwiftUI
import UIKit
import PhotosUI

struct TweaksView: View {
    @StateObject private var gestalt = GestaltManager.shared
    @StateObject private var sb = AlcanceProbe()
    @StateObject private var gp = GlobalPrefsManager()
    @StateObject private var mk = MarcadorTheme()
    @StateObject private var br = BarridoContenedores()
    @StateObject private var pf = PrefsProbe()
    @StateObject private var lz = LanzamientoTheme()
    @State private var confirmarLZ = false
    @State private var confirmarLZTodas = false
    @State private var fotoItem: PhotosPickerItem?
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
                VStack(spacing: 16) {
                    iconosCard
                    marcadorCard
                    lanzamientoCard
                    globalPrefsCard
                    springboardCard
                    barridoCard
                    prefsCard
                    headerCard
                    diagnosticCard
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
                                Label("Force Rewrite All", systemImage: "arrow.triangle.2.circlepath")
                            }
                            Button {
                                showImmutableConfirm = true
                            } label: {
                                Label("Lock Plist (Immutable)", systemImage: "lock.shield")
                            }
                            Button {
                                showEligibilityConfirm = true
                            } label: {
                                Label("Write AI Eligibility", systemImage: "brain")
                            }
                            Divider()
                            Button {
                                showRespringConfirm = true
                            } label: {
                                Label("Respring", systemImage: "arrow.clockwise.circle")
                            }
                        }
                        if gestalt.hasBackup {
                            Divider()
                            Button(role: .destructive) {
                                showRestoreConfirm = true
                            } label: {
                                Label("Restore Backup", systemImage: "arrow.uturn.backward")
                            }
                        }
                        Button {
                            gestalt.loadGestalt()
                        } label: {
                            Label("Reload", systemImage: "arrow.clockwise")
                        }
                    } label: {
                        Image(systemName: "ellipsis.circle")
                            .font(.title3)
                    }
                }
            }
            .onAppear {
                iconos.refrescar()
                gestalt.loadGestalt()
            }
            .overlay { loadingOverlay }
            .confirmationDialog("Apply Changes?", isPresented: $showApplyConfirm, titleVisibility: .visible) {
                Button("Apply \(pendingCount) tweaks", role: .destructive) {
                    gestalt.applyChanges()
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Modifica la cache de MobileGestalt. Reescribe el plist entero y hace falta reiniciar.\n\nCORRECCION IMPORTANTE: en una version anterior dije que aplicar NO marcaba el plist como inmutable. ERA FALSO. writeGestalt hacia chflags(path, UF_IMMUTABLE) justo despues de escribir, en CADA aplicacion. Ya esta quitado: ahora aplicar DESBLOQUEA el fichero, y bloquearlo es solo el boton deliberado. Si aplicaste algun tweak con una version anterior, el plist quedo inmutable; esta version lo desbloquea al aplicar de nuevo.\n\nCADA TWEAK LLEVA AHORA SU ETIQUETA DE RIESGO, sacada de comparar las 21 claves contra Nugget, Cowabunga, GestaltX, Erosion, Samae, Facet, mdc0 y hotd0g: 3 SEGURO, 4 REVERSIBLE, 6 PELIGROSO y 8 SIN IDENTIFICAR. Esas 8 no aparecen en ningun repo conocido: nadie puede decir que escriben.\n\nDOS ESTAN BLOQUEADOS A NIVEL DE ESCRITURA, no solo avisados. Dynamic Island mete un entero encima de ArtworkTraits, que es un DICCIONARIO que leen CoreUI y SpringBoard al levantar la interfaz. Always On Display escribe solo una de las dos claves que van siempre juntas. Esos dos no se escriben aunque los actives.\n\nY EL RESPALDO NO ES UNA RED: el .cachewipe-backup es un fichero inventado por esta app. iOS no sabe que existe y no lo restaura al arrancar. Solo sirve si el aparato ya arranca.")
            }
            .confirmationDialog("Restore Backup?", isPresented: $showRestoreConfirm, titleVisibility: .visible) {
                Button("Restore Original", role: .destructive) {
                    gestalt.restoreBackup()
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("This will undo all MobileGestalt modifications and restore the original plist. Reboot required.")
            }
            .confirmationDialog("Force Rewrite?", isPresented: $showForceConfirm, titleVisibility: .visible) {
                Button("Force Rewrite", role: .destructive) {
                    gestalt.forceRewrite()
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Reescribe en CacheExtra todos los tweaks activos.\n\nESTE TEXTO DECIA 'keeps CacheData intact' Y ERA FALSO: tanto Aplicar como esto parchean dos ranuras DENTRO de CacheData. El indice de esas ranuras salia de una heuristica que devolvia el primer entero plausible que encontrara, sin comprobar nada; ahora se exige que todos los candidatos coincidan y que la ranura contenga ya un 0 o un 1, y si no se cumple NO se toca CacheData. Un tweak que no surte efecto es molesto; una ranura ajena corrompida la lee SpringBoard al arrancar.")
            }
            .confirmationDialog("Respring?", isPresented: $showRespringConfirm, titleVisibility: .visible) {
                Button("Respring Now", role: .destructive) {
                    gestalt.respring()
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Restarts SpringBoard to apply changes without a full reboot. The app will close.")
            }
            .confirmationDialog("Write AI Eligibility?", isPresented: $showEligibilityConfirm, titleVisibility: .visible) {
                Button("Write Eligibility", role: .destructive) {
                    gestalt.writeEligibility()
                }
                Button("Cancel", role: .cancel) {}
            } message: {
                Text("Searches for the eligibility container in SystemGroup and writes an AI eligibility override. This may not work if the eligibility daemon doesn't use a container path.")
            }
            .confirmationDialog("Lock Plist?", isPresented: $showImmutableConfirm, titleVisibility: .visible) {
                Button("Clear Immutable Flag") {
                    gestalt.clearImmutable()
                }
                Button("Set Immutable Flag", role: .destructive) {
                    gestalt.setImmutable()
                }
                Button("Cancel", role: .cancel) {}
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
    private var lanzamientoCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Imagen de lanzamiento", systemImage: "rectangle.on.rectangle.angled")
                    .font(.headline)
                Spacer()
                if lz.buscando || lz.trabajando { ProgressView() }
            }

            Text("Lo que se ve al abrir una app y su tarjeta en el conmutador. MEDIDO: escribible en 62 apps; ficheros .ktx con cabecera AAPL, todos de 3981336 bytes. Se escribe un PNG encima conservando nombre y dimensiones, que es lo que hace GestaltX.\n\nRIESGO REAL: quien los lee es SpringBoard, y la descripcion del fichero vive en una ruta que este aparato niega, asi que no se puede actualizar. Si SpringBoard no lo digiere, lo peor seria un bucle de respring. Por eso: copia antes de tocar, restaurar byte a byte, y UNA APP CADA VEZ. Empieza por una que no uses.")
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
                .disabled(lz.buscando || sb.contenedoresCache == nil)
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
                let lado = max(img.size.width, img.size.height)
                let f: UIImage
                if lado > 2048 {
                    let e = 2048 / lado
                    let tam = CGSize(width: img.size.width * e, height: img.size.height * e)
                    let fmt = UIGraphicsImageRendererFormat.default()
                    fmt.scale = 1
                    f = UIGraphicsImageRenderer(size: tam, format: fmt).image { _ in
                        img.draw(in: CGRect(origin: .zero, size: tam))
                    }
                } else {
                    f = img
                }
                await MainActor.run {
                    lz.foto = f
                    if lz.modo == .color { lz.modo = .foto }
                }
            }
        }
        .confirmationDialog("Ponerlo en TODAS las apps?",
                            isPresented: $confirmarLZTodas, titleVisibility: .visible) {
            Button("Si, en las \(lz.apps.count)", role: .destructive) { lz.aplicarATodas() }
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

            temaControles

            Button { confirmarLZTodas = true } label: {
                Text("Poner este tema en las \(lz.apps.count) apps")
                    .fontWeight(.semibold)
                    .frame(maxWidth: .infinity).padding(.vertical, 10)
            }
            .buttonStyle(.borderedProminent)
            .tint(.purple)
            .disabled(lz.trabajando || (lz.modo != .color && lz.foto == nil))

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
            .disabled(br.corriendo || sb.contenedoresCache == nil)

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
    private var globalPrefsCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Label("Ajustes de SpringBoard", systemImage: "slider.horizontal.3")
                    .font(.headline)
                Spacer()
                if gp.cargando || gp.aplicando { ProgressView() }
            }

            if !gp.mensaje.isEmpty {
                Text(gp.mensaje).font(.caption)
                    .foregroundStyle(gp.alcanzable ? Color.secondary : Color.orange)
            }

            if gp.estados.isEmpty {
                Text("MEDIDO EN ESTE APARATO: la fuga de esta app no autoriza /var/mobile/Library/Preferences, asi que estos tweaks NO se pueden aplicar aqui. El codigo esta completo y falla sin tocar nada. Haria falta un segundo canal (el blobswap que usa Erosion) que esta app no lleva. Se deja para que el sondeo lo confirme en tu caso.")
                    .font(.caption).foregroundStyle(.secondary)
                Button("Leer ajustes actuales") { gp.cargar() }
                    .buttonStyle(.borderedProminent)
                    .disabled(gp.cargando)
            } else {
                ForEach(Array(Set(gp.estados.map(\.tweak.grupo))).sorted(), id: \.self) { grupo in
                    VStack(alignment: .leading, spacing: 6) {
                        Text(grupo.uppercased())
                            .font(.caption2).fontWeight(.semibold).foregroundStyle(.secondary)
                        ForEach(gp.estados.filter { $0.tweak.grupo == grupo }) { e in
                            Toggle(isOn: Binding(
                                get: { e.deseado },
                                set: { _ in gp.alternar(e.id) })) {
                                VStack(alignment: .leading, spacing: 1) {
                                    HStack(spacing: 5) {
                                        Text(e.tweak.titulo).font(.subheadline)
                                        if e.cambiado {
                                            Circle().fill(.orange).frame(width: 6, height: 6)
                                        }
                                    }
                                    Text(e.tweak.detalle).font(.caption2).foregroundStyle(.secondary)
                                }
                            }
                            .disabled(gp.aplicando)
                        }
                    }
                    .padding(.vertical, 2)
                }

                HStack(spacing: 10) {
                    Button { confirmarGP = true } label: {
                        Text(gp.pendientes > 0 ? "Aplicar \(gp.pendientes)" : "Sin cambios")
                            .fontWeight(.semibold)
                            .frame(maxWidth: .infinity).padding(.vertical, 9)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(gp.pendientes == 0 || gp.aplicando)

                    if gp.pendientes > 0 {
                        Button("Descartar") { gp.descartar() }
                            .buttonStyle(.bordered).disabled(gp.aplicando)
                    }
                }

                if gp.hayRespaldo {
                    Button(role: .destructive) { confirmarRevertirGP = true } label: {
                        Text("Revertir todo a como estaba").font(.caption)
                    }
                    .disabled(gp.aplicando)
                }

                Text("Tras aplicar hace falta respring. Aviso: un REINICIO limpio puede deshacer el cambio, porque cfprefsd vuelca su copia en memoria al apagar y pisa el fichero.")
                    .font(.caption2).foregroundStyle(.secondary)
            }
        }
        .padding()
        .background(Color(.secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 12))
        .alert("Escribir en .GlobalPreferences.plist", isPresented: $confirmarGP) {
            Button("Aplicar", role: .destructive) { gp.aplicar() }
            Button("Cancelar", role: .cancel) { }
        } message: {
            Text("Se modifican \(gp.pendientes) claves de un fichero vivo del sistema. Antes se guarda el valor anterior de cada una, y despues se relee para verificar. Si la verificacion falla se te dice y no se sigue.")
        }
        .alert("Revertir todo", isPresented: $confirmarRevertirGP) {
            Button("Revertir", role: .destructive) { gp.revertirTodo() }
            Button("Cancelar", role: .cancel) { }
        } message: {
            Text("Cada clave que esta app toco vuelve a su valor anterior, o se borra si antes no existia. No se toca ninguna clave ajena al catalogo.")
        }
    }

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

            Text("MobileGestalt Tweaks")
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
                            Text("Backup")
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
                    Label("Restore", systemImage: "arrow.uturn.backward")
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
                Label("Apply (\(pendingCount))", systemImage: "checkmark.circle.fill")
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
                    Button("Enable All") { gestalt.enableAll(in: category) }
                        .font(.caption.weight(.medium))
                        .buttonStyle(.bordered)
                        .tint(.green)
                    Button("Disable All") { gestalt.disableAll(in: category) }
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
                    Text("Grant Status:")
                        .font(.caption.weight(.medium))
                    Text(gestalt.grantStatus)
                        .font(.caption.weight(.bold))
                        .foregroundStyle(gestalt.grantStatus == "OK" ? .green : .red)
                }
                if let path = gestalt.plistPath {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Plist Path:")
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
                if !gestalt.mgDiagText.isEmpty {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Binary Scan Diag:")
                            .font(.caption.weight(.medium))
                        Text(gestalt.mgDiagText)
                            .font(.system(.caption2, design: .monospaced))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                }
                HStack {
                    Text("Immutable:")
                        .font(.caption.weight(.medium))
                    Text(gestalt.isImmutable ? "Locked" : "Not locked")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(gestalt.isImmutable ? .blue : .secondary)
                    if gestalt.isImmutable {
                        Image(systemName: "lock.fill")
                            .font(.caption2)
                            .foregroundStyle(.blue)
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
                        Text("\(gestalt.deviceModel) (subtype \(gestalt.deviceSubtype))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
                if !gestalt.lastError.isEmpty {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Error:")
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
            Text("Tap to load MobileGestalt tweaks")
                .font(.subheadline)
                .foregroundStyle(.secondary)
            Button {
                gestalt.loadGestalt()
            } label: {
                Label("Load Tweaks", systemImage: "bolt.fill")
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
