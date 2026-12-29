import Foundation
import Darwin

// MARK: - GreenTea / NotGreenTea master flags (CacheData gate keys)

private let kGreenTeaKey  = "iyfxmLogGVIaH7aEgqwcIA"   // must be FALSE (0) to enable overrides
private let kNotGreenTeaKey = "4snMZS8LJkSctKypt2m+xA"  // must be TRUE  (1) to enable overrides

// MARK: - Tweak Definitions

struct GestaltTweak: Identifiable, Hashable {
    let id: String
    let key: String          // MobileGestalt key hash (used for both CacheExtra and CacheData)
    let name: String
    let description: String
    let category: TweakCategory
    let type: TweakType
    let defaultValue: Any?
    let enabledValue: Any?
    var extraKey: String?    // Alternate CacheExtra key (e.g. "ArtworkDeviceSubType")

    enum TweakType {
        case bool
        case int
        case pick([PickOption])
    }

    struct PickOption: Hashable {
        let label: String
        let value: Int
        let detail: String
    }

    static func == (lhs: GestaltTweak, rhs: GestaltTweak) -> Bool { lhs.id == rhs.id }
    func hash(into hasher: inout Hasher) { hasher.combine(id) }
}

enum TweakCategory: String, CaseIterable {
    case display = "Display & UI"
    case hardware = "Buttons & Hardware"
    case features = "Features"
    case connectivity = "Connectivity"
    case advanced = "Advanced"

    var icon: String {
        switch self {
        case .display: return "sparkles.rectangle.stack"
        case .hardware: return "button.horizontal.top.press"
        case .features: return "star.circle"
        case .connectivity: return "wifi"
        case .advanced: return "gearshape.2"
        }
    }
}

// MARK: - Tweak State

/// Riesgo real de cada tweak en un iPhone14,3 (13 Pro Max) con iOS 27.0 y SIN ordenador.
/// Clasificado contra Nugget, Cowabunga, CowabungaLite, GestaltX, Erosion, Samae, Facet,
/// mdc0 y hotd0g. Lo que no tiene fuente se marca desconocido, no seguro.
enum RiesgoTweak: String {
    case seguro
    case reversible
    case peligroso
    case desconocido

    var etiqueta: String {
        switch self {
        case .seguro: return "SEGURO"
        case .reversible: return "REVERSIBLE"
        case .peligroso: return "PELIGROSO"
        case .desconocido: return "SIN IDENTIFICAR"
        }
    }

    var explicacion: String {
        switch self {
        case .seguro:
            return "Clave identificada en fuentes externas, el hardware existe, y el peor caso no toca el arranque de la interfaz."
        case .reversible:
            return "El hardware NO existe en este modelo, pero es un booleano bien tipado: el fallo esperado se queda en Ajustes y el aparato sigue arrancando, asi que se puede revertir desde la app."
        case .peligroso:
            return "Puede romper el arranque de la interfaz. Si SpringBoard no levanta, la app no se abre, y revertir exige que la app se abra. Sin ordenador no hay salida."
        case .desconocido:
            return "Esta clave no aparece en NINGUNO de los nueve repos de referencia. No se que escribe ni quien lo lee. No digo que sea peligrosa: digo que nadie puede decir que sea segura."
        }
    }
}

extension GestaltTweak {
    /// Fuera de esta tabla, desconocido. Es deliberado: lo no clasificado no se presume seguro.
    static let riesgos: [String: RiesgoTweak] = [
        // Clave identificada, hardware presente, peor caso fuera del arranque.
        "boot_chime": .seguro,
        "tap_to_wake": .seguro,
        "charge_limit": .seguro,
        // Hardware ausente, pero booleano bien tipado: el aparato sigue arrancando.
        "action_button": .reversible,
        "camera_control": .reversible,
        "pencil": .reversible,
        "apple_intelligence": .reversible,
        // Tocan el arranque de la interfaz, o destruyen una estructura del plist.
        "dynamic_island": .peligroso,
        "aod": .peligroso,
        "stage_manager": .peligroso,
        "internal_storage": .peligroso,
        "parallax": .peligroso,
        "thunderbolt": .peligroso,
        // Sin fuente que las identifique: promotion, crash_detect, medusa, wifi6e,
        // 5g_mmwave, uwb, metal_hdr, ringtone_store caen en desconocido por defecto.
    ]

    var riesgo: RiesgoTweak { Self.riesgos[id] ?? .desconocido }

    /// Estos dos no escriben un booleano: machacan una estructura.
    /// dynamic_island mete un Int encima de ArtworkTraits, que es un DICCIONARIO
    /// (ArtworkDeviceIdiom, ArtworkDeviceScaleFactor, CompatibleDeviceFallback...), y lo
    /// leen CoreUI y SpringBoard al levantar la interfaz.
    /// aod escribe solo UNA de las dos claves que Nugget y Erosion escriben siempre juntas
    /// (falta DeviceSupportsAlwaysOnTime), dejando un estado a medias sobre un panel que
    /// no baja de 10Hz. Se bloquean a nivel de escritura, no solo con un aviso.
    var destruyeEstructura: Bool { id == "dynamic_island" || id == "aod" }
}

struct TweakState: Identifiable {
    let id: String
    var currentValue: Any?
    var originalValue: Any?
    var isModified: Bool
    var tweak: GestaltTweak
}

// MARK: - Manager

class GestaltManager: ObservableObject {
    @Published var tweakStates: [TweakState] = []
    @Published var isLoading = false
    @Published var statusMessage = ""
    @Published var gestaltAccessible = false
    @Published var hasBackup = false
    @Published var modifiedCount = 0
    @Published var deviceModel = ""
    @Published var deviceSubtype = 0
    @Published var grantStatus = ""
    @Published var plistKeyCount = 0
    @Published var lastError = ""
    @Published var hasCacheData = false
    @Published var eligibilityStatus = ""
    @Published var isImmutable = false
    @Published var cacheDataPatchInfo = ""
    @Published var mgDiagText = ""
    /// Cierto cuando la app no tiene concedido ningun contenedor de App Group. Sin el,
    /// wq_grant no puede abrir el plist y TODA esta pantalla es inoperante: la firma de
    /// SideStore con Apple ID gratuito no concede los grupos group.1669a1048b00156e.X que
    /// pide el fichero de entitlements, que son los de FlareStore.
    @Published var sinAppGroup = false

    private let knownPaths = [
        "/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist",
        "/private/var/containers/Shared/SystemGroup/systemgroup.com.apple.mobilegestaltcache/Library/Caches/com.apple.MobileGestalt.plist"
    ]
    private let backupSuffix = ".cachewipe-backup"
    private(set) var plistPath: String?
    private var originalPlistData: Data?

    static let shared = GestaltManager()

    static let allTweaks: [GestaltTweak] = {
        var t = [GestaltTweak]()

        // Display & UI
        t.append(GestaltTweak(
            id: "dynamic_island", key: "oPeik/9e8lQWMszEjbPzng",
            name: "Device Subtype (Dynamic Island)",
            description: "Changes device appearance. Pick a model to get its UI features like Dynamic Island.",
            category: .display, type: .pick([
                .init(label: "Default", value: 0, detail: "Keep original"),
                .init(label: "iPhone 14 Pro", value: 2556, detail: "Dynamic Island"),
                .init(label: "iPhone 14 Pro Max", value: 2796, detail: "Dynamic Island"),
                .init(label: "iPhone 15 Pro", value: 2622, detail: "Dynamic Island + Action Button UI"),
                .init(label: "iPhone 15 Pro Max", value: 2868, detail: "Dynamic Island + Action Button UI"),
                .init(label: "iPhone 16 Pro", value: 2766, detail: "All latest features"),
                .init(label: "iPhone 16 Pro Max", value: 2976, detail: "All latest features"),
            ]),
            defaultValue: nil, enabledValue: nil,
            extraKey: "ArtworkDeviceSubType"
        ))
        t.append(GestaltTweak(
            id: "aod", key: "2OOJf1VhaM7NxfRok3HbWQ",
            name: "Always On Display",
            description: "Enables the Always On Display feature.",
            category: .display, type: .bool,
            defaultValue: false, enabledValue: true
        ))
        t.append(GestaltTweak(
            id: "promotion", key: "nMFHFySlwVIRkgRPRgJMUA",
            name: "ProMotion 120Hz",
            description: "Enables adaptive 120Hz refresh rate.",
            category: .display, type: .bool,
            defaultValue: false, enabledValue: true
        ))

        // Buttons & Hardware
        t.append(GestaltTweak(
            id: "action_button", key: "cT44WE1EohiwRzhsZ8xEsw",
            name: "Action Button",
            description: "Enables the customizable Action Button in Settings.",
            category: .hardware, type: .bool,
            defaultValue: false, enabledValue: true
        ))
        t.append(GestaltTweak(
            id: "camera_control", key: "CwvKxM2cEogD3p+HYgaW0Q",
            name: "Camera Control",
            description: "Enables the Camera Control button feature.",
            category: .hardware, type: .bool,
            defaultValue: false, enabledValue: true
        ))
        t.append(GestaltTweak(
            id: "boot_chime", key: "QHxt+hGLaBPbQJbXiUJX3w",
            name: "Boot Chime",
            description: "Plays a sound when the device starts up.",
            category: .hardware, type: .bool,
            defaultValue: false, enabledValue: true
        ))
        t.append(GestaltTweak(
            id: "tap_to_wake", key: "yZf3GTRMGTuwSV/lD7Cagw",
            name: "Tap to Wake",
            description: "Wake device by tapping the screen.",
            category: .hardware, type: .bool,
            defaultValue: false, enabledValue: true
        ))
        t.append(GestaltTweak(
            id: "pencil", key: "yhHcB0iH0d1XzPO/CFd3ow",
            name: "Apple Pencil Support",
            description: "Enables Apple Pencil hover and drawing.",
            category: .hardware, type: .bool,
            defaultValue: false, enabledValue: true
        ))

        // Features
        t.append(GestaltTweak(
            id: "apple_intelligence", key: "A62OafQ85EJAiiqKn4agtg",
            name: "Apple Intelligence",
            description: "Enables Apple Intelligence AI features.",
            category: .features, type: .bool,
            defaultValue: false, enabledValue: true
        ))
        t.append(GestaltTweak(
            id: "stage_manager", key: "qeaj75wk3HF4DwQ8qbIi7g",
            name: "Stage Manager",
            description: "Enables Stage Manager multitasking.",
            category: .features, type: .bool,
            defaultValue: false, enabledValue: true
        ))
        t.append(GestaltTweak(
            id: "charge_limit", key: "37NVydb//GP/GrhuTN+exg",
            name: "Charge Limit (80%)",
            description: "Shows the battery charging limit option in Settings.",
            category: .features, type: .bool,
            defaultValue: false, enabledValue: true
        ))
        t.append(GestaltTweak(
            id: "crash_detect", key: "HpRFTVJEOFyB7bYerFAglw",
            name: "Crash Detection",
            description: "Enables automatic crash detection and emergency SOS.",
            category: .features, type: .bool,
            defaultValue: false, enabledValue: true
        ))
        t.append(GestaltTweak(
            id: "internal_storage", key: "LBJfwOEzExRxzlAnSuI7eg",
            name: "Show Internal Storage",
            description: "Shows detailed internal storage info in Settings.",
            category: .features, type: .bool,
            defaultValue: false, enabledValue: true
        ))
        t.append(GestaltTweak(
            id: "parallax", key: "zHeENZu+wbg7PUprwNwBWg",
            name: "Parallax Wallpaper",
            description: "Enables the 3D parallax effect on wallpapers.",
            category: .features, type: .bool,
            defaultValue: false, enabledValue: true
        ))
        t.append(GestaltTweak(
            id: "medusa", key: "qcL5umGIGGq3+HKXC0rkjg",
            name: "Multitasking (Medusa)",
            description: "Enables iPad-style split-view multitasking.",
            category: .features, type: .bool,
            defaultValue: false, enabledValue: true
        ))

        // Connectivity
        t.append(GestaltTweak(
            id: "wifi6e", key: "k4QJ57yYERsHpRuA/y2VYg",
            name: "WiFi 6E",
            description: "Enables WiFi 6E (6 GHz band) support.",
            category: .connectivity, type: .bool,
            defaultValue: false, enabledValue: true
        ))
        t.append(GestaltTweak(
            id: "5g_mmwave", key: "nLbwFJiCMqorlA5s8RVYBQ",
            name: "5G mmWave",
            description: "Enables 5G millimeter wave connectivity.",
            category: .connectivity, type: .bool,
            defaultValue: false, enabledValue: true
        ))
        t.append(GestaltTweak(
            id: "uwb", key: "UmPLhbSig0kGA/8lpSxaCA",
            name: "Ultra Wideband (U1/U2)",
            description: "Enables UWB chip features for Precision Finding.",
            category: .connectivity, type: .bool,
            defaultValue: false, enabledValue: true
        ))
        t.append(GestaltTweak(
            id: "thunderbolt", key: "EqrsVvjcYDdxHBiQmGhAWw",
            name: "USB-C / Thunderbolt",
            description: "Enables Thunderbolt/USB4 data transfer speeds.",
            category: .connectivity, type: .bool,
            defaultValue: false, enabledValue: true
        ))

        // Advanced
        t.append(GestaltTweak(
            id: "metal_hdr", key: "CXB7BWIrE4oHuHIYCwWEJQ",
            name: "Metal HFR (High Frame Rate)",
            description: "Enables Metal high frame rate compositing.",
            category: .advanced, type: .bool,
            defaultValue: false, enabledValue: true
        ))
        t.append(GestaltTweak(
            id: "ringtone_store", key: "nHEEjkuaP0qa7JeDVno+Dg",
            name: "Ringtone Store",
            description: "Enables the Ringtone Store in Settings.",
            category: .advanced, type: .bool,
            defaultValue: false, enabledValue: true
        ))

        return t
    }()

    // MARK: - Load

    func loadGestalt() {
        guard wq_app_group() != nil else {
            sinAppGroup = true
            gestaltAccessible = false
            statusMessage = "Sin contenedor de App Group: esta pantalla no puede funcionar en esta instalacion."
            return
        }
        sinAppGroup = false
        isLoading = true
        statusMessage = "Granting access to MobileGestalt..."
        lastError = ""
        grantStatus = ""

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }

            print("[Gestalt] Starting gestalt load...")

            var foundPath: String?
            for path in self.knownPaths {
                let dir = (path as NSString).deletingLastPathComponent
                print("[Gestalt] Trying grant for: \(dir)")
                if wq_grant(dir) {
                    print("[Gestalt] Grant OK for: \(dir)")
                    if FileManager.default.fileExists(atPath: path) {
                        foundPath = path
                        print("[Gestalt] Plist found at: \(path)")
                        break
                    }
                }
            }

            if foundPath == nil {
                print("[Gestalt] Known paths failed, trying discovery...")
                foundPath = self.discoverGestaltPath()
            }

            guard let path = foundPath else {
                DispatchQueue.main.async {
                    self.statusMessage = "Cannot access MobileGestalt"
                    self.grantStatus = "FAILED"
                    self.lastError = "wq_grant failed for all paths"
                    self.isLoading = false
                    self.gestaltAccessible = false
                }
                return
            }

            // plistPath no es @Published ni la clase es @MainActor, asi que escribirla desde
            // este hilo de fondo mientras el body la lee (TweaksView, tarjeta de diagnostico)
            // es una carrera sobre una referencia no atomica: retain/release de ARC desde dos
            // hilos acaba en over-release. Que hoy haya un gate que casi siempre lo tape no lo
            // convierte en correcto.
            DispatchQueue.main.async { self.plistPath = path }
            let diagText = mg_diag()
            print("[Gestalt] mg_diag:\n\(diagText)")
            DispatchQueue.main.async {
                self.grantStatus = "OK"
                self.mgDiagText = diagText
            }

            let backupPath = path + self.backupSuffix
            let hasBackup = FileManager.default.fileExists(atPath: backupPath)

            guard let plistData = FileManager.default.contents(atPath: path) else {
                DispatchQueue.main.async {
                    self.statusMessage = "Cannot read plist"
                    self.isLoading = false
                }
                return
            }
            DispatchQueue.main.async { self.originalPlistData = plistData }
            print("[Gestalt] Plist data: \(plistData.count) bytes")

            guard let plist = try? PropertyListSerialization.propertyList(
                from: plistData, options: .mutableContainersAndLeaves, format: nil
            ) as? NSMutableDictionary else {
                DispatchQueue.main.async {
                    self.statusMessage = "Cannot parse plist"
                    self.isLoading = false
                }
                return
            }

            guard let extra = plist["CacheExtra"] as? NSDictionary else {
                DispatchQueue.main.async {
                    self.statusMessage = "No CacheExtra in plist"
                    self.isLoading = false
                }
                return
            }

            let cacheDataPresent = plist["CacheData"] != nil

            let keyCount = extra.count
            let subtype = (extra["ArtworkDeviceSubType"] ?? extra["oPeik/9e8lQWMszEjbPzng"]) as? Int ?? 0
            let model = extra["h63QSdBCiT/z0WU6rdQr6Q"] as? String ?? "Unknown"

            var states = [TweakState]()
            for tweak in Self.allTweaks {
                let current = extra[tweak.key]
                let isModified: Bool
                switch tweak.type {
                case .bool:
                    let cur = current as? Bool ?? false
                    let def = tweak.defaultValue as? Bool ?? false
                    isModified = cur != def
                case .int:
                    let cur = current as? Int ?? 0
                    let def = tweak.defaultValue as? Int ?? 0
                    isModified = cur != def
                case .pick:
                    isModified = false
                }
                states.append(TweakState(
                    id: tweak.id, currentValue: current,
                    originalValue: current, isModified: isModified, tweak: tweak
                ))
            }

            var fileStat = stat()
            let immutable = stat(path, &fileStat) == 0 && (fileStat.st_flags & UInt32(UF_IMMUTABLE)) != 0

            DispatchQueue.main.async {
                self.tweakStates = states
                self.gestaltAccessible = true
                self.hasBackup = hasBackup
                self.hasCacheData = cacheDataPresent
                self.isImmutable = immutable
                self.deviceSubtype = subtype
                self.deviceModel = model
                self.plistKeyCount = keyCount
                self.modifiedCount = states.filter(\.isModified).count
                self.statusMessage = "Loaded \(keyCount) keys"
                self.isLoading = false
            }
        }
    }

    // MARK: - Discover path

    private func discoverGestaltPath() -> String? {
        let bases = [
            "/var/containers/Shared/SystemGroup",
            "/private/var/containers/Shared/SystemGroup"
        ]
        for base in bases {
            if wq_grant(base) {
                if let items = try? FileManager.default.contentsOfDirectory(atPath: base) {
                    for item in items where item.contains("mobilegestalt") {
                        let candidate = "\(base)/\(item)/Library/Caches/com.apple.MobileGestalt.plist"
                        let dir = (candidate as NSString).deletingLastPathComponent
                        if wq_grant(dir) && FileManager.default.fileExists(atPath: candidate) {
                            return candidate
                        }
                    }
                }
            }

            let directPath = "\(base)/systemgroup.com.apple.mobilegestaltcache"
            if wq_grant(directPath) {
                let cachesDir = "\(directPath)/Library/Caches"
                if wq_grant(cachesDir) {
                    let plist = "\(cachesDir)/com.apple.MobileGestalt.plist"
                    if FileManager.default.fileExists(atPath: plist) {
                        return plist
                    }
                }
            }
        }
        return nil
    }

    // MARK: - Modify

    func toggleBool(id: String) {
        guard let idx = tweakStates.firstIndex(where: { $0.id == id }) else { return }
        let current = tweakStates[idx].currentValue as? Bool ?? false
        tweakStates[idx].currentValue = !current
        tweakStates[idx].isModified = true
    }

    func setPickValue(id: String, value: Int) {
        guard let idx = tweakStates.firstIndex(where: { $0.id == id }) else { return }
        tweakStates[idx].currentValue = value
        tweakStates[idx].isModified = true
    }

    // MARK: - Apply

    func applyChanges() { writeGestalt(forceAll: false) }
    func forceRewrite() { writeGestalt(forceAll: true) }

    private func writeGestalt(forceAll: Bool) {
        guard let path = plistPath else {
            statusMessage = "No plist loaded"
            return
        }

        let toWrite: [TweakState]
        if forceAll {
            toWrite = tweakStates.filter { state in
                switch state.tweak.type {
                case .bool: return (state.currentValue as? Bool) == true
                case .pick: return (state.currentValue as? Int ?? 0) != 0
                case .int: return state.currentValue != nil
                }
            }
        } else {
            toWrite = tweakStates.filter(\.isModified)
        }

        if toWrite.isEmpty && !forceAll {
            statusMessage = "No changes to apply"
            return
        }

        isLoading = true
        statusMessage = forceAll ? "Force rewriting..." : "Applying \(toWrite.count) tweaks..."
        lastError = ""

        // Instantanea en el hilo principal. tweakStates es una @Published que cambia con cada
        // interruptor que toca el usuario; leerla desde el hilo de fondo (como hacia el bucle de
        // forceAll) es una carrera de datos sobre un Array.
        let estadosAhora = tweakStates

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }

            let dir = (path as NSString).deletingLastPathComponent
            guard wq_grant(dir) else {
                DispatchQueue.main.async {
                    self.statusMessage = "Grant failed"
                    self.lastError = "wq_grant failed during apply"
                    self.isLoading = false
                }
                return
            }

            // Backup
            let backupPath = path + self.backupSuffix
            if !FileManager.default.fileExists(atPath: backupPath) {
                try? FileManager.default.copyItem(atPath: path, toPath: backupPath)
            }
            // Si la copia no existe despues de intentarla, NO se escribe. Antes el try? se
            // tragaba el fallo y mas abajo se ponia hasBackup = true a secas, asi que la
            // interfaz ensenaba el escudo de "Backup" sin que hubiera ninguna copia.
            let hayCopia = FileManager.default.fileExists(atPath: backupPath)
            if !hayCopia {
                DispatchQueue.main.async {
                    self.statusMessage = "SIN RESPALDO: no se pudo copiar el plist. No se escribe nada."
                    self.hasBackup = false
                    self.isLoading = false
                }
                return
            }

            guard let plistData = FileManager.default.contents(atPath: path) else {
                DispatchQueue.main.async {
                    self.statusMessage = "Cannot read plist"
                    self.isLoading = false
                }
                return
            }

            var format = PropertyListSerialization.PropertyListFormat.binary
            guard let plist = try? PropertyListSerialization.propertyList(
                from: plistData, options: .mutableContainersAndLeaves, format: &format
            ) as? NSMutableDictionary else {
                DispatchQueue.main.async {
                    self.statusMessage = "Cannot parse plist"
                    self.isLoading = false
                }
                return
            }

            guard let extra = plist["CacheExtra"] as? NSMutableDictionary else {
                DispatchQueue.main.async {
                    self.statusMessage = "No CacheExtra"
                    self.isLoading = false
                }
                return
            }

            // Step 1: Write all enabled tweaks to CacheExtra (backward compat)
            var writeCount = 0
            var bloqueados: [String] = []
            for state in toWrite {
                if state.tweak.destruyeEstructura {
                    bloqueados.append(state.tweak.name)
                    continue
                }
                if let val = state.currentValue {
                    extra[state.tweak.key] = val
                    if let alt = state.tweak.extraKey {
                        extra[alt] = val
                    }
                    writeCount += 1
                }
            }
            var forzadosSaltados: [String] = []
            if forceAll {
                for state in estadosAhora {
                    // Los que destruyen estructura quedan FUERA tambien aqui. Antes este bucle
                    // los escribia a false igual, saltandose el bloqueo que la fila promete:
                    // la etiqueta dice "BLOQUEADO: no se escribe aunque lo actives" y luego
                    // Force Rewrite lo escribia por detras, y ademas informaba de que no habia
                    // escrito nada.
                    guard !state.tweak.destruyeEstructura else {
                        forzadosSaltados.append(state.tweak.id)
                        continue
                    }
                    if case .bool = state.tweak.type, (state.currentValue as? Bool) == false {
                        extra[state.tweak.key] = false
                    }
                }
            }
            plist["CacheExtra"] = extra
            // La lista de bloqueados se rellenaba y no se usaba: se descartaban en silencio y
            // el mensaje final pedia reiniciar como si se hubiera escrito algo.
            let avisoBloqueados = bloqueados.isEmpty ? ""
                : " BLOQUEADOS, no escritos: " + bloqueados.joined(separator: ", ") + "."

            // Step 2: Patch gate flags in CacheData (greenTea=false, notGreenTea=true)
            // This tells iOS to trust CacheExtra values instead of querying the daemon.
            var cdStatus = "Not present"
            if var cacheData = plist["CacheData"] as? Data {
                let result = self.patchGateFlags(&cacheData)
                cdStatus = result
                plist["CacheData"] = cacheData
                print("[gestalt] CacheData gate flags: \(cdStatus)")
            }

            // Step 3: Write the plist
            do {
                let outputData = try PropertyListSerialization.data(
                    fromPropertyList: plist, format: .binary, options: 0
                )

                chflags(path, 0)
                try (outputData as NSData).write(toFile: path, options: .atomic)

                // NO se marca inmutable aqui. Antes esta linea era
                //     chflags(path, UInt32(UF_IMMUTABLE))
                // y dejaba el plist bloqueado en CADA aplicacion, sin pedirlo. Esa es la
                // combinacion que no tiene salida sin ordenador: si el plist queda mal Y
                // ademas inmutable, no se puede corregir ni borrar, porque quitar la marca
                // exige que la app arranque, que exige que el aparato arranque.
                // El chflags(path, 0) de arriba se queda: aplicar DESBLOQUEA, que es la
                // direccion segura. Bloquear es ahora solo el boton deliberado setImmutable().
                DispatchQueue.main.async { self.isImmutable = false }

                // Verify
                var verified = 0
                if let verifyData = FileManager.default.contents(atPath: path),
                   let verifyDict = try? PropertyListSerialization.propertyList(
                    from: verifyData, options: [], format: nil
                   ) as? [String: Any],
                   let verifyExtra = verifyDict["CacheExtra"] as? [String: Any] {
                    for state in toWrite {
                        if Self.mismoValor(verifyExtra[state.tweak.key], state.currentValue) {
                            verified += 1
                        }
                    }
                }

                DispatchQueue.main.async {
                    self.modifiedCount = writeCount
                    self.hasBackup = FileManager.default.fileExists(atPath: backupPath)
                    self.hasCacheData = plist["CacheData"] != nil
                    self.cacheDataPatchInfo = cdStatus
                    // Si no se ha escrito NADA, no se pide reiniciar: antes decia "REBOOT
                    // required" aunque lo unico seleccionado estuviera bloqueado.
                    self.statusMessage = writeCount == 0
                        ? "No se escribio ninguna clave.\(avisoBloqueados) Gates: \(cdStatus)."
                        : "CacheExtra: \(writeCount) (\(verified) ok). Gates: \(cdStatus).\(avisoBloqueados) REBOOT required."
                    self.isLoading = false
                }
            } catch {
                DispatchQueue.main.async {
                    self.statusMessage = "Write failed: \(error.localizedDescription)"
                    self.lastError = error.localizedDescription
                    self.isLoading = false
                }
            }
        }
    }

    /// Compara dos valores de plist.
    ///
    /// Antes la verificacion solo miraba que la clave EXISTIERA, de modo que una clave que ya
    /// estaba con el valor viejo contaba como escritura correcta y el recuento "(N ok)" salia
    /// inflado. Ahora se compara el valor.
    private static func mismoValor(_ leido: Any?, _ escrito: Any?) -> Bool {
        if leido == nil && escrito == nil { return true }
        guard let a = leido as? NSObject, let b = escrito as? NSObject else { return false }
        return a.isEqual(b)
    }

    // MARK: - CacheData Gate Flag Patching
    //
    // CacheData layout: N slots × 9 bytes
    //   Bytes [0 ..< N*8]:       value slots (8 bytes LE each)
    //   Bytes [N*8 ..< N*8+N]:   validity bytes (1 = trust cached value)
    //
    // Only the two gate flags need patching here; all tweak values go in CacheExtra.
    //   greenTea    = false (0) → enables cache overrides
    //   notGreenTea = true  (1) → confirms cache overrides enabled

    private func patchGateFlags(_ data: inout Data) -> String {
        let size = data.count
        guard size >= 9 && size % 9 == 0 else {
            return "size \(size) not valid (need multiple of 9)"
        }
        let slotCount = size / 9

        // Se trabaja sobre una COPIA y solo se devuelve si se pueden parchear LAS DOS ranuras.
        // Antes se escribia directamente sobre data y se devolvia "OK" con una sola parcheada,
        // que es justo el medio estado que esta app condena en otros sitios: greenTea a 0 sin
        // notGreenTea a 1 deja la cache diciendo dos cosas incompatibles.
        var copia = data
        var patched = 0
        var log = ""

        func patchSlot(key: String, label: String, value: UInt64) {
            let idx = Int(mg_cache_index(key))
            guard idx >= 0 && idx < slotCount else {
                log += "\(label): sin indice fiable (\(idx)) "
                return
            }
            let valueOff = idx * 8
            let validOff = slotCount * 8 + idx
            guard validOff < copia.count, valueOff + 8 <= slotCount * 8 else {
                log += "\(label): indice \(idx) fuera de rango "
                return
            }
            // La ranura tiene que PARECER una bandera de puerta antes de tocarla. Si lo que hay
            // ahi no es 0 ni 1, el indice apunta a otra cosa y escribir corromperia una entrada
            // ajena de la cache. Es la comprobacion que faltaba.
            let actualLE = copia.withUnsafeBytes {
                $0.loadUnaligned(fromByteOffset: valueOff, as: UInt64.self)
            }
            guard actualLE <= 1 else {
                log += "\(label): la ranura \(idx) vale \(actualLE), no es una bandera; no se toca "
                return
            }
            copia.replaceSubrange(valueOff ..< valueOff + 8,
                                  with: withUnsafeBytes(of: value.littleEndian) { Data($0) })
            copia[validOff] = 1
            log += "\(label)=\(value)@\(idx) "
            patched += 1
        }

        patchSlot(key: kGreenTeaKey,    label: "greenTea",    value: 0)
        patchSlot(key: kNotGreenTeaKey, label: "notGreenTea", value: 1)

        guard patched == 2 else {
            // No se toca nada. Los tweaks se escriben igual en CacheExtra; lo unico que se
            // pierde es el atajo de las banderas, que puede hacer que algun valor no se aplique.
            // Eso es un tweak que no funciona, no un movil que no arranca.
            return "NO TOCADO (\(patched)/2): \(log.trimmingCharacters(in: .whitespaces))"
        }
        data = copia
        return "OK (\(log.trimmingCharacters(in: .whitespaces)))"
    }

    // MARK: - Respring

    func respring() {
        let path = "/usr/bin/killall"
        var pid: pid_t = 0
        var argv: [UnsafeMutablePointer<CChar>?] = [
            strdup(path), strdup("SpringBoard"), nil
        ]
        let ret = posix_spawn(&pid, path, nil, nil, &argv, nil)
        argv.compactMap { $0 }.forEach { free($0) }
        if ret == 0 {
            statusMessage = "Respring sent"
        } else {
            statusMessage = "Respring failed (code \(ret)) — reboot manually"
        }
    }

    // MARK: - Restore

    func restoreBackup() {
        guard let path = plistPath else {
            statusMessage = "No plist loaded"
            return
        }

        isLoading = true
        statusMessage = "Restoring backup..."

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }

            let dir = (path as NSString).deletingLastPathComponent
            guard wq_grant(dir) else {
                DispatchQueue.main.async {
                    self.statusMessage = "Grant failed"
                    self.isLoading = false
                }
                return
            }

            let backupPath = path + self.backupSuffix
            guard FileManager.default.fileExists(atPath: backupPath) else {
                DispatchQueue.main.async {
                    self.statusMessage = "No backup found"
                    self.isLoading = false
                }
                return
            }

            do {
                // Antes esto era removeItem + copyItem: borraba el plist VIVO y luego copiaba.
                // Si la copia fallaba entre medias, el aparato se quedaba sin
                // com.apple.MobileGestalt.plist, y nada garantiza que iOS lo regenere.
                // Ahora se leen los bytes del respaldo y se escriben de una vez con .atomic:
                // el fichero nunca deja de existir, y si la lectura falla no se ha tocado nada.
                guard let datos = FileManager.default.contents(atPath: backupPath),
                      !datos.isEmpty else {
                    DispatchQueue.main.async {
                        self.statusMessage = "El respaldo no se puede leer o esta vacio. No se toca el plist."
                        self.isLoading = false
                    }
                    return
                }
                chflags(path, 0)
                try (datos as NSData).write(toFile: path, options: .atomic)
                DispatchQueue.main.async {
                    self.statusMessage = "Backup restored — REBOOT to take effect"
                    self.isLoading = false
                    self.loadGestalt()
                }
            } catch {
                DispatchQueue.main.async {
                    self.statusMessage = "Restore failed: \(error.localizedDescription)"
                    self.isLoading = false
                }
            }
        }
    }

    // MARK: - Bulk

    /// Activar en bloque SALTA los peligrosos y los sin identificar. Poner una etiqueta de
    /// riesgo en cada fila y dejar luego un boton que los activa todos de un toque seria
    /// ponerle cerradura a la puerta y dejar la ventana abierta: hay 6 PELIGROSO y 8 SIN
    /// IDENTIFICAR entre los 21. Quien quiera uno de esos, que lo active a mano y lea su
    /// etiqueta. Devuelve los que no ha tocado, para poder decirlo en la interfaz.
    @discardableResult
    func enableAll(in category: TweakCategory) -> [String] {
        var saltados: [String] = []
        for i in tweakStates.indices {
            guard tweakStates[i].tweak.category == category else { continue }
            guard case .bool = tweakStates[i].tweak.type else { continue }
            let r = tweakStates[i].tweak.riesgo
            if r == .peligroso || r == .desconocido || tweakStates[i].tweak.destruyeEstructura {
                saltados.append(tweakStates[i].tweak.name)
                continue
            }
            tweakStates[i].currentValue = true
            tweakStates[i].isModified = true
        }
        if !saltados.isEmpty {
            statusMessage = "Saltados por riesgo (actívalos a mano si los quieres): "
                + saltados.joined(separator: ", ")
        }
        return saltados
    }

    /// Desactivar en bloque devuelve cada tweak a SU VALOR ORIGINAL, no a false. Antes ponia
    /// false en todo, lo que ANADIA a CacheExtra claves que no estaban antes, incluidas las de
    /// hardware que este modelo SI tiene: desactivar acababa declarando ausente algo presente.
    func disableAll(in category: TweakCategory) {
        for i in tweakStates.indices {
            guard tweakStates[i].tweak.category == category else { continue }
            guard case .bool = tweakStates[i].tweak.type else { continue }
            let original = tweakStates[i].originalValue
            tweakStates[i].currentValue = original
            tweakStates[i].isModified = (original as? Bool) != (tweakStates[i].currentValue as? Bool)
                || (original == nil) != (tweakStates[i].currentValue == nil)
        }
        statusMessage = "Devueltos a su valor original."
    }

    // MARK: - Eligibility

    /// Donde vive la copia del eligibility.plist original.
    nonisolated static var rutaCopiaEligibility: String {
        (FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)
            .first?.path ?? NSTemporaryDirectory()) + "/eligibility-respaldo/eligibility.plist"
    }

    var hayCopiaEligibility: Bool {
        FileManager.default.fileExists(atPath: Self.rutaCopiaEligibility)
    }

    /// Devuelve el eligibility.plist original. Faltaba: se podia pisar y no deshacer.
    func restoreEligibility() {
        let copia = Self.rutaCopiaEligibility
        guard let d = FileManager.default.contents(atPath: copia), !d.isEmpty,
              let destino = try? String(contentsOfFile: copia + ".origen", encoding: .utf8),
              !destino.isEmpty else {
            eligibilityStatus = "No hay copia que devolver."
            return
        }
        isLoading = true
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            let dir = (destino as NSString).deletingLastPathComponent
            let ok = wq_grant(dir)
                && (try? (d as NSData).write(toFile: destino, options: .atomic)) != nil
            DispatchQueue.main.async {
                self.isLoading = false
                self.eligibilityStatus = ok
                    ? "Original devuelto. Reinicia para que se relea."
                    : "No se pudo devolver: el permiso de sandbox o la escritura fallaron. La copia se conserva."
            }
        }
    }

    func writeEligibility() {
        isLoading = true
        statusMessage = "Searching for eligibility container..."
        eligibilityStatus = ""

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }

            let eligibility: [String: Any] = [
                "OS_ELIGIBILITY_DOMAIN_GREYMATTER": [
                    "os_eligibility_answer_source_t": 3,
                    "os_eligibility_answer_t": 4,
                    "context": [
                        "OS_ELIGIBILITY_CONTEXT_ELIGIBLE_DEVICE_LANGUAGES": ["en"]
                    ],
                    "status": [
                        "OS_ELIGIBILITY_INPUT_DEVICE_LANGUAGE": 3,
                        "OS_ELIGIBILITY_INPUT_DEVICE_REGION_CODE": 3,
                        "OS_ELIGIBILITY_INPUT_EXTERNAL_BOOT_DRIVE": 3,
                        "OS_ELIGIBILITY_INPUT_GENERATIVE_MODEL_SYSTEM": 3,
                        "OS_ELIGIBILITY_INPUT_SHARED_IPAD": 3,
                        "OS_ELIGIBILITY_INPUT_SIRI_LANGUAGE": 3
                    ]
                ],
                "OS_ELIGIBILITY_DOMAIN_CALCIUM": [
                    "os_eligibility_answer_source_t": 3,
                    "os_eligibility_answer_t": 2,
                    "status": [
                        "OS_ELIGIBILITY_INPUT_CHINA_CELLULAR": 2
                    ]
                ]
            ]

            var wrote = false
            let bases = [
                "/var/containers/Shared/SystemGroup",
                "/private/var/containers/Shared/SystemGroup"
            ]

            for base in bases {
                if !wq_grant(base) { continue }
                guard let items = try? FileManager.default.contentsOfDirectory(atPath: base) else { continue }

                for item in items where item.lowercased().contains("eligib") {
                    let containerPath = "\(base)/\(item)"
                    let candidates = [
                        "\(containerPath)/Library/Caches/eligibility.plist",
                        "\(containerPath)/Library/eligibility.plist",
                        "\(containerPath)/eligibility.plist"
                    ]

                    for candidate in candidates {
                        let dir = (candidate as NSString).deletingLastPathComponent
                        guard wq_grant(dir) else { continue }
                        do {
                            if !FileManager.default.fileExists(atPath: dir) {
                                try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
                            }
                            // COPIA ANTES DE PISAR. Esto escribia un diccionario construido a
                            // mano encima del plist de eligibilityd y el contenido anterior, los
                            // dominios reales del aparato, no quedaba en ningun sitio: no habia
                            // respaldo ni camino de vuelta. Era el unico sitio de la app que
                            // escribia a ciegas sobre un fichero del sistema.
                            if FileManager.default.fileExists(atPath: candidate),
                               !FileManager.default.fileExists(atPath: Self.rutaCopiaEligibility) {
                                let dirC = (Self.rutaCopiaEligibility as NSString).deletingLastPathComponent
                                try? FileManager.default.createDirectory(
                                    atPath: dirC, withIntermediateDirectories: true)
                                guard let orig = FileManager.default.contents(atPath: candidate),
                                      !orig.isEmpty,
                                      (try? (orig as NSData).write(
                                          toFile: Self.rutaCopiaEligibility, options: .atomic)) != nil else {
                                    DispatchQueue.main.async {
                                        self.eligibilityStatus = "SIN COPIA: no se pudo guardar el original. No se escribe nada."
                                    }
                                    continue
                                }
                                // Y se apunta de que fichero es la copia, para poder devolverla.
                                try? candidate.write(toFile: Self.rutaCopiaEligibility + ".origen",
                                                     atomically: true, encoding: .utf8)
                            }
                            let data = try PropertyListSerialization.data(
                                fromPropertyList: eligibility, format: .binary, options: 0
                            )
                            try (data as NSData).write(toFile: candidate, options: .atomic)
                            wrote = true
                            DispatchQueue.main.async { self.eligibilityStatus = "OK" }
                            break
                        } catch {}
                    }
                    if wrote { break }
                }
                if wrote { break }
            }

            DispatchQueue.main.async {
                if wrote {
                    self.statusMessage = "Eligibility written — REBOOT required"
                } else {
                    self.statusMessage = "Eligibility: no accessible path"
                    self.eligibilityStatus = "N/A"
                    self.lastError = "eligibilityd not in SystemGroup container"
                }
                self.isLoading = false
            }
        }
    }

    // MARK: - Immutable Flag

    func checkImmutable() {
        guard let path = plistPath else { return }
        var st = stat()
        if stat(path, &st) == 0 {
            isImmutable = (st.st_flags & UInt32(UF_IMMUTABLE)) != 0
        }
    }

    func setImmutable() {
        guard let path = plistPath else { return }
        isLoading = true

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self = self else { return }
            let dir = (path as NSString).deletingLastPathComponent
            guard wq_grant(dir) else {
                DispatchQueue.main.async {
                    self.statusMessage = "Grant failed"
                    self.isLoading = false
                }
                return
            }

            let ret = chflags(path, UInt32(UF_IMMUTABLE))
            DispatchQueue.main.async {
                if ret == 0 {
                    self.isImmutable = true
                    self.statusMessage = "Plist locked (immutable)"
                } else {
                    let err = String(cString: strerror(errno))
                    self.statusMessage = "chflags failed: \(err)"
                    self.lastError = "errno \(errno): \(err)"
                }
                self.isLoading = false
            }
        }
    }

    func clearImmutable() {
        guard let path = plistPath else { return }
        let dir = (path as NSString).deletingLastPathComponent
        guard wq_grant(dir) else { return }
        if chflags(path, 0) == 0 {
            isImmutable = false
            statusMessage = "Immutable flag cleared"
        }
    }
}
