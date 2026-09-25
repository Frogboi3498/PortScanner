import SwiftUI
import UniformTypeIdentifiers

struct RangePreset: Identifiable {
    let name: String
    let ranges: String
    var id: String { name }
}

final class CancelFlag { var isSet = false }

// MARK: - View model

@MainActor
final class ScannerModel: ObservableObject {
    @Published var host = ""
    @Published var sshPortText = "22"
    @Published var user = ""
    @Published var password = ""
    @Published var range = "1-10000"

    @Published var isScanning = false
    @Published var progress = 0.0
    @Published var status = "Enter a server you own, then choose Scan server."
    @Published var statusIsError = false
    @Published var results: [PortResult] = []
    @Published var selected: Int?

    // Scan options and result filtering
    @Published var speed = 1                 // 0 fast, 1 balanced, 2 thorough
    @Published var webOnly = false
    @Published var showMinecraft = false
    @Published var showTailscale = false
    @Published var filterText = ""
    private let cancelFlag = CancelFlag()

    static let presets: [RangePreset] = [
        RangePreset(name: "Web ports", ranges: "80,443,3000-3010,4000,5000,5173,8000-8100,8443,8888,9000-9100,9200"),
        RangePreset(name: "Common services", ranges: "21-25,53,80,110,143,443,445,465,587,631,993,995,1433,3000-3010,3306,3389,5000,5173,5432,5900,6379,8000-8100,8443,8888,9000-9100,11211,27017"),
        RangePreset(name: "1-1,024", ranges: "1-1024"),
        RangePreset(name: "1-10,000", ranges: "1-10000"),
        RangePreset(name: "All ports (slow)", ranges: "1-65535")
    ]

    var visibleResults: [PortResult] {
        let q = filterText.trimmingCharacters(in: .whitespaces).lowercased()
        return results.filter { r in
            if webOnly && r.web == nil { return false }
            if q.isEmpty { return true }
            let hay = "\(r.port) \(Engine.serviceName(r.port) ?? "") \(r.web?.title ?? "") \(r.web?.server ?? "")".lowercased()
            return hay.contains(q)
        }
    }

    func stop() {
        guard isScanning else { return }
        cancelFlag.isSet = true
        status = "Stopping…"
    }

    func copyList() {
        var lines: [String] = []
        for r in visibleResults {
            var line = "\(r.port)"
            if let name = Engine.serviceName(r.port) { line += "\t\(name)" }
            if let w = r.web { line += "\t\(w.url.absoluteString)" }
            lines.append(line)
        }
        Platform.copy(lines.joined(separator: "\n"))
        statusIsError = false
        status = "Copied \(lines.count) ports to the clipboard."
    }

    @Published var showExporter = false
    @Published var csvText = ""

    func exportCSV() {
        func q(_ s: String) -> String { return "\"" + s.replacingOccurrences(of: "\"", with: "\"\"") + "\"" }
        var lines = ["port,service,reachable,bound_to,url,http_status,title,server"]
        for r in visibleResults {
            var cols: [String] = []
            cols.append(String(r.port))
            cols.append(q(Engine.serviceName(r.port) ?? ""))
            cols.append(r.reachable ? "yes" : "no")
            cols.append(q(r.bind ?? ""))
            cols.append(q(r.web?.url.absoluteString ?? ""))
            cols.append(r.web == nil ? "" : String(r.web!.status))
            cols.append(q(r.web?.title ?? ""))
            cols.append(q(r.web?.server ?? ""))
            lines.append(cols.joined(separator: ","))
        }
        csvText = lines.joined(separator: "\n")
        showExporter = true
    }

    func exportFinished(_ result: Result<URL, Error>) {
        switch result {
        case .success(let url):
            statusIsError = false
            status = "Saved \(visibleResults.count) ports to \(url.lastPathComponent)."
        case .failure(let error):
            if (error as? CocoaError)?.code == .userCancelled { return }
            statusIsError = true
            status = "Couldn't save the file: \(error.localizedDescription)"
        }
    }

    // Remembered connections
    @Published var recent: [SavedConnection] = []
    @Published var rememberPassword = false

    init() {
        recent = ConnectionStore.load()
        if let latest = recent.first { apply(latest) }   // reopen with the latest connection filled in
    }

    private func apply(_ c: SavedConnection) {
        host = c.host
        sshPortText = String(c.port)
        user = c.user
        range = c.range
        if let saved = Keychain.password(for: c.id) {
            password = saved
            rememberPassword = true
        } else {
            password = ""
            rememberPassword = false
        }
    }

    /// Fill the form from a remembered connection.
    func load(_ c: SavedConnection) {
        apply(c)
        statusIsError = false
        status = "Loaded \(c.title). Choose Scan server."
    }

    func clearRecent() {
        for c in recent { Keychain.delete(for: c.id) }
        recent = []
        ConnectionStore.save([])
    }

    private func remember(host: String, port: Int, user: String, range: String, password: String) {
        let c = SavedConnection(host: host, port: port, user: user, range: range, lastUsed: Date())
        var list = recent.filter { $0.id != c.id }
        list.insert(c, at: 0)
        if list.count > 10 { list.removeLast(list.count - 10) }
        recent = list
        ConnectionStore.save(list)
        if rememberPassword && !password.isEmpty {
            Keychain.save(password, for: c.id)
        } else {
            Keychain.delete(for: c.id)
        }
    }

    func scan() {
        guard !isScanning else { return }
        let host = self.host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty else {
            status = "Enter a server IP or hostname."
            statusIsError = true
            return
        }
        let sshPort = Int(sshPortText) ?? 22
        let user = self.user.trimmingCharacters(in: .whitespaces)
        let pw = self.password
        let rangeText = self.range
        remember(host: host, port: sshPort, user: user, range: rangeText, password: pw)
        let flag = cancelFlag
        flag.isSet = false
        let timeout = [600.0, 1200.0, 2500.0][min(max(speed, 0), 2)]
        let startedAt = Date()
        filterText = ""

        isScanning = true
        results = []
        selected = nil
        progress = 0
        statusIsError = false
        status = "Starting…"

        Task { [self] in
            do {
                let ports = try Engine.parseRanges(rangeText)
                var note = "No username and password given, so this is a network scan only."
                var listeners: [Int: String] = [:]

                if !user.isEmpty && !pw.isEmpty {
                    self.status = "Logging in over SSH…"
                    do {
                        listeners = try await Task.detached(priority: .userInitiated) {
                            try Engine.sshListeningPorts(host: host, sshPort: sshPort, user: user, password: pw)
                        }.value
                        note = "SSH login worked: the server reports \(listeners.count) listening ports."
                    } catch {
                        note = "SSH login failed (\(error.localizedDescription)). Showing the network scan only."
                    }
                }

                self.status = "Scanning \(ports.count) ports…"
                let open = try await Task.detached(priority: .userInitiated) {
                    try Engine.tcpScan(host: host, ports: ports, timeoutMs: timeout, isCancelled: { flag.isSet }) { fraction in
                        Task { @MainActor in self.progress = fraction }
                    }
                }.value

                let openSet = Set(open)
                let allPorts = openSet.union(listeners.keys).subtracting([sshPort]).sorted()
                let toProbe = Array(allPorts.filter { openSet.contains($0) }.prefix(300))

                self.status = "Loading web pages on \(toProbe.count) open ports…"
                let webs = await Engine.probeAll(host: host, ports: toProbe)

                let rows = allPorts.map {
                    PortResult(port: $0, reachable: openSet.contains($0), bind: listeners[$0], web: webs[$0])
                }
                self.results = rows
                self.selected = rows.first(where: { $0.web != nil })?.port
                self.progress = 1
                let webCount = rows.filter { $0.web != nil }.count
                let head = flag.isSet ? "Scan stopped early. " : ""
                let secs = String(format: "%.1f", Date().timeIntervalSince(startedAt))
                self.status = "\(head)\(note) Scanned \(ports.count) ports in \(secs) s: \(rows.count) other ports open, \(webCount) with web pages."
                Platform.attention()
            } catch {
                self.status = error.localizedDescription
                self.statusIsError = true
            }
            self.isScanning = false
        }
    }
}

// MARK: - Views

struct ContentView: View {
    @ObservedObject var model: ScannerModel
    @State private var reloadID = 0

    init(model: ScannerModel) {
        _model = ObservedObject(wrappedValue: model)
    }

    var body: some View {
        rootContent
            .fileExporter(isPresented: $model.showExporter,
                          document: CSVDocument(text: model.csvText),
                          contentType: .commaSeparatedText,
                          defaultFilename: "ports") { result in
                model.exportFinished(result)
            }
            .sheet(isPresented: $model.showMinecraft) {
                MinecraftSetupView(model: model)
            }
            .sheet(isPresented: $model.showTailscale) {
                TailscaleSetupView(model: model)
            }
    }

    @ViewBuilder
    private var rootContent: some View {
        #if os(macOS)
        HSplitView {
            sidebar
                .frame(minWidth: 300, idealWidth: 340, maxWidth: 440, maxHeight: .infinity, alignment: .top)
            detail
                .frame(minWidth: 420, maxWidth: .infinity, maxHeight: .infinity)
        }
        #else
        NavigationStack {
            sidebar
                .navigationTitle("Port Scanner")
                .navigationBarTitleDisplayMode(.inline)
                .navigationDestination(for: Int.self) { port in
                    if let r = model.results.first(where: { $0.port == port }) {
                        pageView(r)
                            .navigationTitle("Port \(port)")
                            .navigationBarTitleDisplayMode(.inline)
                    }
                }
        }
        #endif
    }

    // Sidebar: one scrolling column, anchored to the top so nothing can be cut off.

    private var sidebar: some View {
        ScrollView(.vertical) {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text("Connection").font(.headline)
                    Spacer()
                    recentMenu
                }
                labeled("Server IP or hostname") {
                    TextField("203.0.113.10", text: $model.host)
                        .textFieldStyle(.roundedBorder)
                    .plainInput()
                }
                HStack(spacing: 10) {
                    #if os(macOS)
                    labeled("SSH port") {
                        TextField("22", text: $model.sshPortText)
                            .textFieldStyle(.roundedBorder)
                    .plainInput()
                    }
                    #endif
                    VStack(alignment: .leading, spacing: 3) {
                        HStack {
                            Text("Ports to scan").font(.caption).foregroundColor(.secondary)
                            Spacer()
                            presetsMenu
                        }
                        TextField("1-10000", text: $model.range)
                            .textFieldStyle(.roundedBorder)
                    .plainInput()
                    }
                }
                #if os(macOS)
                labeled("Username") {
                    TextField("", text: $model.user)
                        .textFieldStyle(.roundedBorder)
                    .plainInput()
                }
                labeled("Password") {
                    SecureField("", text: $model.password)
                        .textFieldStyle(.roundedBorder)
                    .plainInput()
                }
                Toggle("Remember password in Keychain", isOn: $model.rememberPassword)
                    .checkboxStyle()
                    .font(.callout)
                #endif
                labeled("Scan speed") {
                    Picker("", selection: $model.speed) {
                        Text("Fast").tag(0)
                        Text("Balanced").tag(1)
                        Text("Thorough").tag(2)
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                }
                Button(action: { model.scan() }) {
                    Text(model.isScanning ? "Scanning…" : "Scan server")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .keyboardShortcut(.defaultAction)
                .disabled(model.isScanning)

                if model.isScanning {
                    HStack(spacing: 10) {
                        ProgressView(value: model.progress)
                        Text("\(Int(model.progress * 100))%")
                            .font(.caption).foregroundColor(.secondary).monospacedDigit()
                        Button("Stop") { model.stop() }
                    }
                }
                Text(model.status)
                    .font(.callout)
                    .foregroundColor(model.statusIsError ? .red : .secondary)
                    .fixedSize(horizontal: false, vertical: true)

                Divider().padding(.vertical, 4)
                Button(action: { model.showMinecraft = true }) {
                    Label("Minecraft server setup", systemImage: "cube.fill")
                        .frame(maxWidth: .infinity)
                }
                .controlSize(.large)
                Button(action: { model.showTailscale = true }) {
                    Label("Add Tailscale to the server", systemImage: "network.badge.shield.half.filled")
                        .frame(maxWidth: .infinity)
                }
                .controlSize(.large)

                if !model.results.isEmpty {
                    Divider().padding(.vertical, 4)
                    HStack {
                        Text("Found ports (\(model.visibleResults.count))").font(.headline)
                        Spacer()
                        resultsMenu
                    }
                    TextField("Filter by port, title or service", text: $model.filterText)
                        .textFieldStyle(.roundedBorder)
                    .plainInput()
                    Toggle("Web pages only", isOn: $model.webOnly)
                        .checkboxStyle()
                        .font(.callout)
                    if model.visibleResults.isEmpty {
                        Text("Nothing matches the filter.")
                            .font(.callout).foregroundColor(.secondary)
                    }
                    LazyVStack(alignment: .leading, spacing: 4) {
                        ForEach(model.visibleResults) { r in
                            resultRow(r)
                                .contextMenu { rowMenu(r) }
                        }
                    }
                }
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .topLeading)
        }
        .background(Color.appBackground)
    }

    private var recentMenu: some View {
        Menu {
            if model.recent.isEmpty {
                Button("No recent connections") {}.disabled(true)
            } else {
                ForEach(Array(model.recent.enumerated()), id: \.element.id) { index, c in
                    Button(action: { model.load(c) }) {
                        Text(index == 0 ? "\(c.title)  (latest)" : c.title)
                    }
                }
                Divider()
                Button("Clear recent connections") { model.clearRecent() }
            }
        } label: {
            Label("Recent", systemImage: "clock.arrow.circlepath")
        }
        .compactMenu()
        .fixedSize()
    }

    @ViewBuilder
    private func resultRow(_ r: PortResult) -> some View {
        let label = row(r)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(8)
            .background(
                RoundedRectangle(cornerRadius: 6)
                    .fill(model.selected == r.port ? Color.accentColor.opacity(0.2) : Color.clear)
            )
            .contentShape(Rectangle())
        #if os(macOS)
        Button(action: { model.selected = r.port }) { label }
            .buttonStyle(.plain)
        #else
        if r.web != nil {
            NavigationLink(value: r.port) { label }
                .buttonStyle(.plain)
        } else {
            label
        }
        #endif
    }

    private var presetsMenu: some View {
        Menu {
            ForEach(ScannerModel.presets) { p in
                Button(p.name) { model.range = p.ranges }
            }
        } label: {
            Text("Presets")
        }
        .compactMenu()
        .fixedSize()
    }

    private var resultsMenu: some View {
        Menu {
            Button("Copy list") { model.copyList() }
            Button("Export as CSV…") { model.exportCSV() }
        } label: {
            Label("Share", systemImage: "square.and.arrow.up")
        }
        .compactMenu()
        .fixedSize()
    }

    @ViewBuilder
    private func rowMenu(_ r: PortResult) -> some View {
        Button("Copy port number") { copyToPasteboard("\(r.port)") }
        if let w = r.web {
            Button("Copy page address") { copyToPasteboard(w.url.absoluteString) }
            Button("Open in browser") { Platform.open(w.url) }
        }
    }

    private func copyToPasteboard(_ text: String) {
        Platform.copy(text)
    }

    private func labeled<Content: View>(_ title: String, @ViewBuilder content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(title).font(.caption).foregroundColor(.secondary)
            content()
        }
    }

    private func row(_ r: PortResult) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack {
                Text("Port \(r.port)").font(.headline)
                if let name = Engine.serviceName(r.port) {
                    Text(name).font(.caption).foregroundColor(.secondary)
                }
                Spacer()
                if r.web != nil {
                    Image(systemName: "globe").foregroundColor(.accentColor)
                }
            }
            if let w = r.web {
                Text(w.title.isEmpty ? "(no page title)" : w.title).lineLimit(1)
                Text("HTTP \(w.status)" + (w.server.isEmpty ? "" : " · \(w.server)"))
                    .font(.caption).foregroundColor(.secondary).lineLimit(1)
            } else {
                Text(r.reachable ? "Open, but no web page answered" : "Listening on the server, closed from here")
                    .font(.caption).foregroundColor(.secondary)
            }
            if let bind = r.bind {
                Text("Bound to \(bind)").font(.caption).foregroundColor(.secondary)
            }
        }
        .padding(.vertical, 3)
    }

    // Detail

    @ViewBuilder
    private var detail: some View {
        if let port = model.selected, let r = model.results.first(where: { $0.port == port }) {
            pageView(r)
        } else {
            placeholder("No page selected",
                        "Scan a server, then choose a port with a globe icon to load its page here.")
        }
    }

    @ViewBuilder
    private func pageView(_ r: PortResult) -> some View {
        if let w = r.web {
            VStack(spacing: 0) {
                VStack(alignment: .leading, spacing: 6) {
                    Text(w.url.absoluteString)
                        .font(.system(.body, design: .monospaced))
                        .lineLimit(1)
                        .truncationMode(.middle)
                    HStack(spacing: 12) {
                        Button("Reload") { reloadID += 1 }
                        Button("Copy address") { copyToPasteboard(w.url.absoluteString) }
                        Button("Open in browser") { Platform.open(w.url) }
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(10)
                Divider()
                WebView(url: w.url)
                    .id("\(w.url.absoluteString)#\(reloadID)")
            }
        } else {
            placeholder("Port \(r.port) has no web page",
                        "It accepts connections, but it didn't answer over HTTP or HTTPS.")
        }
    }

    private func placeholder(_ title: String, _ message: String) -> some View {
        VStack(spacing: 6) {
            Text(title).font(.title3)
            Text(message).foregroundColor(.secondary)
        }
        .multilineTextAlignment(.center)
        .padding()
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
