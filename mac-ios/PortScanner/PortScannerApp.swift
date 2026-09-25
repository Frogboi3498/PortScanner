import SwiftUI

@main
struct PortScannerApp: App {
    @StateObject private var model = ScannerModel()

    var body: some Scene {
        WindowGroup("Port Scanner") {
            ContentView(model: model)
                .platformMinSize()
        }
        #if os(macOS)
        .defaultSize(width: 1120, height: 720)
        #endif
        .commands {
            ConnectionCommands(model: model)
            ScanCommands(model: model)
        }
    }
}

/// The "Connections" menu in the Mac menu bar.
struct ConnectionCommands: Commands {
    @ObservedObject var model: ScannerModel

    var body: some Commands {
        CommandMenu("Connections") {
            Button("Use Latest Connection") {
                if let latest = model.recent.first { model.load(latest) }
            }
            .keyboardShortcut("l", modifiers: [.command])
            .disabled(model.recent.isEmpty)

            Divider()

            if model.recent.isEmpty {
                Button("No recent connections") {}.disabled(true)
            } else {
                ForEach(model.recent) { c in
                    Button(c.title) { model.load(c) }
                }
            }

            Divider()

            Button("Clear Recent Connections") { model.clearRecent() }
                .disabled(model.recent.isEmpty)
        }
    }
}

/// The "Scan" menu in the Mac menu bar.
struct ScanCommands: Commands {
    @ObservedObject var model: ScannerModel

    var body: some Commands {
        CommandMenu("Scan") {
            Button("Scan Server") { model.scan() }
                .keyboardShortcut("r", modifiers: [.command])
                .disabled(model.isScanning)
            Button("Stop Scan") { model.stop() }
                .keyboardShortcut(".", modifiers: [.command])
                .disabled(!model.isScanning)

            Divider()

            Button("Copy Port List") { model.copyList() }
                .keyboardShortcut("c", modifiers: [.command, .shift])
                .disabled(model.results.isEmpty)
            Button("Export as CSV…") { model.exportCSV() }
                .keyboardShortcut("e", modifiers: [.command])
                .disabled(model.results.isEmpty)

            Divider()

            Button("Minecraft Server Setup…") { model.showMinecraft = true }
                .keyboardShortcut("m", modifiers: [.command, .shift])
            Button("Add Tailscale to the Server…") { model.showTailscale = true }
                .keyboardShortcut("t", modifiers: [.command, .shift])

            Menu("Ports to Scan") {
                ForEach(ScannerModel.presets) { p in
                    Button(p.name) { model.range = p.ranges }
                }
            }
        }
    }
}
