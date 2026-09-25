import SwiftUI
import UniformTypeIdentifiers
#if os(macOS)
import AppKit
#else
import UIKit
#endif

enum Platform {
    static func copy(_ text: String) {
        #if os(macOS)
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        #else
        UIPasteboard.general.string = text
        #endif
    }

    static func open(_ url: URL) {
        #if os(macOS)
        NSWorkspace.shared.open(url)
        #else
        UIApplication.shared.open(url)
        #endif
    }

    /// Bounces the Dock icon on Mac when a scan finishes in the background.
    static func attention() {
        #if os(macOS)
        NSApp.requestUserAttention(.informationalRequest)
        #endif
    }
}

extension Color {
    static var appBackground: Color {
        #if os(macOS)
        return Color(nsColor: .windowBackgroundColor)
        #else
        return Color(uiColor: .systemBackground)
        #endif
    }
}

extension View {
    func compactMenu() -> some View {
        #if os(macOS)
        return self.menuStyle(.borderlessButton)
        #else
        return self
        #endif
    }

    func checkboxStyle() -> some View {
        #if os(macOS)
        return self.toggleStyle(.checkbox)
        #else
        return self
        #endif
    }

    /// No auto-capitalising or auto-correcting for addresses and usernames.
    func plainInput() -> some View {
        #if os(macOS)
        return self.autocorrectionDisabled()
        #else
        return self.textInputAutocapitalization(.never).autocorrectionDisabled()
        #endif
    }

    func platformMinSize() -> some View {
        #if os(macOS)
        return self.frame(minWidth: 900, minHeight: 560)
        #else
        return self
        #endif
    }
}

/// A CSV file for the Save dialog (works on Mac, iPhone and iPad).
struct CSVDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.commaSeparatedText] }
    var text: String

    init(text: String) { self.text = text }

    init(configuration: ReadConfiguration) throws {
        text = String(decoding: configuration.file.regularFileContents ?? Data(), as: UTF8.self)
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        return FileWrapper(regularFileWithContents: Data(text.utf8))
    }
}
