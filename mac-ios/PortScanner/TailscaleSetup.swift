import SwiftUI

/// Install commands and next steps, taken from the Tailscale docs.
enum TailscaleGuide {
    static func script(os: ServerOS, ssh: Bool) -> String {
        switch os {
        case .linux:
            let up = ssh ? "sudo tailscale up --ssh" : "sudo tailscale up"
            return #"""
            #!/bin/bash
            # Works on the Linux distributions Tailscale supports (Debian, Ubuntu, Fedora, RHEL, Arch ...).
            set -e
            command -v curl >/dev/null 2>&1 || { echo "Install curl first, then run this again."; exit 1; }
            curl -fsSL https://tailscale.com/install.sh | sh
            # This prints a login link. Open it in a browser and sign in.
            """# + "\n" + up + "\n" + #"""
            echo "This server's Tailscale address:"
            tailscale ip -4
            """#
        case .mac:
            return #"""
            #!/bin/bash
            # macOS. Needs an admin account. Installs Homebrew first if it is missing.
            set -e
            if ! command -v brew >/dev/null 2>&1; then
              /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
            fi
            eval "$(/opt/homebrew/bin/brew shellenv 2>/dev/null || /usr/local/bin/brew shellenv)"
            brew install --cask tailscale-app
            open -a Tailscale
            echo "Sign in from the Tailscale icon in the menu bar, then run:"
            echo "  /Applications/Tailscale.app/Contents/MacOS/Tailscale ip -4"
            """#
        case .windows:
            return #"""
            # Run in PowerShell as Administrator (right-click PowerShell > Run as administrator).
            winget install --id Tailscale.Tailscale -e --accept-package-agreements --accept-source-agreements
            # Then click the Tailscale icon in the system tray (use the up arrow if it is hidden) and choose Log in.
            # After logging in, this shows the PC's Tailscale address:
            #   & "C:\Program Files\Tailscale\tailscale.exe" ip -4
            """#
        }
    }

    static func notes(os: ServerOS) -> [String] {
        var n: [String] = []
        switch os {
        case .linux:
            n.append("Tailscale prints a login link. Open it, sign in, and the server shows up on the Machines page of the Tailscale admin console.")
        case .mac:
            n.append("Choose Log in from the Tailscale icon in the menu bar. If macOS asks you to allow Tailscale in System Settings > Privacy & Security, allow it and retry the install.")
        case .windows:
            n.append("Click the Tailscale icon in the system tray and choose Log in. Your browser opens to sign in.")
        }
        n.append("Install Tailscale on the device you connect from and sign in to the same account. Then use the server's Tailscale address (it starts with 100.) for SSH, the Crafty dashboard (https://100.x.x.x:8443) or Minecraft (100.x.x.x:25565).")
        n.append("Tailscale is private: only devices in your tailnet can reach the server. To let friends in, invite them or share the machine from the admin console. For public Minecraft access use playit.gg.")
        n.append("For a server that should stay connected, open its entry on the Machines page and turn off key expiry.")
        return n
    }
}

struct TailscaleSetupView: View {
    @ObservedObject var model: ScannerModel
    @Environment(\.dismiss) private var dismiss
    @State private var os: ServerOS
    @State private var tailscaleSSH = false
    @State private var message = ""
    @State private var detecting = false

    init(model: ScannerModel) {
        _model = ObservedObject(wrappedValue: model)
        let h = model.host.trimmingCharacters(in: .whitespaces).lowercased()
        let local = h.isEmpty || h == "127.0.0.1" || h == "localhost"
        #if os(macOS)
        _os = State(initialValue: local ? .mac : .linux)
        #else
        _os = State(initialValue: .linux)
        #endif
    }

    private var hostText: String { model.host.trimmingCharacters(in: .whitespaces) }
    private var isLocal: Bool { ["", "127.0.0.1", "localhost"].contains(hostText.lowercased()) }
    private var script: String { TailscaleGuide.script(os: os, ssh: tailscaleSSH) }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Text("Add Tailscale to the server").font(.title2)
                    Spacer()
                    Button("Done") { dismiss() }
                }
                Text("Tailscale puts the server on a private network with your own devices, so you can reach it from anywhere without opening ports on your router.")
                    .foregroundColor(.secondary)

                Text("Which operating system is the server running?").font(.headline)
                Picker("", selection: $os) {
                    ForEach(ServerOS.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                #if os(macOS)
                HStack(spacing: 10) {
                    Button(detecting ? "Detecting…" : "Detect from server over SSH") { detect() }
                        .disabled(detecting || isLocal)
                    Text(message).font(.callout).foregroundColor(.secondary)
                }
                #endif

                if os == .linux {
                    Toggle("Also turn on Tailscale SSH (log in over Tailscale without keys)", isOn: $tailscaleSSH)
                }

                Text("Commands for \(os.rawValue)").font(.headline)
                ScrollView(.horizontal) {
                    Text(script)
                        .font(.system(.callout, design: .monospaced))
                        .textSelection(.enabled)
                        .fixedSize(horizontal: true, vertical: true)
                        .padding(10)
                }
                .background(RoundedRectangle(cornerRadius: 6).fill(Color.gray.opacity(0.12)))

                HStack(spacing: 12) {
                    Button("Copy commands") { Platform.copy(script) }
                    #if os(macOS)
                    Button("Run in Terminal") { runInTerminal() }
                        .disabled(!canRun)
                    #else
                    ShareLink(item: script)
                    #endif
                }
                if os == .windows {
                    Text("Run these in PowerShell as Administrator on the Windows machine.")
                        .font(.callout).foregroundColor(.secondary)
                }
                #if os(macOS)
                if os != .windows {
                    Text(isLocal ? "Runs on this Mac in a Terminal window."
                                 : "Copies the script to \(hostText) and runs it there. Terminal asks for the server password, so this app never sees it.")
                        .font(.callout).foregroundColor(.secondary)
                }
                #endif

                Divider()
                Text("After it's installed").font(.headline)
                ForEach(Array(TailscaleGuide.notes(os: os).enumerated()), id: \.offset) { index, line in
                    Text("\(index + 1). \(line)").fixedSize(horizontal: false, vertical: true)
                }
                HStack(spacing: 12) {
                    Button("Open Tailscale admin console") {
                        if let url = URL(string: "https://login.tailscale.com/admin/machines") { Platform.open(url) }
                    }
                    Button("Tailscale downloads") {
                        if let url = URL(string: "https://tailscale.com/download") { Platform.open(url) }
                    }
                }
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        #if os(macOS)
        .frame(minWidth: 700, minHeight: 640)
        #endif
    }

    #if os(macOS)
    private func isSafe(_ s: String) -> Bool {
        return s.range(of: "^[A-Za-z0-9._@-]+$", options: .regularExpression) != nil
    }

    private var canRun: Bool {
        if os == .windows { return false }
        if isLocal { return os == .mac }
        return isSafe(hostText) && isSafe(model.user) && !model.user.isEmpty
    }

    private func runInTerminal() {
        let port = Int(model.sshPortText) ?? 22
        do {
            let remote: (host: String, port: Int, user: String)? = isLocal ? nil : (host: hostText, port: port, user: model.user)
            try TerminalRunner.run(script: script, remote: remote)
            message = "Opened Terminal. Follow the prompts there."
        } catch {
            message = "Couldn't start: \(error.localizedDescription)"
        }
    }

    private func detect() {
        let host = hostText, user = model.user, pw = model.password
        let port = Int(model.sshPortText) ?? 22
        guard !user.isEmpty, !pw.isEmpty else {
            message = "Enter the username and password in the sidebar first."
            return
        }
        detecting = true
        message = ""
        Task {
            do {
                let found = try await Task.detached {
                    try Engine.detectServerOS(host: host, sshPort: port, user: user, password: pw)
                }.value
                if let f = found {
                    os = f
                    message = "Detected \(f.rawValue)."
                } else {
                    message = "Couldn't tell which system it is. Choose it above."
                }
            } catch {
                message = "SSH login failed: \(error.localizedDescription)"
            }
            detecting = false
        }
    }
    #endif
}
