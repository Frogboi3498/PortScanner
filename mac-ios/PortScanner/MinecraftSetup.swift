import SwiftUI

enum ServerOS: String, CaseIterable, Identifiable {
    case linux = "Linux"
    case mac = "macOS"
    case windows = "Windows"
    var id: String { rawValue }
}

/// Install commands and next steps, taken from the Crafty Controller and playit.gg docs.
enum MinecraftGuide {
    static func script(os: ServerOS, crafty: Bool, playit: Bool) -> String {
        var parts: [String] = []
        switch os {
        case .linux:
            parts.append(#"""
            #!/bin/bash
            # Debian / Ubuntu style Linux. Run as a user that has sudo rights.
            set -e
            sudo apt update
            sudo apt install -y git curl gnupg
            sudo apt install -y openjdk-21-jre-headless || sudo apt install -y default-jre-headless
            """#)
            if crafty {
                parts.append(#"""
                echo "== Crafty Controller =="
                [ -d crafty-installer-4.0 ] || git clone https://gitlab.com/crafty-controller/crafty-installer-4.0.git
                cd crafty-installer-4.0
                sudo ./install_crafty.sh
                cd ..
                # If you said yes to the service file, start Crafty now and on every boot:
                sudo systemctl enable --now crafty || true
                echo "Crafty dashboard: https://$(hostname -I | awk '{print $1}'):8443"
                """#)
            }
            if playit {
                parts.append(#"""
                echo "== playit.gg =="
                curl -SsL https://playit-cloud.github.io/ppa/key.gpg | gpg --dearmor | sudo tee /etc/apt/trusted.gpg.d/playit.gpg >/dev/null
                echo "deb [signed-by=/etc/apt/trusted.gpg.d/playit.gpg] https://playit-cloud.github.io/ppa/data ./" | sudo tee /etc/apt/sources.list.d/playit-cloud.list
                sudo apt update
                sudo apt install -y playit
                sudo systemctl enable --now playit || true
                echo "Now link the agent to your playit.gg account (open the claim link it prints):"
                playit setup
                """#)
            }
        case .mac:
            parts.append(#"""
            #!/bin/bash
            # macOS. Needs an admin account. Installs Homebrew first if it is missing.
            set -e
            if ! command -v brew >/dev/null 2>&1; then
              /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
            fi
            eval "$(/opt/homebrew/bin/brew shellenv 2>/dev/null || /usr/local/bin/brew shellenv)"
            brew install git python3 openjdk@21
            sudo ln -sfn "$(brew --prefix openjdk@21)/libexec/openjdk.jdk" /Library/Java/JavaVirtualMachines/openjdk-21.jdk
            """#)
            if playit {
                parts.append(#"""
                echo "== playit.gg =="
                echo "playit's Mac download is on their website. Opening it now."
                open "https://playit.gg/download/macos"
                echo "After downloading, in Terminal run:  chmod +x ~/Downloads/playit-*  then  ~/Downloads/playit-*"
                echo "Open the claim link it prints to link the agent to your playit.gg account."
                """#)
            }
            if crafty {
                parts.append(#"""
                echo "== Crafty Controller =="
                sudo mkdir -p /var/opt/minecraft/crafty /var/opt/minecraft/server
                sudo chown -R "$(whoami)":admin /var/opt/minecraft
                cd /var/opt/minecraft/crafty
                [ -d crafty-4 ] || git clone https://gitlab.com/crafty-controller/crafty-4.git
                python3 -m venv .venv
                source .venv/bin/activate
                cd crafty-4
                pip3 install --no-cache-dir -r requirements.txt
                echo "Starting Crafty. Open https://localhost:8443 when it says it is ready."
                python3 main.py
                """#)
            }
        case .windows:
            parts.append(#"""
            # Run in PowerShell as Administrator (right-click PowerShell > Run as administrator).
            winget install --id EclipseAdoptium.Temurin.21.JRE -e --accept-package-agreements --accept-source-agreements
            """#)
            if crafty {
                parts.append(#"""
                # Crafty Controller: download the Windows build, unzip it into Documents, double-click Crafty.exe
                Start-Process "https://craftycontrol.com"
                """#)
            }
            if playit {
                parts.append(#"""
                # playit.gg
                winget install DevelopedMethods.playit --accept-package-agreements --accept-source-agreements
                # Then open playit from the Start menu and open the claim link it shows.
                """#)
            }
        }
        return parts.joined(separator: "\n\n")
    }

    static func notes(os: ServerOS, crafty: Bool, playit: Bool) -> [String] {
        var n: [String] = []
        if crafty {
            switch os {
            case .linux:
                n.append("Answer the Crafty installer's questions. When it asks about a service file, say yes so Crafty starts on boot.")
            case .mac:
                n.append("Crafty runs in the Terminal window and asks a few first-run questions. Keep that window open while the panel is running.")
            case .windows:
                n.append("On the Crafty download page, get the Windows build, unzip it into your Documents folder, then double-click Crafty.exe.")
            }
            n.append("Open the Crafty dashboard at https://SERVER-ADDRESS:8443 and accept the browser's certificate warning (Crafty makes its own certificate). The first-run login is shown in the Crafty console.")
            n.append("In Crafty choose Create Server, pick Minecraft Java (or Bedrock), a server type such as Paper and a version, set the memory, then Create and Start. Accept the Minecraft EULA when asked.")
        }
        if playit {
            n.append("playit prints a claim link. Open it, sign in to your free playit.gg account and add the agent.")
            n.append("Click Add Tunnel and choose Minecraft Java (or Minecraft Bedrock). Keep the local address 127.0.0.1 and port 25565 (Bedrock uses 19132).")
            n.append("Share the address playit shows with your friends. They paste it into Minecraft under Add Server.")
        }
        if !crafty && !playit { n.append("Tick at least one option above.") }
        return n
    }
}

#if os(macOS)
/// Opens a Terminal window that runs the script here, or copies it to a server and runs it over SSH.
/// Passwords are typed in Terminal, so this app never needs the server password for this step.
enum TerminalRunner {
    static func run(script: String, remote: (host: String, port: Int, user: String)?) throws {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent("portscanner-mc-\(UUID().uuidString)")
        try fm.createDirectory(at: dir, withIntermediateDirectories: true)
        let body = dir.appendingPathComponent("setup.sh")
        try script.write(to: body, atomically: true, encoding: .utf8)

        var launcher = "#!/bin/bash\n"
        if let r = remote {
            launcher += "echo 'Copying the setup script to \(r.host) ...'\n"
            launcher += "scp -P \(r.port) '\(body.path)' \(r.user)@\(r.host):/tmp/minecraft-setup.sh && ssh -t -p \(r.port) \(r.user)@\(r.host) 'bash /tmp/minecraft-setup.sh'\n"
        } else {
            launcher += "bash '\(body.path)'\n"
        }
        launcher += "echo\nread -n 1 -s -r -p 'Finished. Press any key to close.'\n"

        let cmd = dir.appendingPathComponent("Minecraft Setup.command")
        try launcher.write(to: cmd, atomically: true, encoding: .utf8)
        try fm.setAttributes([.posixPermissions: 0o755], ofItemAtPath: cmd.path)
        NSWorkspace.shared.open(cmd)
    }
}
#endif

struct MinecraftSetupView: View {
    @ObservedObject var model: ScannerModel
    @Environment(\.dismiss) private var dismiss
    @State private var os: ServerOS
    @State private var installCrafty = true
    @State private var installPlayit = true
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
    private var script: String { MinecraftGuide.script(os: os, crafty: installCrafty, playit: installPlayit) }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack {
                    Text("Minecraft server setup").font(.title2)
                    Spacer()
                    Button("Done") { dismiss() }
                }
                Text("Installs Crafty Controller, a web panel for creating and running Minecraft servers, and optionally playit.gg so friends can join without port forwarding.")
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

                Toggle("Install Crafty Controller", isOn: $installCrafty)
                Toggle("Set up playit.gg (friends join without port forwarding)", isOn: $installPlayit)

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
                ForEach(Array(MinecraftGuide.notes(os: os, crafty: installCrafty, playit: installPlayit).enumerated()), id: \.offset) { index, line in
                    Text("\(index + 1). \(line)").fixedSize(horizontal: false, vertical: true)
                }
                HStack(spacing: 12) {
                    Button("Open Crafty dashboard") {
                        if let url = URL(string: "https://\(hostText.isEmpty ? "localhost" : hostText):8443") { Platform.open(url) }
                    }
                    Button("Open playit.gg") {
                        if let url = URL(string: "https://playit.gg") { Platform.open(url) }
                    }
                }
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        #if os(macOS)
        .frame(minWidth: 700, minHeight: 660)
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
