import Foundation
import Darwin

// MARK: - Types

struct ScanError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

struct WebInfo: Hashable {
    let url: URL
    let status: Int
    let title: String
    let server: String
}

struct PortResult: Identifiable {
    let port: Int
    let reachable: Bool      // answered a TCP connection from this Mac
    let bind: String?        // address the server says it listens on (from SSH)
    let web: WebInfo?        // set when an HTTP(S) page answered
    var id: Int { port }
}

/// Accepts self-signed certificates so pages on your own servers still load.
final class TrustAllDelegate: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession,
                    didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           let trust = challenge.protectionSpace.serverTrust {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }
}

// MARK: - Engine

enum Engine {

    /// "1-1024, 3000, 8000-9000" -> sorted list of ports.
    static func parseRanges(_ text: String) throws -> [Int] {
        var set = Set<Int>()
        let parts = text.split(whereSeparator: { $0 == "," || $0 == " " || $0 == "\n" })
        for part in parts {
            let bits = part.split(separator: "-", omittingEmptySubsequences: false)
            guard bits.count <= 2,
                  let lo = Int(bits[0]),
                  let hi = Int(bits[bits.count - 1]),
                  lo >= 1, lo <= hi, hi <= 65535 else {
                throw ScanError(message: "\"\(part)\" is not a valid port range. Use a form like 1-1024, 3000.")
            }
            for p in lo...hi { set.insert(p) }
        }
        if set.isEmpty { throw ScanError(message: "Enter at least one port to scan.") }
        return set.sorted()
    }

    static func resolveIPv4(_ host: String) -> sockaddr_in? {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_STREAM
        var res: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &res) == 0, let info = res else { return nil }
        defer { freeaddrinfo(res) }
        guard let sa = info.pointee.ai_addr else { return nil }
        return sa.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
    }

    /// Non-blocking TCP connect scan. Returns the ports that accepted a connection.
    static func tcpScan(host: String, ports: [Int], timeoutMs: Double = 1200,
                        isCancelled: () -> Bool = { false },
                        progress: (Double) -> Void) throws -> [Int] {
        guard let addr = resolveIPv4(host) else {
            throw ScanError(message: "Can't find \"\(host)\". Check the IP address or hostname.")
        }

        var lim = rlimit()
        if getrlimit(RLIMIT_NOFILE, &lim) == 0 {
            lim.rlim_cur = min(lim.rlim_max, 4096)
            _ = setrlimit(RLIMIT_NOFILE, &lim)
        }

        let batchSize = 400
        var open: [Int] = []
        var index = 0

        while index < ports.count {
            if isCancelled() { break }
            let chunk = Array(ports[index ..< min(index + batchSize, ports.count)])
            index += chunk.count

            var fds: [pollfd] = []
            var owners: [Int] = []

            for port in chunk {
                let fd = socket(AF_INET, SOCK_STREAM, 0)
                if fd < 0 { continue }
                let flags = fcntl(fd, F_GETFL)
                _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

                var a = addr
                a.sin_port = UInt16(port).bigEndian
                let rc = withUnsafePointer(to: &a) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sp in
                        connect(fd, sp, socklen_t(MemoryLayout<sockaddr_in>.size))
                    }
                }
                let connectErrno = errno
                if rc == 0 {
                    open.append(port)
                    close(fd)
                } else if connectErrno == EINPROGRESS {
                    fds.append(pollfd(fd: fd, events: Int16(POLLOUT), revents: 0))
                    owners.append(port)
                } else {
                    close(fd)
                }
            }

            let deadline = Date().addingTimeInterval(timeoutMs / 1000)
            var remaining = fds.count
            while remaining > 0 {
                let leftMs = Int32(max(0, deadline.timeIntervalSinceNow * 1000))
                if leftMs == 0 { break }
                let n = poll(&fds, nfds_t(fds.count), leftMs)
                if n < 0 {
                    if errno == EINTR { continue }
                    break
                }
                if n == 0 { break }
                for i in fds.indices where fds[i].fd >= 0 && fds[i].revents != 0 {
                    var soError: Int32 = 0
                    var len = socklen_t(MemoryLayout<Int32>.size)
                    getsockopt(fds[i].fd, SOL_SOCKET, SO_ERROR, &soError, &len)
                    if soError == 0 { open.append(owners[i]) }
                    close(fds[i].fd)
                    fds[i].fd = -1
                    remaining -= 1
                }
            }
            for i in fds.indices where fds[i].fd >= 0 { close(fds[i].fd) }

            progress(Double(index) / Double(ports.count))
        }
        return open.sorted()
    }

    #if os(macOS)
    /// Logs in with the system `ssh` and returns [port: bind address] for TCP listeners.
    static func sshListeningPorts(host: String, sshPort: Int, user: String, password: String) throws -> [Int: String] {
        if host.hasPrefix("-") || user.hasPrefix("-") {
            throw ScanError(message: "Host and username can't start with a dash.")
        }
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent("portscanner-\(UUID().uuidString)")
        try fm.createDirectory(at: dir, withIntermediateDirectories: true,
                               attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: dir) }

        // ssh asks this helper for the password. The helper only echoes an
        // environment variable, so the password is never written to disk.
        let askpass = dir.appendingPathComponent("askpass.sh")
        try "#!/bin/sh\nprintf '%s\\n' \"$PORTSCANNER_PW\"\n".write(to: askpass, atomically: true, encoding: .utf8)
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: askpass.path)

        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/ssh")
        p.arguments = [
            "-p", String(sshPort),
            "-o", "StrictHostKeyChecking=no",
            "-o", "UserKnownHostsFile=/dev/null",
            "-o", "LogLevel=ERROR",
            "-o", "ConnectTimeout=8",
            "-o", "NumberOfPasswordPrompts=1",
            "-o", "PubkeyAuthentication=no",
            "-o", "PreferredAuthentications=password,keyboard-interactive",
            "\(user)@\(host)",
            "ss -tln 2>/dev/null || netstat -tln 2>/dev/null"
        ]
        var env = ProcessInfo.processInfo.environment
        env["SSH_ASKPASS"] = askpass.path
        env["SSH_ASKPASS_REQUIRE"] = "force"
        if env["DISPLAY"] == nil { env["DISPLAY"] = ":0" }
        env["PORTSCANNER_PW"] = password
        p.environment = env
        p.standardInput = FileHandle.nullDevice
        let outPipe = Pipe()
        let errPipe = Pipe()
        p.standardOutput = outPipe
        p.standardError = errPipe

        try p.run()
        let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()

        let output = String(decoding: outData, as: UTF8.self)
        var found: [Int: String] = [:]
        for line in output.split(separator: "\n") where line.contains("LISTEN") {
            let fields = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            // ss:      LISTEN 0 128 0.0.0.0:22 0.0.0.0:*
            // netstat: tcp 0 0 0.0.0.0:22 0.0.0.0:* LISTEN
            guard fields.count >= 4 else { continue }
            let addr = String(fields[3])
            if let colon = addr.lastIndex(of: ":"), let port = Int(addr[addr.index(after: colon)...]) {
                found[port] = String(addr[..<colon])
            }
        }
        if found.isEmpty && p.terminationStatus != 0 {
            let msg = String(decoding: errData, as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            throw ScanError(message: msg.isEmpty ? "ssh exited with code \(p.terminationStatus)" : msg)
        }
        return found
    }

    /// Runs one command over SSH (password typed via the same helper trick) and returns its output.
    static func sshRun(host: String, sshPort: Int, user: String, password: String, command: String) throws -> String {
        if host.hasPrefix("-") || user.hasPrefix("-") {
            throw ScanError(message: "Host and username can't start with a dash.")
        }
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent("portscanner-\(UUID().uuidString)")
        try fm.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: dir) }
        let askpass = dir.appendingPathComponent("askpass.sh")
        try "#!/bin/sh\nprintf '%s\\n' \"$PORTSCANNER_PW\"\n".write(to: askpass, atomically: true, encoding: .utf8)
        try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: askpass.path)

        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/ssh")
        p.arguments = ["-p", String(sshPort),
                       "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                       "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=8", "-o", "NumberOfPasswordPrompts=1",
                       "-o", "PubkeyAuthentication=no",
                       "-o", "PreferredAuthentications=password,keyboard-interactive",
                       "\(user)@\(host)", command]
        var env = ProcessInfo.processInfo.environment
        env["SSH_ASKPASS"] = askpass.path
        env["SSH_ASKPASS_REQUIRE"] = "force"
        if env["DISPLAY"] == nil { env["DISPLAY"] = ":0" }
        env["PORTSCANNER_PW"] = password
        p.environment = env
        p.standardInput = FileHandle.nullDevice
        let outPipe = Pipe()
        let errPipe = Pipe()
        p.standardOutput = outPipe
        p.standardError = errPipe
        try p.run()
        let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        let output = String(decoding: outData, as: UTF8.self)
        if output.isEmpty && p.terminationStatus != 0 {
            let msg = String(decoding: errData, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            throw ScanError(message: msg.isEmpty ? "ssh exited with code \(p.terminationStatus)" : msg)
        }
        return output
    }

    /// Asks the server which operating system it runs.
    static func detectServerOS(host: String, sshPort: Int, user: String, password: String) throws -> ServerOS? {
        let out = try sshRun(host: host, sshPort: sshPort, user: user, password: password,
                             command: "uname -s 2>/dev/null || ver").lowercased()
        if out.contains("darwin") { return .mac }
        if out.contains("linux") { return .linux }
        if out.contains("windows") { return .windows }
        return nil
    }

    #else
    /// iPhone and iPad can't run the ssh tool, so the SSH lookup is Mac-only.
    static func sshListeningPorts(host: String, sshPort: Int, user: String, password: String) throws -> [Int: String] {
        throw ScanError(message: "SSH login is only available in the Mac version.")
    }
    #endif

    static let serviceNames: [Int: String] = [
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "Mail (SMTP)", 53: "DNS", 80: "Web (HTTP)", 110: "Mail (POP3)",
        139: "Windows file sharing", 143: "Mail (IMAP)", 443: "Web (HTTPS)", 445: "File sharing (SMB)",
        465: "Mail (SMTPS)", 587: "Mail (submission)", 631: "Printing (CUPS)", 993: "Mail (IMAPS)",
        995: "Mail (POP3S)", 1433: "SQL Server", 2049: "NFS", 3000: "Dev server", 3306: "MySQL",
        3389: "Remote Desktop", 5000: "AirPlay / dev server", 5173: "Vite dev server", 5432: "PostgreSQL",
        5900: "Screen sharing (VNC)", 6379: "Redis", 7000: "AirPlay", 8000: "Web (alt)", 8080: "Web (alt)",
        8443: "Web (HTTPS alt)", 9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB"
    ]

    static func serviceName(_ port: Int) -> String? { return serviceNames[port] }

    // MARK: Web probing

    static func extractTitle(_ html: String) -> String {
        guard let re = try? NSRegularExpression(pattern: "<title[^>]*>(.*?)</title>",
                                                options: [.caseInsensitive, .dotMatchesLineSeparators]),
              let m = re.firstMatch(in: html, range: NSRange(html.startIndex..., in: html)),
              let r = Range(m.range(at: 1), in: html) else { return "" }
        let flat = html[r].split(whereSeparator: { $0.isWhitespace }).joined(separator: " ")
        return String(flat.prefix(120))
    }

    static func probeWeb(host: String, port: Int, session: URLSession) async -> WebInfo? {
        let schemes = [443, 8443, 9443].contains(port) ? ["https", "http"] : ["http", "https"]
        for scheme in schemes {
            guard let url = URL(string: "\(scheme)://\(host):\(port)/") else { continue }
            var req = URLRequest(url: url, timeoutInterval: 4)
            req.setValue("PortScanner/1.0", forHTTPHeaderField: "User-Agent")
            do {
                let (data, resp) = try await session.data(for: req)
                guard let http = resp as? HTTPURLResponse else { continue }
                let html = String(decoding: data.prefix(65536), as: UTF8.self)
                let server = (http.value(forHTTPHeaderField: "Server")) ?? ""
                return WebInfo(url: url, status: http.statusCode, title: extractTitle(html), server: server)
            } catch {
                continue
            }
        }
        return nil
    }

    /// Probes many ports for web pages, 40 at a time.
    static func probeAll(host: String, ports: [Int]) async -> [Int: WebInfo] {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 4
        cfg.timeoutIntervalForResource = 6
        cfg.httpCookieStorage = nil
        let session = URLSession(configuration: cfg, delegate: TrustAllDelegate(), delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }

        var result: [Int: WebInfo] = [:]
        var start = 0
        while start < ports.count {
            let chunk = Array(ports[start ..< min(start + 40, ports.count)])
            start += chunk.count
            await withTaskGroup(of: (Int, WebInfo?).self) { group in
                for p in chunk {
                    group.addTask { (p, await probeWeb(host: host, port: p, session: session)) }
                }
                for await (p, info) in group {
                    if let info = info { result[p] = info }
                }
            }
        }
        return result
    }
}
