#!/usr/bin/env swift
// LaunchTestSites.swift
//
// Starts about 40 small web servers (plus two ports that are NOT web servers)
// on 127.0.0.1 so the Port Scanner app has something to find.
//
//   Run:   swift LaunchTestSites.swift          (all sites)
//          swift LaunchTestSites.swift small    (only the 17 named sites)
//   Stop:  press Ctrl+C in the Terminal window
//
// Then in the Port Scanner app: server 127.0.0.1, ports 1-10000, and leave
// username and password empty.

import Foundation
import Darwin

signal(SIGPIPE, SIG_IGN)

// MARK: - Types

struct Response {
    var status = 200
    var headers: [String: String] = ["Content-Type": "text/html; charset=utf-8"]
    var body = ""
    var delay = 0.0
}

enum Kind {
    case http((String) -> Response)   // answers as a web server
    case banner(String)               // sends a greeting and hangs up (not a web server)
}

// MARK: - Helpers

func page(_ title: String, _ color: String, _ blurb: String) -> String {
    return """
    <!doctype html><html><head><meta charset="utf-8"><title>\(title)</title>
    <style>body{margin:0;font:18px/1.5 -apple-system,sans-serif;background:\(color);color:#fff;display:grid;place-items:center;min-height:100vh}main{max-width:520px;padding:32px}h1{margin:0 0 8px;font-size:34px}p{opacity:.9;margin:0}</style></head>
    <body><main><h1>\(title)</h1><p>\(blurb)</p></main></body></html>
    """
}

func reason(_ status: Int) -> String {
    switch status {
    case 200: return "OK"
    case 302: return "Found"
    case 401: return "Unauthorized"
    case 404: return "Not Found"
    case 500: return "Internal Server Error"
    default: return "OK"
    }
}

func makeListener(_ port: UInt16) -> Int32? {
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    if fd < 0 { return nil }
    var yes: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = port.bigEndian
    addr.sin_addr = in_addr(s_addr: UInt32(0x7F000001).bigEndian)   // 127.0.0.1 only

    let rc = withUnsafePointer(to: &addr) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sp in
            bind(fd, sp, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
    if rc != 0 || listen(fd, 64) != 0 {
        close(fd)
        return nil
    }
    return fd
}

func readRequestLine(_ fd: Int32) -> String? {
    var buf = [UInt8](repeating: 0, count: 4096)
    let n = recv(fd, &buf, buf.count, 0)
    if n <= 0 { return nil }
    let text = String(decoding: buf[0..<n], as: UTF8.self)
    return text.components(separatedBy: "\r\n").first
}

func sendAll(_ fd: Int32, _ data: Data) {
    data.withUnsafeBytes { raw in
        guard let base = raw.baseAddress else { return }
        var sent = 0
        while sent < raw.count {
            let n = send(fd, base.advanced(by: sent), raw.count - sent, 0)
            if n <= 0 { break }
            sent += n
        }
    }
}

func handle(_ fd: Int32, _ kind: Kind) {
    defer { close(fd) }
    var one: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
    var tv = timeval(tv_sec: 3, tv_usec: 0)
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

    switch kind {
    case .banner(let text):
        sendAll(fd, Data(text.utf8))
    case .http(let make):
        guard let line = readRequestLine(fd) else { return }
        let parts = line.split(separator: " ")
        let path = parts.count > 1 ? String(parts[1]) : "/"
        let r = make(path)
        if r.delay > 0 { Thread.sleep(forTimeInterval: r.delay) }
        var head = "HTTP/1.1 \(r.status) \(reason(r.status))\r\n"
        for (k, v) in r.headers { head += "\(k): \(v)\r\n" }
        let body = Data(r.body.utf8)
        head += "Content-Length: \(body.count)\r\nConnection: close\r\n\r\n"
        sendAll(fd, Data(head.utf8) + body)
    }
}

func serve(_ listener: Int32, _ kind: Kind) {
    while true {
        let client = accept(listener, nil, nil)
        if client < 0 {
            if errno == EINTR || errno == ECONNABORTED { continue }
            return
        }
        Thread.detachNewThread { handle(client, kind) }
    }
}

// MARK: - The sites

var sites: [(port: UInt16, name: String, kind: Kind)] = []

func web(_ port: UInt16, _ title: String, _ color: String, _ blurb: String) {
    let k = Kind.http({ _ in Response(body: page(title, color, blurb)) })
    sites.append((port, title, k))
}

let small = CommandLine.arguments.contains("small")

// Ordinary pages with titles
web(3000, "Recipe Blog", "#b5482a", "A plain page with a title.")
web(3002, "Old Wiki", "#3b5b92", "Pretend this is a forgotten internal wiki.")
web(5173, "Dev Server", "#2b7a78", "Looks like a front-end dev server.")
web(6060, "Photo Gallery", "#7a4e8c", "Pretend there are photos here.")
web(8080, "Company Home", "#1f6f4a", "A typical home page on port 8080.")
web(8888, "Notebook", "#a4632a", "Pretend this is a notebook server.")
web(9000, "Music Player", "#b23a5a", "Pretend this streams music.")

// Login wall: answers 401
sites.append((3001, "Admin Login (401)", Kind.http({ _ in
    Response(status: 401,
             headers: ["Content-Type": "text/html; charset=utf-8",
                       "WWW-Authenticate": "Basic realm=\"Admin\""],
             body: page("Admin Login", "#5a3e85", "This page asks for a password."))
})))

// JSON API: no page title
sites.append((4000, "Orders API (JSON)", Kind.http({ _ in
    Response(headers: ["Content-Type": "application/json"],
             body: #"{"status":"ok","service":"orders-api","open_orders":42}"#)
})))

// File index look
sites.append((8000, "File Index", Kind.http({ _ in
    Response(body: """
    <!doctype html><html><head><meta charset="utf-8"><title>Index of /</title></head>
    <body style="font:16px monospace;padding:24px"><h1>Index of /</h1>
    <ul><li>backup-2026.zip</li><li>notes.txt</li><li>photos/</li><li>reports/</li></ul></body></html>
    """)
})))

// Redirect: / sends you on to /welcome
sites.append((8081, "Redirector (302)", Kind.http({ path in
    if path == "/welcome" {
        return Response(body: page("Welcome", "#2f6db5", "You were redirected here from /."))
    }
    return Response(status: 302,
                    headers: ["Location": "/welcome", "Content-Type": "text/html; charset=utf-8"],
                    body: "")
})))

// Error pages: still web servers
sites.append((8082, "Missing Page (404)", Kind.http({ _ in
    Response(status: 404, body: page("404 Not Found", "#6b6b6b", "There is nothing here."))
})))
sites.append((8083, "Broken Server (500)", Kind.http({ _ in
    Response(status: 500, body: page("500 Server Error", "#9c2f2f", "Something went wrong on this server."))
})))

// Plain text
sites.append((9090, "Metrics (text)", Kind.http({ _ in
    Response(headers: ["Content-Type": "text/plain; charset=utf-8"],
             body: "requests_total 1234\nerrors_total 7\nuptime_seconds 86400\n")
})))

// Slow: answers after two seconds
sites.append((9500, "Slow Site (2s)", Kind.http({ _ in
    Response(body: page("Slow Site", "#4a4a8a", "This page took two seconds to answer."), delay: 2.0)
})))

// Open ports that are NOT web servers
sites.append((2222, "Fake SSH (not web)", Kind.banner("SSH-2.0-OpenSSH_9.0\r\n")))
sites.append((5555, "Fake mail (not web)", Kind.banner("220 mail.test ESMTP ready\r\n")))

// A pile of extra pages
if !small {
    let palette = ["#c0392b", "#2e7d5b", "#2f6db5", "#8e5ab8", "#b07a1a", "#1f7a8c", "#a23b72", "#4d6b2f"]
    for i in 0..<20 {
        let port = UInt16(9100 + i)
        web(port, "Test Site \(port)", palette[i % palette.count], "Bulk test page \(i + 1) of 20.")
    }
}

// MARK: - Start everything

print("Starting test sites on 127.0.0.1 ...\n")
var started = 0
for site in sites.sorted(by: { $0.port < $1.port }) {
    guard let fd = makeListener(site.port) else {
        print("  skipped  \(site.port)  (already in use)")
        continue
    }
    let kind = site.kind
    Thread.detachNewThread { serve(fd, kind) }
    started += 1
    var label = "web"
    if case .banner = site.kind { label = "not web" }
    let portText = "\(site.port)".padding(toLength: 6, withPad: " ", startingAt: 0)
    print("  \(portText)\(site.name)  [\(label)]")
}
print("\n\(started) servers running. Press Ctrl+C to stop.")
while true { sleep(3600) }
