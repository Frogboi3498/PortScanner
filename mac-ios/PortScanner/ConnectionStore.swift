import Foundation
import Security

/// One remembered connection. The password is never stored here.
struct SavedConnection: Codable, Identifiable, Hashable {
    var host: String
    var port: Int
    var user: String
    var range: String
    var lastUsed: Date

    var id: String { user.isEmpty ? "\(host):\(port)" : "\(user)@\(host):\(port)" }
    var title: String { id }
}

/// Keeps the list of recent connections between launches.
enum ConnectionStore {
    private static let key = "recentConnections"

    static func load() -> [SavedConnection] {
        guard let data = UserDefaults.standard.data(forKey: key),
              let list = try? JSONDecoder().decode([SavedConnection].self, from: data) else {
            return []
        }
        return list
    }

    static func save(_ list: [SavedConnection]) {
        if let data = try? JSONEncoder().encode(list) {
            UserDefaults.standard.set(data, forKey: key)
        }
    }
}

/// Optional password storage in the macOS Keychain (only when the user ticks "Remember password").
enum Keychain {
    private static let service = "PortScanner"

    private static func query(_ account: String) -> [String: Any] {
        return [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
    }

    static func save(_ password: String, for account: String) {
        delete(for: account)
        var q = query(account)
        q[kSecValueData as String] = Data(password.utf8)
        SecItemAdd(q as CFDictionary, nil)
    }

    static func password(for account: String) -> String? {
        var q = query(account)
        q[kSecReturnData as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    static func delete(for account: String) {
        SecItemDelete(query(account) as CFDictionary)
    }
}
