// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation
import Security

class Keychain {
    /// The names of the items begin with this. The app finds its items by their
    /// references, not by these names.
    private static let labelPrefix = "The Old VPN App: "
    private static let oldLabelPrefix = "WireGuard Tunnel: "

    static func openReference(called ref: Data) -> String? {
        var result: CFTypeRef?
        let ret = SecItemCopyMatching([kSecValuePersistentRef: ref,
                                        kSecReturnData: true] as CFDictionary,
                                       &result)
        if ret != errSecSuccess || result == nil {
            wg_log(.error, message: "Unable to open config from keychain: \(ret)")
            return nil
        }
        guard let data = result as? Data else { return nil }
        return String(data: data, encoding: String.Encoding.utf8)
    }

    static func makeReference(containing value: String, called name: String, previouslyReferencedBy oldRef: Data? = nil) -> Data? {
        var ret: OSStatus
        guard var bundleIdentifier = Bundle.main.bundleIdentifier else {
            wg_log(.error, staticMessage: "Unable to determine bundle identifier")
            return nil
        }
        if bundleIdentifier.hasSuffix(".network-extension") {
            bundleIdentifier.removeLast(".network-extension".count)
        }
        let itemLabel = labelPrefix + name
        var items: [CFString: Any] = [kSecClass: kSecClassGenericPassword,
                                    kSecAttrLabel: itemLabel,
                                    kSecAttrAccount: name + ": " + UUID().uuidString,
                                    kSecAttrDescription: "wg-quick(8) config",
                                    kSecAttrService: bundleIdentifier,
                                    kSecValueData: value.data(using: .utf8) as Any,
                                    kSecReturnPersistentRef: true]

        #if os(iOS)
        items[kSecAttrAccessGroup] = FileManager.appGroupId
        items[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlock
        #elseif os(macOS)
        items[kSecAttrSynchronizable] = false
        items[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly

        // The network extension is a system extension running as root and does
        // not read the login keychain: the app passes it the configuration when
        // it starts the tunnel. Only the app needs access to the item.
        var mainApp: SecTrustedApplication?
        ret = SecTrustedApplicationCreateFromPath(nil, &mainApp)
        if ret != errSecSuccess || mainApp == nil {
            wg_log(.error, message: "Unable to create keychain local trusted application object: \(ret)")
            return nil
        }
        var access: SecAccess?
        ret = SecAccessCreate(itemLabel as CFString, [mainApp!] as CFArray, &access)
        if ret != errSecSuccess || access == nil {
            wg_log(.error, message: "Unable to create keychain ACL object: \(ret)")
            return nil
        }
        items[kSecAttrAccess] = access!
        #else
        #error("Unimplemented")
        #endif

        var ref: CFTypeRef?
        ret = SecItemAdd(items as CFDictionary, &ref)
        if ret != errSecSuccess || ref == nil {
            wg_log(.error, message: "Unable to add config to keychain: \(ret)")
            return nil
        }
        if let oldRef = oldRef {
            deleteReference(called: oldRef)
        }
        return ref as? Data
    }

    /// Replaces the content of an item and keeps its reference.
    static func updateReference(called ref: Data, containing value: String) -> Bool {
        let ret = SecItemUpdate([kSecValuePersistentRef: ref] as CFDictionary,
                                [kSecValueData: Data(value.utf8)] as CFDictionary)
        if ret != errSecSuccess {
            wg_log(.error, message: "Unable to update config in keychain: \(ret)")
        }
        return ret == errSecSuccess
    }

    static func deleteReference(called ref: Data) {
        var ret = SecItemDelete([kSecValuePersistentRef: ref] as CFDictionary)
        #if os(macOS)
        // SecItemDelete refuses to delete an item that the app created under
        // another path, for example before the user renamed the app.
        if ret == errSecInvalidOwnerEdit {
            var item: SecKeychainItem?
            ret = SecKeychainItemCopyFromPersistentReference(ref as CFData, &item)
            if let item = item {
                ret = SecKeychainItemDelete(item)
            }
        }
        #endif
        if ret != errSecSuccess {
            wg_log(.error, message: "Unable to delete config from keychain: \(ret)")
        }
    }

    /// Deletes the items of the app that are not in the whitelist, and gives
    /// those that are the present name if an earlier version saved them.
    static func deleteReferences(except whitelist: Set<Data>) {
        var result: CFTypeRef?
        let ret = SecItemCopyMatching([kSecClass: kSecClassGenericPassword,
                                       kSecAttrService: Bundle.main.bundleIdentifier as Any,
                                       kSecMatchLimit: kSecMatchLimitAll,
                                       kSecReturnAttributes: true,
                                       kSecReturnPersistentRef: true] as CFDictionary,
                                      &result)
        if ret != errSecSuccess || result == nil {
            return
        }
        guard let items = result as? [[CFString: Any]] else { return }
        for item in items {
            guard let ref = item[kSecValuePersistentRef] as? Data else { continue }
            if !whitelist.contains(ref) {
                deleteReference(called: ref)
            } else if let label = item[kSecAttrLabel] as? String, label.hasPrefix(oldLabelPrefix) {
                let newLabel = labelPrefix + label.dropFirst(oldLabelPrefix.count)
                let ret = SecItemUpdate([kSecValuePersistentRef: ref] as CFDictionary,
                                        [kSecAttrLabel: newLabel] as CFDictionary)
                if ret != errSecSuccess {
                    wg_log(.error, message: "Unable to rename config in keychain: \(ret)")
                }
            }
        }
    }

    static func verifyReference(called ref: Data) -> Bool {
        return SecItemCopyMatching([kSecValuePersistentRef: ref] as CFDictionary,
                                   nil) != errSecItemNotFound
    }
}
