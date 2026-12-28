// SPDX-License-Identifier: MIT
// Copyright © 2018-2023 WireGuard LLC. All Rights Reserved.

import Foundation
import os.log

extension FileManager {
    static var appGroupId: String? {
        #if os(iOS)
        let appGroupIdInfoDictionaryKey = "com.wireguard.ios.app_group_id"
        #elseif os(macOS)
        let appGroupIdInfoDictionaryKey = "com.wireguard.macos.app_group_id"
        #else
        #error("Unimplemented")
        #endif
        return Bundle.main.object(forInfoDictionaryKey: appGroupIdInfoDictionaryKey) as? String
    }
    private static var sharedFolderURL: URL? {
        guard let appGroupId = FileManager.appGroupId else {
            os_log("Cannot obtain app group ID from bundle", log: OSLog.default, type: .error)
            return nil
        }
        guard let sharedFolderURL = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupId) else {
            wg_log(.error, message: "Cannot obtain shared folder URL")
            return nil
        }
        return sharedFolderURL
    }

    static var logFileURL: URL? {
        return sharedFolderURL?.appendingPathComponent("tunnel-log.bin")
    }

    #if os(iOS)
    /* The app writes this file, and the extension reads it: see CompanionTunnels. */
    static var companionTunnelsFileURL: URL? {
        return sharedFolderURL?.appendingPathComponent("companion-tunnels.plist")
    }
    #endif

    #if os(macOS)
    /* The network extension is a system extension and runs as root, so its
     * app group folder is not the app's. It writes its log and its last error
     * to this folder instead, which the app reads through a sandbox exception. */
    static var extensionSharedFolderURL: URL? {
        guard let path = Bundle.main.object(forInfoDictionaryKey: "com.wireguard.macos.shared_log_dir") as? String else {
            os_log("Cannot obtain shared log folder from bundle", log: OSLog.default, type: .error)
            return nil
        }
        return URL(fileURLWithPath: path, isDirectory: true)
    }

    /* Called by the extension: creates the folder, readable by every user. */
    static func prepareExtensionSharedFolder() {
        guard let url = extensionSharedFolderURL else { return }
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o755])
    }

    /* Called by the extension once its log file exists, so that the app can read it. */
    static func makeExtensionLogReadable() {
        guard let url = extensionLogFileURL else { return }
        try? FileManager.default.setAttributes([.posixPermissions: 0o644], ofItemAtPath: url.path)
    }
    #endif

    static var extensionLogFileURL: URL? {
        #if os(macOS)
        return extensionSharedFolderURL?.appendingPathComponent("tunnel-log.bin")
        #else
        return logFileURL
        #endif
    }

    static var networkExtensionLastErrorFileURL: URL? {
        #if os(macOS)
        return extensionSharedFolderURL?.appendingPathComponent("last-error.txt")
        #else
        return sharedFolderURL?.appendingPathComponent("last-error.txt")
        #endif
    }

    static var loginHelperTimestampURL: URL? {
        return sharedFolderURL?.appendingPathComponent("login-helper-timestamp.bin")
    }

    static func deleteFile(at url: URL) -> Bool {
        do {
            try FileManager.default.removeItem(at: url)
        } catch {
            return false
        }
        return true
    }
}
